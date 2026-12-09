<#
.SYNOPSIS
  antigravity-hakimi（哈基米）Windows 版一键构建 / 修补 / 还原脚本。

.DESCRIPTION
  移植自 cli117/antigravity-hakimi（macOS）的 build-hakimi.sh。针对 Windows x64 的
  Antigravity 桌面客户端实现「账号地区 / Free-tier 解锁」，官方原版目录全程只读不改：

    默认     ：以本机官方安装（%LOCALAPPDATA%\Programs\Antigravity）为只读源，复制出独立副本
               %LOCALAPPDATA%\Programs\Hakimi（哈基米），只修补副本内的
               resources\bin\language_server.exe，并把副本内的 app-update.yml 改名为
               .disabled（关闭副本的官方自动更新，避免补丁被覆盖），创建桌面 / 开始菜单
               快捷方式后启动。两个客户端共享 %USERPROFILE%\.gemini 登录态与历史会话。
    -FetchLatest ：从官方更新源拉取最新安装包（校验 SHA-512），用 7-Zip 解包作为只读源，
               无需预先安装官方客户端（需要 7-Zip；拿不到清单或解包失败时自动回退本机官方源）。
    -Sync        ：官方升级后，用最新官方文件重新镜像同步哈基米副本并重新修补。
    -Official    ：直接原地修补官方安装目录（自动备份为 language_server.exe.hakimi.orig）。
    -Status / -Restore / -AutoPatch / -UnregisterAutoPatch：只读检查 / 还原 / 登录自动重打计划任务。

.PARAMETER FetchLatest
  从官方更新源拉取最新安装包并用 7-Zip 解包作为只读源（失败时回退本机官方安装）。

.PARAMETER Sync
  以官方源重新镜像同步哈基米副本（用于官方升级后跟进）。

.PARAMETER Official
  原地修补官方安装目录（而非构建独立副本）。

.PARAMETER Restore
  从 .hakimi.orig 备份还原官方原件。

.PARAMETER Status
  只读检查。

.PARAMETER AutoPatch
  注册登录时自动修补的计划任务 HakimiAutoPatch。

.PARAMETER UnregisterAutoPatch
  移除计划任务 HakimiAutoPatch。

.PARAMETER NoLaunch
  构建完成后不自动启动哈基米。

.PARAMETER NoShortcuts
  不创建桌面 / 开始菜单快捷方式。

.PARAMETER StopProcesses
  构建前自动结束运行中的 Antigravity / 哈基米 / language_server.exe。

.PARAMETER Source
  显式指定官方 Antigravity 安装目录（默认 %LOCALAPPDATA%\Programs\Antigravity）。

.PARAMETER Destination
  显式指定哈基米副本目录（默认 %LOCALAPPDATA%\Programs\Hakimi）。

.EXAMPLE
  .\build-hakimi.ps1
  .\build-hakimi.ps1 -FetchLatest -StopProcesses
  .\build-hakimi.ps1 -Status
  .\build-hakimi.ps1 -Restore
  .\build-hakimi.ps1 -Official
  .\build-hakimi.ps1 -AutoPatch
#>
[CmdletBinding()]
param(
  [switch]$FetchLatest,
  [switch]$Sync,
  [switch]$Official,
  [switch]$Restore,
  [switch]$Status,
  [switch]$AutoPatch,
  [switch]$UnregisterAutoPatch,
  [switch]$NoLaunch,
  [switch]$NoShortcuts,
  [switch]$StopProcesses,
  [string]$Source,
  [string]$Destination
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$UnlockJs = Join-Path $ScriptDir 'scripts\hakimi-unlock.js'
$DefaultOfficialDir = Join-Path $env:LOCALAPPDATA 'Programs\Antigravity'
$OfficialDir = if ($Source) { (Resolve-Path $Source).Path } else { $DefaultOfficialDir }
$HakimiDir = Join-Path $env:LOCALAPPDATA 'Programs\Hakimi'
if ($Destination) { $HakimiDir = [IO.Path]::GetFullPath($Destination) }
if ($HakimiDir.TrimEnd('\').Equals($OfficialDir.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
  throw "哈基米副本目录不得与官方目录相同: $HakimiDir"
}
$HakimiExe = Join-Path $HakimiDir 'Antigravity.exe'
$TaskName = 'HakimiAutoPatch'
$DefaultFeed = 'https://antigravity-hub-auto-updater-974169037036.us-central1.run.app/manifest/'
$CacheDir = Join-Path $env:LOCALAPPDATA 'HakimiCache'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg) { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "    $msg" -ForegroundColor Yellow }

function Find-Node {
  $cmd = Get-Command node -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $cands = @(
    (Join-Path $env:ProgramFiles 'nodejs\node.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'nodejs\node.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\nodejs\node.exe')
  )
  foreach ($c in $cands) { if (Test-Path $c) { return $c } }
  throw '未找到 Node.js（需要 >= 18）。请安装 Node.js 或把 node.exe 所在目录加入 PATH。'
}

function Find-SevenZip {
  $cmd = Get-Command 7z -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $cands = @(
    (Join-Path $env:ProgramFiles '7-Zip\7z.exe'),
    (Join-Path ${env:ProgramFiles(x86)} '7-Zip\7z.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\7-Zip\7z.exe')
  )
  foreach ($c in $cands) { if (Test-Path $c) { return $c } }
  return $null
}

function Invoke-Unlock([string[]]$Arguments) {
  & $script:Node $UnlockJs @Arguments | Out-Host
  return $LASTEXITCODE
}

function Get-TargetBins([string]$Root) {
  $bins = @()
  $ls = Join-Path $Root 'resources\bin\language_server.exe'
  if (Test-Path $ls) { $bins += $ls }
  return $bins
}

function Stop-HakimiProcesses {
  foreach ($n in @('language_server', 'Antigravity')) {
    Get-Process -Name $n -ErrorAction SilentlyContinue | Where-Object {
      $_.Path -and ($_.Path.StartsWith($HakimiDir, [StringComparison]::OrdinalIgnoreCase) -or ($_.Path.StartsWith($OfficialDir, [StringComparison]::OrdinalIgnoreCase)))
    } | ForEach-Object {
      Write-Warn "结束进程 $($_.Name) (PID $($_.Id))"
      Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
  }
  Start-Sleep -Seconds 2
}

function New-Shortcut([string]$Exe, [string]$Name, [string]$Dir) {
  if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Force -Path $Dir | Out-Null }
  $lnk = Join-Path $Dir "$Name.lnk"
  $ws = New-Object -ComObject WScript.Shell
  $s = $ws.CreateShortcut($lnk)
  $s.TargetPath = $Exe
  $s.WorkingDirectory = Split-Path -Parent $Exe
  $s.IconLocation = "$Exe,0"
  $s.Description = 'Antigravity 哈基米（地区解锁独立副本）'
  $s.Save()
  Write-Ok "快捷方式: $lnk"
}

function Get-FeedUrl {
  $yml = Join-Path $DefaultOfficialDir 'resources\app-update.yml'
  if (Test-Path $yml) {
    $line = Get-Content $yml | Where-Object { $_ -match '^\s*url:\s*(\S+)' } | Select-Object -First 1
    if ($line -match 'url:\s*(\S+)') { return $Matches[1] }
  }
  return $DefaultFeed
}

function Get-Sha512Base64([string]$Path) {
  $sha = [System.Security.Cryptography.SHA512]::Create()
  $fs = [IO.File]::OpenRead($Path)
  try { return [Convert]::ToBase64String($sha.ComputeHash($fs)) } finally { $fs.Close(); $sha.Dispose() }
}

# 从官方更新源拉取最新安装包并用 7-Zip 解包，返回解包后的程序目录（只读源）
function Get-FetchedSource {
  $feed = Get-FeedUrl
  $manifestUrl = "$($feed.TrimEnd('/'))/latest-x64-win.yml"
  Write-Step "拉取官方更新清单: $manifestUrl"
  try {
    $text = (Invoke-WebRequest -Uri $manifestUrl -UseBasicParsing -TimeoutSec 60).Content
    if ($text -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($text) }
  } catch {
    Write-Warn "清单拉取失败: $($_.Exception.Message)"
    return $null
  }
  $url = $null; $sha512 = $null; $size = $null; $version = $null
  foreach ($line in ($text -split "`r?`n")) {
    if ($line -match '^version:\s*(\S+)') { $version = $Matches[1] }
    elseif (-not $url -and $line -match '^\s*-\s*url:\s*(\S+)') { $url = $Matches[1] }
    elseif ($line -match '^\s*sha512:\s*(\S+)') { if (-not $sha512) { $sha512 = $Matches[1] } }
    elseif ($line -match '^\s*size:\s*(\d+)') { if (-not $size) { $size = [long]$Matches[1] } }
  }
  if (-not $url -or -not $sha512) {
    Write-Warn "清单未包含安装包地址（version=$version），回退本机官方源"
    return $null
  }
  $sevenZip = Find-SevenZip
  if (-not $sevenZip) {
    Write-Warn '未找到 7-Zip（https://www.7-zip.org），无法解包安装包，回退本机官方源'
    return $null
  }
  New-Item -ItemType Directory -Force $CacheDir | Out-Null
  $exe = Join-Path $CacheDir ([IO.Path]::GetFileName(([Uri]$url).AbsolutePath))
  if ((Test-Path $exe) -and ((Get-Sha512Base64 $exe) -eq $sha512)) {
    Write-Ok "安装包已缓存: $exe"
  } else {
    Write-Step "下载官方安装包 v$version ($([math]::Round($size / 1MB, 1)) MB)"
    $tmp = "$exe.part"
    Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
    if ((Get-Sha512Base64 $tmp) -ne $sha512) { Remove-Item $tmp -Force; throw '安装包 SHA-512 校验失败' }
    Move-Item -Force $tmp $exe
    Write-Ok "SHA-512 校验通过: $exe"
  }
  $extract = Join-Path $CacheDir "extract-$version"
  if (-not (Test-Path (Join-Path $extract 'Antigravity.exe'))) {
    if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
    $nsis = Join-Path $CacheDir "nsis-$version"
    if (Test-Path $nsis) { Remove-Item -Recurse -Force $nsis }
    New-Item -ItemType Directory -Force $nsis | Out-Null
    Write-Step '7-Zip 解包安装包（不安装官方客户端）'
    & $sevenZip x -y -o"$nsis" $exe | Out-Null
    $app7z = Get-ChildItem $nsis -Recurse -Filter 'app-64.7z' | Select-Object -First 1
    if (-not $app7z) { throw '安装包内未找到 app-64.7z' }
    New-Item -ItemType Directory -Force $extract | Out-Null
    & $sevenZip x -y -o"$extract" $app7z.FullName | Out-Null
    Remove-Item -Recurse -Force $nsis
  }
  if (-not (Test-Path (Join-Path $extract 'Antigravity.exe'))) { throw '解包结果缺少 Antigravity.exe' }
  Write-Ok "只读源: $extract (v$version)"
  return $extract
}

$script:Node = Find-Node

# ---------------------------------------------------------------------------
# 计划任务
# ---------------------------------------------------------------------------
if ($UnregisterAutoPatch) {
  Write-Step '移除计划任务'
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Ok "已移除 $TaskName"
  } else { Write-Warn "$TaskName 不存在" }
  return
}
if ($AutoPatch) {
  Write-Step "注册计划任务 $TaskName（登录时自动修补）"
  $action = New-ScheduledTaskAction -Execute $script:Node -Argument "`"$UnlockJs`" patch --quiet" -WorkingDirectory $ScriptDir
  $trigger = New-ScheduledTaskTrigger -AtLogOn
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable
  $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'antigravity-hakimi: Antigravity / 哈基米 language_server.exe 地区解锁自动重打' -Force | Out-Null
  Write-Ok '已注册。若 language_server.exe 正在运行会因文件占用而跳过，请退出客户端后在任务计划程序中手动运行一次。'
  return
}

# ---------------------------------------------------------------------------
# 只读状态 / 还原
# ---------------------------------------------------------------------------
if ($Status -or $Restore) {
  $bins = @()
  $bins += Get-TargetBins $OfficialDir
  $bins += Get-TargetBins $HakimiDir
  if ($Status) {
    Write-Step '检查所有目标'
    if ($bins.Count -gt 0) {
      $args2 = @('status'); foreach ($b in $bins) { $args2 += @('--binary', $b) }
      Invoke-Unlock $args2 | Out-Null
    } else { Invoke-Unlock @('status') | Out-Null }
  } else {
    Write-Step '从备份还原官方原件'
    foreach ($b in $bins) { $rc = Invoke-Unlock @('restore', '--binary', $b); if ($rc -ne 0) { Write-Warn "还原 $b 返回 $rc（文件被占用）" } }
  }
  return
}

# ---------------------------------------------------------------------------
# 确定只读官方源
# ---------------------------------------------------------------------------
$SourceDir = $null
if ($FetchLatest) { $SourceDir = Get-FetchedSource }
if (-not $SourceDir) {
  if (-not (Test-Path $OfficialDir)) {
    throw "找不到官方 Antigravity 安装目录: $OfficialDir。请先安装官方客户端（https://antigravity.google/download），或加 -FetchLatest（需要 7-Zip）从官方更新源拉取。"
  }
  $SourceDir = $OfficialDir
}
if ($StopProcesses) { Write-Step '结束运行中的客户端进程'; Stop-HakimiProcesses }

# ---------------------------------------------------------------------------
# 原地修补官方目录
# ---------------------------------------------------------------------------
if ($Official) {
  if (-not (Test-Path $DefaultOfficialDir)) { throw "原地修补需要本机官方安装目录: $DefaultOfficialDir" }
  Write-Step "原地修补官方安装目录（备份为 .hakimi.orig）: $OfficialDir"
  foreach ($b in (Get-TargetBins $OfficialDir)) { $rc = Invoke-Unlock @('patch', '--binary', $b); if ($rc -ne 0) { Write-Warn "修补返回码 $rc（文件被占用或模式未命中），详见上方输出" } }
  Write-Host "`n完成。请重启 Antigravity 使补丁生效。官方自动更新会覆盖补丁，可运行 .\build-hakimi.ps1 -AutoPatch 注册登录自动重打。" -ForegroundColor Cyan
  return
}

# ---------------------------------------------------------------------------
# 构建独立哈基米副本
# ---------------------------------------------------------------------------
Write-Step "以只读官方源同步到独立副本: $SourceDir -> $HakimiDir"
$needCopy = -not (Test-Path $HakimiExe)
if ($Sync -and (Test-Path $HakimiDir)) {
  & robocopy $SourceDir $HakimiDir /MIR /XF '*.hakimi.orig' /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
  if ($LASTEXITCODE -ge 8) { throw "robocopy 失败，退出码 $LASTEXITCODE" }
} elseif ($needCopy) {
  & robocopy $SourceDir $HakimiDir /E /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
  if ($LASTEXITCODE -ge 8) { throw "robocopy 失败，退出码 $LASTEXITCODE" }
} else {
  Write-Warn '副本已存在，跳过复制（需要跟进官方升级请加 -Sync）'
}
Write-Ok '官方目录保持只读未修改'

$uninstaller = Join-Path $HakimiDir 'Uninstall Antigravity.exe'
if (Test-Path $uninstaller) {
  Remove-Item -Force $uninstaller
  Write-Ok '已移除副本内的官方卸载程序（它和官方客户端共用卸载信息；删除哈基米请直接删除目录）'
}

Write-Step '修补副本内的 language_server.exe（账号地区 / Free-tier 解锁）'
foreach ($b in (Get-TargetBins $HakimiDir)) { $rc = Invoke-Unlock @('patch', '--binary', $b); if ($rc -ne 0) { Write-Warn "修补返回码 $rc（文件被占用或模式未命中），详见上方输出" } }

Write-Step '禁用副本内的官方自动更新（避免覆盖补丁；升级请用 -Sync 或 -FetchLatest -Sync）'
$upd = Join-Path $HakimiDir 'resources\app-update.yml'
if (Test-Path $upd) {
  Move-Item -Force $upd "$upd.disabled"
  Write-Ok 'app-update.yml -> app-update.yml.disabled'
} else { Write-Ok '已是禁用状态' }

if (-not $NoShortcuts) {
  Write-Step '创建快捷方式'
  New-Shortcut $HakimiExe '哈基米' ([Environment]::GetFolderPath('Desktop'))
  New-Shortcut $HakimiExe '哈基米' (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')
}

if (-not $NoLaunch) {
  Write-Step '启动哈基米'
  Start-Process -FilePath $HakimiExe -WorkingDirectory $HakimiDir
}

Write-Host "`n完成。哈基米与官方客户端共享 Google 登录态与历史会话；建议同一时间只运行其中一个。" -ForegroundColor Cyan
