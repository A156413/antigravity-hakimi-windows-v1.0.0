# antigravity-hakimi-windows（哈基米 · Windows 版）

> 面向 **Windows 10 / 11 x64**，以本机官方 Antigravity 安装（或官方更新源）为只读源，构建独立解锁版桌面客户端 **`%LOCALAPPDATA%\Programs\Hakimi`（哈基米）**。与官方客户端共享 Google 登录态、历史对话与设置，同时严格保持官方 `%LOCALAPPDATA%\Programs\Antigravity` 只读不改。
>
> 本项目是 [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi)（macOS Apple Silicon 版）核心功能「账号地区 / Free-tier 解锁」的 Windows 移植，仓库**不包含任何 Google 的二进制文件**，运行构建脚本时才从本机官方安装或官方更新源获取。

---

## 核心特性

1. **账号地区 / Free-tier 自适应解锁**
   - [`scripts/hakimi-unlock.js`](scripts/hakimi-unlock.js) 解析 PE32+ 头与 Go `.pclntab` 符号表，定位 `authclient.checkFreeTierEligibility` / `authclient.ValidateAndOnboardAccount`，按 x86-64 指令特征自适应匹配 `"free-tier"` 限制循环并改写跳转，不依赖写死 SHA-256 或固定偏移。
   - 自动区分 `allowedTiers` 循环（命中即返回 nil）与 `ineligibleTiers` 循环（命中即返回「地区不支持」错误），只有恰好命中一处、且 allowed 循环未被改动时才写入；写入后重新分析自检。
   - 同时支持新版独立函数布局与旧版内联布局，覆盖桌面版 `language_server.exe` 与 `agy` CLI / VSCode 扩展后端 `agy.exe`。
2. **官方原版只读隔离**
   - 默认只复制官方目录到独立副本，仅修改副本内的 `resources\bin\language_server.exe`；修补前自动备份为 `language_server.exe.hakimi.orig`，可一键还原。
   - 副本保留内部应用标识与数据目录，与官方客户端共享登录态；副本内 `app-update.yml` 改名为 `.disabled`，关闭副本的官方自动更新，避免补丁被覆盖。
3. **一键构建、快捷方式与自动重打**
   - 双击 `install-hakimi.bat`（或运行 `build-hakimi.ps1`）一步完成：复制 → 解锁 → 关闭副本自动更新 → 桌面 / 开始菜单快捷方式 → 启动。
   - `-Sync` 跟进官方升级；`-FetchLatest` 可从官方更新源拉取最新安装包（校验 SHA-512，需 7-Zip 解包，不安装官方客户端）。
   - `-AutoPatch` 注册登录时自动修补的计划任务，适合直接对官方安装目录打补丁（`-Official`）的场景。

---

## 安全与隔离设计

- **官方目录只读**：构建、同步、创建快捷方式全链路只读取 `%LOCALAPPDATA%\Programs\Antigravity`，所有写入目标均为哈基米副本目录，并拒绝把副本目录指向官方目录。
- **最小改动**：补丁只改写 `language_server.exe` 中的一条跳转指令（2 个字节），不修改任何提示词、会话消息或网络请求。
- **备份与还原**：首次修补前保存官方原件，`-Restore` 从备份逐字节还原。
- **数字签名说明**：主程序 `Antigravity.exe` 保留有效的 Google 签名；打过补丁的 `language_server.exe` 签名会失效，Windows SmartScreen / 杀毒软件可能提示，属预期现象。

---

## 快速使用

### 1. 一键安装哈基米

```powershell
# 双击 install-hakimi.bat，或在 PowerShell 中：
powershell -ExecutionPolicy Bypass -File .\build-hakimi.ps1
```

脚本自动完成：复制官方安装到 `%LOCALAPPDATA%\Programs\Hakimi` → 解锁副本内 `language_server.exe` → 关闭副本自动更新 → 创建「哈基米」快捷方式 → 启动。

### 2. 常用操作

```powershell
# 只读检查官方 / 哈基米 / agy CLI 的解锁状态
node scripts/hakimi-unlock.js status

# 官方升级后，用最新官方文件同步哈基米副本并重新修补
powershell -ExecutionPolicy Bypass -File .\build-hakimi.ps1 -Sync -StopProcesses

# 从官方更新源拉取最新安装包作为只读源（需要 7-Zip）
powershell -ExecutionPolicy Bypass -File .\build-hakimi.ps1 -FetchLatest -Sync -StopProcesses

# 直接原地修补官方安装目录（自动备份），并注册登录自动重打
powershell -ExecutionPolicy Bypass -File .\build-hakimi.ps1 -Official
powershell -ExecutionPolicy Bypass -File .\build-hakimi.ps1 -AutoPatch

# 解锁 VSCode 扩展后端 / agy CLI
node scripts/hakimi-unlock.js patch --binary "$env:USERPROFILE\.gemini\bin\agy.exe"

# 还原为官方原件
powershell -ExecutionPolicy Bypass -File .\build-hakimi.ps1 -Restore
node scripts/hakimi-unlock.js restore --binary "$env:USERPROFILE\.gemini\bin\agy.exe"
```

### 3. 构建参数说明

```text
build-hakimi.ps1 [选项]
  -FetchLatest            从官方更新源拉取最新安装包（校验 SHA-512，7-Zip 解包，不安装官方客户端）；
                          失败时自动回退本机官方安装
  -Sync                   以官方源重新镜像同步哈基米副本（用于官方升级后跟进）
  -Official               直接原地修补官方安装目录（备份为 language_server.exe.hakimi.orig）
  -Status                 只读检查所有目标状态
  -Restore                从 .hakimi.orig 备份还原官方原件
  -AutoPatch              注册登录时自动修补的计划任务 HakimiAutoPatch
  -UnregisterAutoPatch    移除计划任务 HakimiAutoPatch
  -NoLaunch               构建完成后不自动启动哈基米
  -NoShortcuts            不创建桌面 / 开始菜单快捷方式
  -StopProcesses          构建前自动结束运行中的 Antigravity / 哈基米 / language_server.exe
  -Source <dir>           显式指定官方 Antigravity 安装目录（默认 %LOCALAPPDATA%\Programs\Antigravity）
  -Destination <dir>      显式指定哈基米副本目录（默认 %LOCALAPPDATA%\Programs\Hakimi）
```

```text
node scripts/hakimi-unlock.js <status|patch|restore|analyze> [--binary <path>]... [--json] [--quiet]
  status    只读检查（默认自动发现本机目标）
  patch     备份并修补所有未解锁目标（备份为 <file>.hakimi.orig）
  restore   从备份还原官方原件
  analyze   仅分析显式给出的文件
```

---

## 开发与测试

```powershell
# 运行全部单元测试（手工汇编的 PE32+ 夹具 + 本机官方二进制只读自检）
npm test

# 打包纯源码发布包 dist-release\antigravity-hakimi-windows-v<version>.zip + SHA256SUMS.txt
npm run package
```

## 目录结构

- `install-hakimi.bat`：双击入口，调用 `build-hakimi.ps1`
- `build-hakimi.ps1`：一键构建脚本（只读复制官方源 → 地区解锁 → 关闭副本自动更新 → 快捷方式 → 启动；支持 `-FetchLatest` / `-Sync` / `-Official` / `-Status` / `-Restore` / `-AutoPatch`）
- `scripts/hakimi-unlock.js`：零依赖地区解锁引擎与 CLI（PE32+ 解析、Go `.pclntab` 扫描、x86-64 指令模式匹配、备份 / 修补 / 还原 / 自检、目标自动发现）
- `scripts/package-release.js`：打包纯源码发布包并生成 `SHA256SUMS.txt`
- `test/unlock.test.js`：单元测试
- `tools/gope-analyze.py`：只读反汇编辅助（需 `pip install capstone`），新版指令模式变化时用于核对匹配逻辑

## 致谢与上游项目

- **上游项目**：[cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi)（macOS Apple Silicon 独立 `哈基米.app` 构建工具）。本项目仅移植其地区解锁核心到 Windows x64，并沿用「官方目录只读、独立副本、不随仓库分发任何 Google 二进制」的设计原则。
