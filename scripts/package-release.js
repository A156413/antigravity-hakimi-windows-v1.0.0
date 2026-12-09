#!/usr/bin/env node
'use strict';

/**
 * 打包「纯源码」发布包：antigravity-hakimi-windows-<version>.zip + SHA256SUMS.txt
 * （与上游 cli117/antigravity-hakimi 的发布形式一致：仓库不包含任何 Google 的二进制文件，
 *   使用者本机运行 install-hakimi.bat / build-hakimi.ps1 时才从本机官方安装或官方更新源获取程序文件）。
 *
 * 用法：node scripts/package-release.js [--out dist-release]
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const INCLUDE_FILES = [
  'build-hakimi.ps1',
  'install-hakimi.bat',
  'package.json',
  'README.md',
  'LICENSE',
  'scripts/hakimi-unlock.js',
  'scripts/package-release.js',
  'test/unlock.test.js',
  'tools/gope-analyze.py',
];

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

function parseArgs(argv) {
  const opts = { outDir: path.join(ROOT, 'dist-release') };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
  }
  return opts;
}

function packageRelease(opts) {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const bundleName = `antigravity-hakimi-windows-v${pkg.version}`;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-release-'));
  const stageRoot = path.join(workDir, bundleName);
  fs.mkdirSync(stageRoot, { recursive: true });
  fs.mkdirSync(opts.outDir, { recursive: true });

  try {
    for (const rel of INCLUDE_FILES) {
      const src = path.join(ROOT, rel);
      if (!fs.existsSync(src)) throw new Error(`缺少发布文件: ${rel}`);
      const dst = path.join(stageRoot, rel);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(src, dst);
    }
    const zipPath = path.join(opts.outDir, `${bundleName}.zip`);
    if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);
    const esc = (s) => String(s).replace(/'/g, "''");
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-Command',
        `Compress-Archive -Path '${esc(stageRoot)}' -DestinationPath '${esc(zipPath)}' -CompressionLevel Optimal`,
      ],
      { stdio: 'pipe', windowsHide: true },
    );
    const zipSha = sha256File(zipPath);
    fs.writeFileSync(path.join(opts.outDir, 'SHA256SUMS.txt'), `${zipSha}  ${path.basename(zipPath)}\n`, 'utf8');
    return { ok: true, zipPath, zipSize: fs.statSync(zipPath).size, zipSha256: zipSha };
  } finally {
    try {
      fs.rmSync(workDir, { recursive: true, force: true });
    } catch {}
  }
}

if (require.main === module) {
  console.log(JSON.stringify(packageRelease(parseArgs(process.argv.slice(2))), null, 2));
}

module.exports = { packageRelease };
