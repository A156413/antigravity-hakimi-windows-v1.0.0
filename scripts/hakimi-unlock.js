#!/usr/bin/env node
'use strict';
/**
 * antigravity-hakimi · Windows 地区解锁工具（零依赖，Node.js >= 18）
 *
 * 移植自 cli117/antigravity-hakimi（macOS Apple Silicon）的
 * payload/dist/meter-region-unlock.js + binary-utils.js，针对 Windows x64 的
 * Go 语言服务器 language_server.exe / agy.exe（PE32+ amd64）重新实现：
 *
 *   1. 解析 PE32+ 头，定位 .text 段；
 *   2. 扫描 Go .pclntab（Go 1.18+ 0xFFFFFFF0 / Go 1.20+ 0xFFFFFFF1），
 *      定位 authclient.checkFreeTierEligibility / authclient.ValidateAndOnboardAccount；
 *   3. 在函数体内自适应匹配 Go 编译器为
 *          for _, tier := range ineligibleTiers { if tier == "free-tier" { return <不支持地区错误> } }
 *      生成的 x86-64 指令序列：
 *          cmp  rLen, 9              ; len("free-tier")
 *          jne  <next iteration>
 *          movabs r, "free-tie"
 *          cmp  [rStr], r
 *          jne  <next iteration>
 *          cmp  byte [rStr+8], 'r'
 *          jne  <next iteration>
 *          <match body>
 *      并区分 allowedTiers 循环（命中后直接 return nil）与 ineligibleTiers 循环（命中后构造错误）；
 *   4. 把 ineligibleTiers 循环的 len 比较 jne 改写为无条件 jmp，使其永远跳过 "free-tier"，
 *      不依赖写死 SHA-256 或固定偏移。
 *
 * 用法：
 *   node hakimi-unlock.js status  [--binary <path>]... [--json]
 *   node hakimi-unlock.js patch   [--binary <path>]... [--json] [--quiet]
 *   node hakimi-unlock.js restore [--binary <path>]... [--json] [--quiet]
 *   node hakimi-unlock.js analyze <path> [--json]
 *
 * 不传 --binary 时自动发现本机 Antigravity 桌面版 language_server.exe 与 agy CLI。
 * patch 前自动备份为 <file>.hakimi.orig（仅首次生成，始终保留官方原件），restore 时还原。
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const TOOL_VERSION = '1.0.0';
const BACKUP_SUFFIX = '.hakimi.orig';
const TARGET_FUNCS = [
  'authclient.checkFreeTierEligibility',
  'authclient.ValidateAndOnboardAccount',
];
const FREE_TIER_QWORD = Buffer.from('667265652d746965', 'hex'); // "free-tie" (LE)
const FREE_TIER_BYTES = Buffer.from('free-tier', 'ascii');

// ---------------------------------------------------------------------------
// PE32+ 解析
// ---------------------------------------------------------------------------

const PE_MACHINE_AMD64 = 0x8664;
const PE_MACHINE_ARM64 = 0xaa64;

function parsePe64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 0x40) throw new Error('目标文件过小，不是有效的 PE 可执行文件');
  if (buf[0] !== 0x4d || buf[1] !== 0x5a) throw new Error('不是 PE (MZ) 可执行文件');
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff < 0x40 || peOff + 24 > buf.length || buf.readUInt32LE(peOff) !== 0x00004550) {
    throw new Error('PE 头签名无效');
  }
  const coff = peOff + 4;
  const machine = buf.readUInt16LE(coff);
  const numSections = buf.readUInt16LE(coff + 2);
  const sizeOfOptionalHeader = buf.readUInt16LE(coff + 16);
  const optOff = coff + 20;
  if (optOff + 32 > buf.length) throw new Error('PE Optional Header 超出文件边界');
  const optMagic = buf.readUInt16LE(optOff);
  if (optMagic !== 0x20b) throw new Error(`仅支持 PE32+ (64 位) 可执行文件 (magic=0x${optMagic.toString(16)})`);
  const imageBase = Number(buf.readBigUInt64LE(optOff + 24));
  const arch = machine === PE_MACHINE_AMD64 ? 'x86-64' : machine === PE_MACHINE_ARM64 ? 'arm64' : null;
  if (!arch) throw new Error(`不支持的 PE 架构 machine=0x${machine.toString(16)}`);

  const secOff = optOff + sizeOfOptionalHeader;
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const off = secOff + i * 40;
    if (off + 40 > buf.length) break;
    sections.push({
      name: buf.subarray(off, off + 8).toString('ascii').replace(/\0.*$/, ''),
      vsize: buf.readUInt32LE(off + 8),
      va: buf.readUInt32LE(off + 12),
      rawSize: buf.readUInt32LE(off + 16),
      rawPtr: buf.readUInt32LE(off + 20),
    });
  }
  const text = sections.find((s) => s.name === '.text');
  if (!text) throw new Error('PE 缺少 .text 代码段');
  return { machine, arch, imageBase, sections, text };
}

function peVaToFileOffset(pe, va) {
  const rva = va - pe.imageBase;
  if (!Number.isFinite(rva) || rva < 0) return -1;
  for (const s of pe.sections) {
    if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rawSize)) {
      const delta = rva - s.va;
      return delta < s.rawSize ? s.rawPtr + delta : -1;
    }
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Go .pclntab 扫描
// ---------------------------------------------------------------------------

function readCString(buf, start, maxLen = 2048) {
  if (start < 0 || start >= buf.length) return '';
  let end = buf.indexOf(0, start);
  if (end < 0 || end - start > maxLen) end = Math.min(buf.length, start + maxLen);
  return buf.subarray(start, end).toString('utf8');
}

function isGoMagic(buf, off) {
  // 校验 pcHeader 里的指针大小与 nfunc/nfiles 合理性，减少误报
  const ptrSize = buf[off + 7];
  if (ptrSize !== 4 && ptrSize !== 8) return false;
  if (off + 8 + ptrSize * 8 > buf.length) return false;
  const nfunc = Number(buf.readBigUInt64LE(off + 8));
  const nfiles = Number(buf.readBigUInt64LE(off + 8 + ptrSize));
  return nfunc >= 1 && nfunc < 5000000 && nfiles >= 0 && nfiles < 1000000;
}

/**
 * 扫描 Go .pclntab，返回 { pclnOff, nfunc, textStart, funcs: { suffix: fn } }
 * @param {Buffer} buf
 * @param {object} pe
 * @param {string[]} suffixes
 */
function scanPclntab(buf, pe, suffixes) {
  // pcHeader: magic(4) pad(2) minLC(1) ptrSize(1)；Go 1.20+ 0xFFFFFFF1，Go 1.18/1.19 0xFFFFFFF0；minLC 1 或 4
  const patterns = [];
  for (const magicByte of [0xf1, 0xf0]) {
    for (const minLC of [1, 4]) {
      for (const ptrSize of [8, 4]) {
        patterns.push(Buffer.from([magicByte, 0xff, 0xff, 0xff, 0, 0, minLC, ptrSize]));
      }
    }
  }
  let pos = 0;
  while (pos < buf.length - 72) {
    let pclnOff = -1;
    for (const pat of patterns) {
      const i = buf.indexOf(pat, pos);
      if (i >= 0 && (pclnOff < 0 || i < pclnOff)) pclnOff = i;
    }
    if (pclnOff < 0) break;
    pos = pclnOff + 8;
    if (pclnOff + 72 > buf.length || !isGoMagic(buf, pclnOff)) continue;

    const nfunc = Number(buf.readBigUInt64LE(pclnOff + 8));
    const textStart = Number(buf.readBigUInt64LE(pclnOff + 24));
    const fnOff = Number(buf.readBigUInt64LE(pclnOff + 32));
    const pclnOffset = Number(buf.readBigUInt64LE(pclnOff + 64));
    if (!(pclnOffset > 0 && fnOff > 0)) continue;
    const functab = pclnOff + pclnOffset;
    const fnname = pclnOff + fnOff;
    if (functab + (nfunc + 1) * 8 > buf.length || fnname >= buf.length) continue;

    // pclntab 中的 entryoff 相对于 textStart；Windows PE 上 Go 链接器把 textStart 写成 0，
    // 此时直接相对 .text 段的文件偏移。
    let textFileOff;
    if (textStart) {
      const mapped = peVaToFileOffset(pe, textStart);
      if (mapped < 0) continue;
      textFileOff = mapped;
    } else {
      textFileOff = pe.text.rawPtr;
    }

    const funcs = Object.create(null);
    let found = 0;
    for (let k = 0; k < nfunc; k++) {
      const entryOff = buf.readUInt32LE(functab + k * 8);
      const funcOff = buf.readUInt32LE(functab + k * 8 + 4);
      const fo = functab + funcOff;
      if (fo + 8 > buf.length) continue;
      const nameOff = buf.readInt32LE(fo + 4);
      if (nameOff < 0 || fnname + nameOff >= buf.length) continue;
      const name = readCString(buf, fnname + nameOff);
      for (const suf of suffixes) {
        if (funcs[suf]) continue;
        if (name === suf || name.endsWith('/' + suf) || name.endsWith('.' + suf)) {
          const nextEntryOff = buf.readUInt32LE(functab + (k + 1) * 8);
          const size = nextEntryOff > entryOff ? nextEntryOff - entryOff : 0;
          funcs[suf] = {
            name,
            entryOff,
            size,
            fnStart: textFileOff + entryOff,
            fnEnd: textFileOff + nextEntryOff,
          };
          found++;
        }
      }
      if (found >= suffixes.length) break;
    }
    return { pclnOff, nfunc, textStart, textFileOff, funcs };
  }
  return { pclnOff: -1, funcs: Object.create(null) };
}

// ---------------------------------------------------------------------------
// x86-64 指令模式分析
// ---------------------------------------------------------------------------

const isRex = (b) => (b & 0xf0) === 0x40;

/** 解码 off 处的 jcc / jmp；返回 { len, kind:'jcc'|'jmp', cond, target, form } 或 null */
function decodeJump(buf, off, limit) {
  if (off + 2 > limit) return null;
  const b0 = buf[off];
  if (b0 === 0x0f && off + 6 <= limit && buf[off + 1] >= 0x80 && buf[off + 1] <= 0x8f) {
    return { len: 6, kind: 'jcc', cond: buf[off + 1] & 0x0f, target: off + 6 + buf.readInt32LE(off + 2), form: 'near' };
  }
  if (b0 === 0x90 && buf[off + 1] === 0xe9 && off + 6 <= limit) {
    // 已修补形态：nop ; jmp rel32（nop 占原 0f，jmp 占原 85，rel32 原样保留）
    return { len: 6, kind: 'jmp', target: off + 6 + buf.readInt32LE(off + 2), form: 'nop-jmp32' };
  }
  if (b0 === 0xe9 && off + 5 <= limit) {
    return { len: 5, kind: 'jmp', target: off + 5 + buf.readInt32LE(off + 1), form: 'jmp32' };
  }
  if (b0 >= 0x70 && b0 <= 0x7f) {
    return { len: 2, kind: 'jcc', cond: b0 & 0x0f, target: off + 2 + buf.readInt8(off + 1), form: 'short' };
  }
  if (b0 === 0xeb) {
    return { len: 2, kind: 'jmp', target: off + 2 + buf.readInt8(off + 1), form: 'jmp8' };
  }
  return null;
}

const COND_NE = 0x5;

/** 匹配 `cmp r64, 9`，返回指令长度或 0 */
function matchCmpLen9(buf, p, fnStart) {
  // 48/49 83 f8+r 09  (REX.W, /7 cmp, imm8=9)
  if ((buf[p] === 0x48 || buf[p] === 0x49) && buf[p + 1] === 0x83 && (buf[p + 2] & 0xf8) === 0xf8 && buf[p + 3] === 0x09) {
    return 4;
  }
  // 无 REX 的 32 位形式（极少见），前一字节不能是 REX 前缀
  if (buf[p] === 0x83 && (buf[p + 1] & 0xf8) === 0xf8 && buf[p + 2] === 0x09) {
    if (p > fnStart && isRex(buf[p - 1])) return 0;
    return 3;
  }
  return 0;
}

/**
 * 跳过 Go 汇编器为对齐插入的 nop 填充（0x90 / 66 90 / 0f 1f /0 [SIB] [disp8|disp32]），
 * 返回第一个非 nop 指令的偏移。
 */
function skipNops(buf, off, limit) {
  let p = off;
  while (p < limit) {
    const b0 = buf[p];
    if (b0 === 0x90) {
      p += 1;
      continue;
    }
    if (b0 === 0x66 && buf[p + 1] === 0x90) {
      p += 2;
      continue;
    }
    if (b0 === 0x0f && buf[p + 1] === 0x1f) {
      const modrm = buf[p + 2];
      if ((modrm & 0x38) !== 0) break; // 仅 /0 形式
      const mod = modrm & 0xc0;
      const rm = modrm & 7;
      let len = 3;
      if (mod === 0 && rm === 4) len += 1; // SIB
      if (mod === 0 && rm === 5) len += 4; // rip-rel disp32
      else if (mod === 0x40) len += 1;
      else if (mod === 0x80) len += 4;
      p += len;
      continue;
    }
    break;
  }
  return p;
}

/** 匹配 movabs r64, "free-tie"，返回 { end, reg } 或 null */
function matchMovabsFreeTie(buf, q, limit) {
  if (q + 10 > limit) return null;
  if ((buf[q] & 0xf8) !== 0x48 || (buf[q + 1] & 0xf8) !== 0xb8) return null;
  if (!buf.subarray(q + 2, q + 10).equals(FREE_TIER_QWORD)) return null;
  return { end: q + 10, reg: ((buf[q] & 1) << 3) | (buf[q + 1] & 7) };
}

/** 匹配 `cmp [r2], r1`（39 /r, mod=00, 无 SIB/riprel），返回结束偏移或 -1 */
function matchCmpMemReg(buf, q, limit) {
  let off = q;
  if (off < limit && isRex(buf[off])) off++;
  if (off + 3 > limit || buf[off] !== 0x39) return -1;
  const modrm = buf[off + 1];
  if ((modrm & 0xc0) !== 0 || (modrm & 7) === 4 || (modrm & 7) === 5) return -1;
  return off + 2;
}

/** 匹配 `cmp byte [r+8], 0x72`，返回结束偏移或 -1 */
function matchCmpByteR(buf, q, limit) {
  let off = q;
  while (off < limit && isRex(buf[off])) off++;
  if (off + 4 > limit || buf[off] !== 0x80) return -1;
  const modrm = buf[off + 1];
  if ((modrm & 0xc0) !== 0x40 || (modrm & 0x38) !== 0x38 || (modrm & 7) === 4) return -1;
  if (buf[off + 2] !== 0x08 || buf[off + 3] !== 0x72) return -1;
  return off + 4;
}

/** 在 [start, limit) 内寻找 `xor eax,eax` 后紧跟 `leave; ret` 或 `ret` 的早返回 */
function isEarlyReturnNil(buf, start, fnEnd) {
  let pos = skipNops(buf, start, fnEnd);
  if (pos + 5 <= fnEnd) {
    const j = decodeJump(buf, pos, fnEnd);
    if (j && j.kind === 'jmp' && j.target >= start && j.target < fnEnd) pos = skipNops(buf, j.target, fnEnd);
  }
  const limit = Math.min(fnEnd, pos + 0x20);
  let hasZeroEax = false;
  let p = pos;
  while (p < limit) {
    const b0 = buf[p];
    if (b0 === 0xe8 || b0 === 0xff) return false; // call / indirect call
    if (b0 === 0x31 && buf[p + 1] === 0xc0) {
      hasZeroEax = true;
      p += 2;
      continue;
    }
    if (b0 === 0xc9 && buf[p + 1] === 0xc3) return hasZeroEax;
    if (b0 === 0xc3) return hasZeroEax;
    if (b0 === 0x48 && buf[p + 1] === 0x83 && (buf[p + 2] & 0xf8) === 0xc4 && buf[p + 3] === 0x08) {
      p += 4; // add rsp, 8
      continue;
    }
    if (b0 === 0x5d) {
      p += 1; // pop rbp
      continue;
    }
    return false;
  }
  return false;
}

/**
 * 在函数 [fnStart, fnEnd) 中自适应匹配 free-tier 分支。
 * 返回候选列表：[{ p, jOff, jLen, state, target, tailEnd, loopInc, isEarlyReturn, hasMatchBody }]
 */
function findX64FreeTierLoops(buf, fnStart, fnEnd) {
  const out = [];
  const seen = new Set();
  for (let p = fnStart; p + 4 <= fnEnd; p++) {
    const cmpLen = matchCmpLen9(buf, p, fnStart);
    if (!cmpLen) continue;
    const jOff = p + cmpLen;
    if (seen.has(jOff)) continue;
    const br = decodeJump(buf, jOff, fnEnd);
    if (!br) continue;
    if (br.kind === 'jcc' && br.cond !== COND_NE) continue;
    if (br.target < fnStart || br.target >= fnEnd) continue;

    // 分支后 32 字节内应出现 movabs "free-tie"
    let mov = null;
    for (let q = jOff + br.len; q < Math.min(fnEnd, jOff + br.len + 32); q++) {
      mov = matchMovabsFreeTie(buf, q, fnEnd);
      if (mov) break;
    }
    if (!mov) continue;

    // cmp [rStr], r ; jne X ; cmp byte [rStr+8], 'r' ; jne X   （指令之间允许对齐 nop）
    const c1 = matchCmpMemReg(buf, skipNops(buf, mov.end, fnEnd), fnEnd);
    if (c1 < 0) continue;
    const j1 = decodeJump(buf, c1, fnEnd);
    if (!j1 || j1.kind !== 'jcc' || j1.cond !== COND_NE) continue;
    const c2 = matchCmpByteR(buf, skipNops(buf, j1.len + c1, fnEnd), fnEnd);
    if (c2 < 0) continue;
    const j2 = decodeJump(buf, c2, fnEnd);
    if (!j2 || j2.kind !== 'jcc' || j2.cond !== COND_NE) continue;
    if (j1.target !== j2.target || j1.target < fnStart || j1.target >= fnEnd) continue;

    const tailEnd = c2 + j2.len;
    const loopInc = j1.target;
    const isEarlyReturn = isEarlyReturnNil(buf, tailEnd, fnEnd);
    const hasMatchBody = !isEarlyReturn && loopInc < p && tailEnd < fnEnd;
    seen.add(jOff);
    out.push({
      p,
      jOff,
      jLen: br.len,
      state: br.kind === 'jmp' ? 'patched' : 'unpatched',
      target: br.target,
      tailEnd,
      loopInc,
      isEarlyReturn,
      hasMatchBody,
    });
  }
  return out;
}

function analyzeX64Region(buf, fnStart, fnEnd, fnName) {
  const hasFreeTieConst = buf.indexOf(FREE_TIER_BYTES, fnStart) >= fnStart && buf.indexOf(FREE_TIER_BYTES, fnStart) < fnEnd;
  const loops = findX64FreeTierLoops(buf, fnStart, fnEnd);
  const ineligible = loops.filter((l) => l.hasMatchBody);
  const allowed = loops.filter((l) => l.isEarlyReturn && !l.hasMatchBody);

  if (ineligible.length === 0) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'PATTERN_NOT_FOUND',
      fnName,
      fnStart,
      fnEnd,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      error: `在 ${fnName} 中未找到 free-tier 地区限制分支，新版反重力可能已移除或重构该逻辑`,
    };
  }
  if (ineligible.length > 1) {
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      fnName,
      fnStart,
      fnEnd,
      error: `在 ${fnName} 中命中 ${ineligible.length} 处候选分支，为安全起见停止处理`,
    };
  }
  if (allowed.some((l) => l.state !== 'unpatched')) {
    return {
      ok: false,
      status: 'corrupted_allowed_tiers',
      code: 'ALLOWED_TIERS_MODIFIED',
      fnName,
      fnStart,
      fnEnd,
      error: '检测到 allowedTiers 循环被意外修改',
    };
  }

  const hit = ineligible[0];
  let patchedBytes;
  if (hit.jLen === 2) {
    patchedBytes = Buffer.from([0xeb, buf[hit.jOff + 1]]);
  } else {
    // 0f 85 rel32 -> 90 e9 rel32（rel32 不变，目标地址保持一致）
    patchedBytes = Buffer.concat([Buffer.from([0x90, 0xe9]), buf.subarray(hit.jOff + 2, hit.jOff + 6)]);
  }
  const patchedTarget = hit.jLen === 2 ? hit.jOff + 2 + patchedBytes.readInt8(1) : hit.jOff + 6 + patchedBytes.readInt32LE(2);
  if (patchedTarget !== hit.target) {
    return {
      ok: false,
      status: 'out_of_range',
      code: 'BRANCH_OUT_OF_RANGE',
      fnName,
      fnStart,
      fnEnd,
      error: '修补后的跳转目标与原分支目标不一致',
    };
  }

  return {
    ok: true,
    arch: 'x86-64',
    status: hit.state,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset: hit.p,
    branchOffset: hit.jOff,
    branchLength: hit.jLen,
    relOffsetInFn: hit.p - fnStart,
    targetOffset: hit.target,
    loopIncOffset: hit.loopInc,
    currentBytes: Buffer.from(buf.subarray(hit.jOff, hit.jOff + hit.jLen)),
    patchedBytes,
    allowedTiersCount: allowed.length,
    hasFreeTieConst,
  };
}

// ---------------------------------------------------------------------------
// 文件级分析 / 修补 / 还原
// ---------------------------------------------------------------------------

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function analyzeRegionUnlockBuffer(buf, label) {
  const sha256 = sha256Buffer(buf);
  let pe;
  try {
    pe = parsePe64(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_PE', sha256, error: e.message };
  }
  if (pe.arch !== 'x86-64') {
    return {
      ok: false,
      status: 'unsupported',
      code: 'UNSUPPORTED_PE_ARCH',
      arch: pe.arch,
      sha256,
      error: `暂不支持 ${pe.arch} PE 地区解锁（仅支持 x86-64）`,
    };
  }
  const pcln = scanPclntab(buf, pe, TARGET_FUNCS);
  if (pcln.pclnOff < 0) {
    return { ok: false, status: 'pclntab_missing', code: 'PCLNTAB_NOT_FOUND', sha256, error: '找不到 Go .pclntab 符号表，二进制可能不是 Go 程序或格式已变更' };
  }
  const candidates = TARGET_FUNCS.filter((s) => pcln.funcs[s]).map((s) => pcln.funcs[s]);
  if (candidates.length === 0) {
    return {
      ok: false,
      status: 'symbol_missing',
      code: 'SYMBOL_NOT_FOUND',
      sha256,
      error: `函数表中找不到 ${TARGET_FUNCS.join(' / ')}，新版可能已重命名或重构`,
    };
  }
  const results = candidates.map((fn) => {
    const fnStart = Math.max(pe.text.rawPtr, fn.fnStart);
    const fnEnd = Math.min(pe.text.rawPtr + pe.text.rawSize, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return { fn, res: { ok: false, status: 'pattern_missing', code: 'FUNCTION_TOO_SMALL', fnName: fn.name, error: `${fn.name} 函数体过短` } };
    }
    return { fn, res: analyzeX64Region(buf, fnStart, fnEnd, fn.name) };
  });
  const okHits = results.filter((r) => r.res.ok);
  if (okHits.length === 1) {
    return { ...okHits[0].res, format: 'PE32+', arch: 'x86-64', imageBase: pe.imageBase, pclnOff: pcln.pclnOff, nfunc: pcln.nfunc, sha256, label };
  }
  if (okHits.length > 1) {
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      sha256,
      error: `在多个候选函数 (${okHits.map((r) => r.res.fnName).join(', ')}) 中同时命中 free-tier 分支，为安全起见停止处理`,
    };
  }
  const hard = results.find((r) => r.res.code && r.res.code !== 'PATTERN_NOT_FOUND' && r.res.code !== 'FUNCTION_TOO_SMALL');
  const res = hard ? hard.res : results[0].res;
  return { ...res, sha256, label };
}

function analyzeFile(file) {
  const buf = fs.readFileSync(file);
  return analyzeRegionUnlockBuffer(buf, file);
}

function listProcessesNamed(imageName) {
  try {
    const out = execFileSync('tasklist', ['/FI', `IMAGENAME eq ${imageName}`, '/FO', 'CSV', '/NH'], { encoding: 'utf8', windowsHide: true });
    const pids = [];
    for (const line of out.split(/\r?\n/)) {
      const m = /^\s*"([^"]+)","(\d+)"/.exec(line);
      if (m && m[1].toLowerCase() === imageName.toLowerCase()) pids.push(Number(m[2]));
    }
    return pids;
  } catch {
    return [];
  }
}

function writeFileAtomic(target, data) {
  const tmp = `${target}.hakimi_tmp_${process.pid}`;
  fs.writeFileSync(tmp, data);
  try {
    fs.renameSync(tmp, target);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    const locked = err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES' || err.code === 'ENOTEMPTY');
    const pids = locked ? listProcessesNamed(path.basename(target)) : [];
    const e = new Error(
      locked
        ? `文件被占用，无法替换 ${target}${pids.length ? `（运行中的 ${path.basename(target)} PID: ${pids.join(', ')}）` : ''}。请先完全退出 Antigravity / 哈基米（包括托盘与 language_server.exe）后重试。`
        : `写入 ${target} 失败: ${err.message}`,
    );
    e.code = locked ? 'FILE_LOCKED' : err.code;
    throw e;
  }
}

function ensureBackup(file) {
  const backup = file + BACKUP_SUFFIX;
  if (!fs.existsSync(backup)) {
    fs.copyFileSync(file, backup);
  }
  return backup;
}

function patchFile(file, { quiet } = {}) {
  const before = analyzeFile(file);
  if (!before.ok) return before;
  const backup = ensureBackup(file);
  if (before.status === 'patched') {
    return { ...before, alreadyPatched: true, backup, changed: false };
  }
  const data = fs.readFileSync(file);
  before.patchedBytes.copy(data, before.branchOffset);
  const verify = analyzeRegionUnlockBuffer(data, file);
  if (!verify.ok || verify.status !== 'patched' || verify.branchOffset !== before.branchOffset) {
    return { ...before, ok: false, status: 'verify_failed', code: 'PATCH_VERIFY_FAILED', error: '修补后自检未通过，已放弃写入' };
  }
  writeFileAtomic(file, data);
  return { ...verify, alreadyPatched: false, changed: true, backup, sha256Before: before.sha256, sha256After: verify.sha256 };
}

function restoreFile(file) {
  const backup = file + BACKUP_SUFFIX;
  if (!fs.existsSync(backup)) {
    const cur = analyzeFile(file);
    return { file, restored: false, backup: null, alreadyOfficial: cur.status === 'unpatched', current: cur };
  }
  const backupBuf = fs.readFileSync(backup);
  let currentBuf = null;
  try {
    currentBuf = fs.readFileSync(file);
  } catch {}
  if (currentBuf && currentBuf.equals(backupBuf)) {
    const cur = analyzeRegionUnlockBuffer(backupBuf, file);
    return { file, restored: false, backup, alreadyOfficial: cur.status === 'unpatched', current: cur };
  }
  const cur = analyzeRegionUnlockBuffer(backupBuf, file);
  if (cur.ok && cur.status !== 'unpatched') {
    return { file, restored: false, backup, error: '备份文件本身不是未修补的官方原件，拒绝还原' };
  }
  writeFileAtomic(file, backupBuf);
  const after = analyzeFile(file);
  return { file, restored: true, backup, current: after };
}

// ---------------------------------------------------------------------------
// 目标自动发现
// ---------------------------------------------------------------------------

function discoverTargets() {
  const roots = [process.env.LOCALAPPDATA, path.join(os.homedir(), 'AppData', 'Local')].filter(Boolean);
  const candidates = [];
  const seen = new Set();
  const push = (p, kind) => {
    if (!p || seen.has(p.toLowerCase())) return;
    seen.add(p.toLowerCase());
    candidates.push({ path: p, kind });
  };
  for (const root of roots) {
    const programs = path.join(root, 'Programs');
    for (const dir of fs.existsSync(programs) ? fs.readdirSync(programs) : []) {
      if (!/^(antigravity|hakimi|哈基米)$/i.test(dir)) continue;
      push(path.join(programs, dir, 'resources', 'bin', 'language_server.exe'), dir.toLowerCase() === 'antigravity' ? 'desktop-official' : 'desktop-hakimi');
    }
  }
  const home = os.homedir();
  push(path.join(home, '.gemini', 'bin', 'agy.exe'), 'agy-cli');
  push(path.join(home, '.gemini', 'antigravity', 'bin', 'agy.exe'), 'agy-cli');
  push(path.join(home, '.antigravity', 'bin', 'agy.exe'), 'agy-cli');
  return candidates.filter((c) => {
    try {
      return fs.statSync(c.path).isFile();
    } catch {
      return false;
    }
  });
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function hex(n) {
  return '0x' + (n >>> 0).toString(16);
}

function formatResult(r) {
  const fnShort = String(r.fnName || '').split('/').pop();
  const state = r.ok ? `[${r.status === 'patched' ? '已解锁' : '未解锁'}]` : `[失败:${r.code || r.status}]`;
  const extra = r.ok
    ? ` ${fnShort} @ file ${hex(r.fnStart)} (len ${hex(r.fnEnd - r.fnStart)}, 分支 ${hex(r.branchOffset)} ${r.currentBytes.toString('hex')} -> ${r.patchedBytes.toString('hex')}, 目标 ${hex(r.targetOffset)}, allowedTiers=${r.allowedTiersCount})`
    : ` ${r.error || '分析失败'}`;
  return `${state}${extra}`;
}

function main(argv) {
  let mode = null;
  const binaries = [];
  let json = false;
  let quiet = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === 'status' || a === 'patch' || a === 'restore' || a === 'analyze' || a === 'version' || a === '--help' || a === '-h') {
      mode = a;
    } else if (a === '--binary' || a === '-b') {
      binaries.push({ path: path.resolve(argv[++i]), kind: 'explicit' });
    } else if (a === '--json') {
      json = true;
    } else if (a === '--quiet' || a === '-q') {
      quiet = true;
    } else {
      binaries.push({ path: path.resolve(a), kind: 'explicit' });
    }
  }
  if (!mode || mode === '--help' || mode === '-h') {
    console.log(`antigravity-hakimi Windows 地区解锁 v${TOOL_VERSION}
用法: node hakimi-unlock.js <status|patch|restore|analyze> [--binary <path>]... [--json] [--quiet]
  status   只读检查本机所有目标（默认）
  patch    备份并修补所有未解锁目标（备份为 <file>${BACKUP_SUFFIX}）
  restore  从备份还原官方原件
  analyze  仅分析显式给出的文件`);
    process.exit(mode ? 0 : 2);
  }
  if (mode === 'version') {
    console.log(TOOL_VERSION);
    return;
  }
  if (mode === 'analyze') {
    if (!binaries.length) {
      console.error('analyze 需要显式给出文件路径');
      process.exit(2);
    }
  }
  const targets = binaries.length ? binaries : discoverTargets();
  const results = [];
  let exitCode = 0;
  for (const t of targets) {
    if (!fs.existsSync(t.path)) {
      results.push({ target: t.path, kind: t.kind, ok: false, code: 'FILE_NOT_FOUND', error: '找不到文件' });
      exitCode = 1;
      continue;
    }
    let r;
    try {
      if (mode === 'patch') r = patchFile(t.path, { quiet });
      else if (mode === 'restore') r = restoreFile(t.path);
      else r = { ...analyzeFile(t.path), target: t.path, kind: t.kind };
    } catch (e) {
      r = { ok: false, code: e.code || 'ERROR', error: e.message, target: t.path, kind: t.kind };
    }
    if (!r.ok && r.code !== 'FILE_LOCKED' && mode !== 'restore') exitCode = 1;
    if (r.code === 'FILE_LOCKED') exitCode = 1;
    results.push({ target: t.path, kind: t.kind, ...r });
  }
  if (json) {
    console.log(JSON.stringify({ tool: 'hakimi-unlock', version: TOOL_VERSION, mode, results }, null, 2));
    process.exit(exitCode);
  }
  if (!results.length) {
    console.log('未发现任何 Antigravity 目标（桌面版 language_server.exe / agy.exe），请用 --binary 显式指定。');
    process.exit(1);
  }
  for (const r of results) {
    console.log(`\n== ${r.target || r.file}  (${r.kind})`);
    if (r.error && !r.fnName && !(r.current)) {
      console.log(`  错误: ${r.error}`);
      continue;
    }
    if (mode === 'restore') {
      if (r.restored) console.log(`  已从备份还原官方原件 -> ${formatResult(r.current)}`);
      else if (r.alreadyOfficial) console.log(`  无备份且当前已是官方原件 -> ${formatResult(r.current)}`);
      else console.log(`  ${r.error || '未还原'}`);
      continue;
    }
    if (mode === 'patch') {
      if (r.alreadyPatched) console.log(`  已经是解锁状态，无需修改 (${r.backup})`);
      else if (r.changed) console.log(`  已修补并备份到 ${r.backup}\n  ${formatResult(r)}`);
      else console.log(`  ${formatResult(r)}`);
      continue;
    }
    console.log(`  sha256 ${r.sha256}\n  ${formatResult(r)}`);
  }
  process.exit(exitCode);
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}

module.exports = {
  TOOL_VERSION,
  BACKUP_SUFFIX,
  TARGET_FUNCS,
  parsePe64,
  peVaToFileOffset,
  scanPclntab,
  decodeJump,
  findX64FreeTierLoops,
  analyzeX64Region,
  analyzeRegionUnlockBuffer,
  analyzeFile,
  patchFile,
  restoreFile,
  discoverTargets,
};
