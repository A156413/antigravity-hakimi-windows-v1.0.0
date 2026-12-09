'use strict';
/**
 * 单元测试：node --test test/unlock.test.js
 *  - 用手工汇编的 PE32+ Go 二进制夹具验证分析 / 修补 / 还原 / 幂等 / 损坏检测；
 *  - 若本机存在官方 Antigravity 的 language_server.exe，则额外做只读分析 + 内存修补自检。
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const u = require('../scripts/hakimi-unlock.js');

const FN_ALLOWED = 'google3/x/authclient.checkFreeTierEligibility';
const FN_INLINE = 'google3/x/authclient.ValidateAndOnboardAccount';

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

// ---------------------------------------------------------------------------
// 夹具：手工汇编 Go 风格的 allowedTiers / ineligibleTiers 循环（x86-64）
// ---------------------------------------------------------------------------

/** allowedTiers 循环：命中 "free-tier" -> return nil；函数从 0x00 开始，循环递增桩在 0x00 */
function asmAllowedFn() {
  return Buffer.from(
    '48ffc090' + // 0x00 loop inc 桩：inc rax ; nop
      '4983f809' + // 0x04 cmp r8, 9
      '7518' + // 0x08   jne .else (+0x18 -> 0x22)
      '49b8667265652d746965' + // 0x0a movabs r8, "free-tie"
      '4d3901' + // 0x14 cmp [r9], r8
      '75e7' + // 0x17   jne 0x00 (rel8 -0x19)
      '4180790872' + // 0x19 cmp byte [r9+8], 'r'
      '75e0' + // 0x1e   jne 0x00 (rel8 -0x20)
      'eb0e' + // 0x20 jmp .ret (0x22 + 0x0e = 0x30)
      '49b8667265652d746965' + // 0x22 .else: movabs r8, "free-tie"
      'ebd2' + // 0x2c jmp 0x00 (rel8 -0x2e)
      '9090' + // 0x2e pad
      '31c0' + // 0x30 .ret: xor eax, eax
      'c3' + // 0x32 ret
      '90909090909090909090909090', // 0x33 pad -> 0x40
    'hex',
  );
}

/** ValidateAndOnboardAccount（内联版）：先 allowed 循环（0x00..0x33），再 ineligible 循环（0x40..） */
function asmInlineFn() {
  return Buffer.concat([
    asmAllowedFn(),
    Buffer.from(
      '4883ff09' + // 0x40 cmp rdi, 9
        '0f85b6ffffff' + // 0x44 jne 0x00 (rel32 -0x4a)
        '48bf667265652d746965' + // 0x4a movabs rdi, "free-tie"
        '0f1f00' + // 0x54 nop（对齐填充）
        '48393e' + // 0x57 cmp [rsi], rdi
        '0f85a0ffffff' + // 0x5a jne 0x00 (rel32 -0x60)
        '807e0872' + // 0x60 cmp byte [rsi+8], 'r'
        '0f8596ffffff' + // 0x64 jne 0x00 (rel32 -0x6a)
        '4885d2' + // 0x6a test rdx, rdx（命中体，构造错误）
        '740a' + // 0x6d je
        'c3' + // 0x6f ret
        '90909090909090909090909090909090', // pad -> 0x80
      'hex',
    ),
  ]);
}

const TEXT_PTR = 0x400;
const FN_A = 0x000; // checkFreeTierEligibility
const FN_B = 0x100; // ValidateAndOnboardAccount（内联）
const FN_C = 0x300; // main.main

function buildFixture() {
  const textSize = 0x400;
  const rdataSize = 0x400;
  const rdataPtr = TEXT_PTR + textSize;
  const imageBase = 0x140000000;
  const buf = Buffer.alloc(rdataPtr + rdataSize, 0);
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c);
  const pe = 0x80;
  buf.write('PE\0\0', pe, 'ascii');
  buf.writeUInt16LE(0x8664, pe + 4);
  buf.writeUInt16LE(2, pe + 6);
  buf.writeUInt16LE(0xf0, pe + 20);
  const opt = pe + 24;
  buf.writeUInt16LE(0x20b, opt);
  buf.writeBigUInt64LE(BigInt(imageBase), opt + 24);
  const sec = opt + 0xf0;
  const writeSec = (i, name, vsize, va, rawSize, rawPtr) => {
    const o = sec + i * 40;
    buf.write(name, o, 'ascii');
    buf.writeUInt32LE(vsize, o + 8);
    buf.writeUInt32LE(va, o + 12);
    buf.writeUInt32LE(rawSize, o + 16);
    buf.writeUInt32LE(rawPtr, o + 20);
  };
  writeSec(0, '.text', textSize, 0x1000, textSize, TEXT_PTR);
  writeSec(1, '.rdata', rdataSize, 0x2000, rdataSize, rdataPtr);

  asmAllowedFn().copy(buf, TEXT_PTR + FN_A);
  asmInlineFn().copy(buf, TEXT_PTR + FN_B);

  // .rdata：pcHeader(64+8) | functab | _func structs | names
  const pcln = rdataPtr;
  const entries = [
    [FN_A, FN_ALLOWED],
    [FN_B, FN_INLINE],
    [FN_C, 'main.main'],
  ];
  const nfunc = entries.length;
  const functab = pcln + 0x48; // pcHeader 为 64 + ptrSize 字节
  const funcdata = functab + (nfunc + 1) * 8;
  let namesOff = 0;
  entries.forEach(([, name]) => (namesOff += Buffer.byteLength(name) + 1));
  const names = funcdata + 0x10 * nfunc;

  buf.writeUInt32LE(0xfffffff1, pcln);
  buf.writeUInt8(1, pcln + 6); // minLC
  buf.writeUInt8(8, pcln + 7); // ptrSize
  buf.writeBigUInt64LE(BigInt(nfunc), pcln + 8);
  buf.writeBigUInt64LE(1n, pcln + 16); // nfiles
  buf.writeBigUInt64LE(0n, pcln + 24); // textStart = 0（Windows PE）
  buf.writeBigUInt64LE(BigInt(names - pcln), pcln + 32); // funcnameOffset
  buf.writeBigUInt64LE(0n, pcln + 40); // cuOffset
  buf.writeBigUInt64LE(0n, pcln + 48); // filetabOffset
  buf.writeBigUInt64LE(0n, pcln + 56); // pctabOffset
  buf.writeBigUInt64LE(BigInt(0x48), pcln + 64); // pclnOffset -> functab

  let nameOff = 0;
  entries.forEach(([entry, name], k) => {
    buf.writeUInt32LE(entry, functab + k * 8);
    buf.writeUInt32LE((nfunc + 1) * 8 + 0x10 * k, functab + k * 8 + 4); // funcoff 相对 functab
    buf.writeUInt32LE(0, funcdata + 0x10 * k); // entryoff
    buf.writeInt32LE(nameOff, funcdata + 0x10 * k + 4); // nameoff 相对 funcnametab
    buf.write(name + '\0', names + nameOff, 'utf8');
    nameOff += Buffer.byteLength(name) + 1;
  });
  buf.writeUInt32LE(FN_C + 0x10, functab + nfunc * 8); // 末尾 entry

  return buf;
}

test('PE 解析：识别 x86-64 PE32+ 与 .text', () => {
  const pe = u.parsePe64(buildFixture());
  assert.equal(pe.arch, 'x86-64');
  assert.equal(pe.text.rawPtr, TEXT_PTR);
});

test('pclntab 扫描：定位两个候选函数并给出文件区间', () => {
  const buf = buildFixture();
  const pe = u.parsePe64(buf);
  const r = u.scanPclntab(buf, pe, [...u.TARGET_FUNCS, 'main.main']);
  assert.ok(r.pclnOff > 0);
  assert.equal(r.funcs['authclient.checkFreeTierEligibility'].fnStart, TEXT_PTR + FN_A);
  assert.equal(r.funcs['authclient.ValidateAndOnboardAccount'].fnStart, TEXT_PTR + FN_B);
  assert.equal(r.funcs['main.main'].fnEnd, TEXT_PTR + FN_C + 0x10);
});

test('x86-64 分析：区分 allowedTiers（early return）与 ineligibleTiers（match body）', () => {
  const buf = buildFixture();
  const res = u.analyzeRegionUnlockBuffer(buf, 'fixture');
  assert.equal(res.ok, true, res.error);
  assert.equal(res.status, 'unpatched');
  assert.equal(res.fnName, FN_INLINE);
  assert.equal(res.branchOffset, TEXT_PTR + FN_B + 0x44);
  assert.deepEqual([...res.currentBytes], [0x0f, 0x85, 0xb6, 0xff, 0xff, 0xff]);
  assert.deepEqual([...res.patchedBytes], [0x90, 0xe9, 0xb6, 0xff, 0xff, 0xff]);
  assert.equal(res.targetOffset, res.loopIncOffset);
  assert.equal(res.allowedTiersCount, 1);
});

test('修补：内存修补后自检为 patched，仅改写 2 字节；还原后字节一致', () => {
  const buf = buildFixture();
  const r1 = u.analyzeRegionUnlockBuffer(buf, 'fixture');
  assert.equal(r1.ok, true);
  const data = Buffer.from(buf);
  r1.patchedBytes.copy(data, r1.branchOffset);
  const r2 = u.analyzeRegionUnlockBuffer(data, 'fixture');
  assert.equal(r2.ok, true, r2.error);
  assert.equal(r2.status, 'patched');
  assert.equal(r2.branchOffset, r1.branchOffset);
  assert.deepEqual([...r2.currentBytes], [...r1.patchedBytes]);
  let diff = 0;
  for (let i = 0; i < buf.length; i++) if (buf[i] !== data[i]) diff++;
  assert.equal(diff, 2);
  r1.currentBytes.copy(data, r1.branchOffset);
  assert.ok(data.equals(buf));
  assert.equal(sha256(data), sha256(buf));
});

test('短跳转形式（2 字节 jne）同样可修补', () => {
  const buf = buildFixture();
  // 把内联 ineligible 循环的 jne rel32 改写成等价的短跳转：0f 85 b6ffffff -> 75 b4 90 90 90 90
  const j = TEXT_PTR + FN_B + 0x44;
  const target = j + 6 + buf.readInt32LE(j + 2);
  Buffer.from([0x75, (target - (j + 2)) & 0xff, 0x90, 0x90, 0x90, 0x90]).copy(buf, j);
  const res = u.analyzeRegionUnlockBuffer(buf, 'fixture');
  assert.equal(res.ok, true, res.error);
  assert.equal(res.branchLength, 2);
  assert.deepEqual([...res.patchedBytes], [0xeb, (target - (j + 2)) & 0xff]);
});

test('损坏检测：allowedTiers 循环被改写时拒绝处理', () => {
  const buf = buildFixture();
  assert.equal(u.analyzeRegionUnlockBuffer(buf, 'fixture').ok, true);
  buf[TEXT_PTR + FN_B + 0x08] = 0xeb; // allowed 循环的 jne -> jmp
  const broken = u.analyzeRegionUnlockBuffer(buf, 'fixture');
  assert.equal(broken.ok, false);
  assert.equal(broken.code, 'ALLOWED_TIERS_MODIFIED');
});

test('文件流程：patch -> 幂等 -> restore，备份与官方原件一致', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-test-'));
  const file = path.join(dir, 'language_server.exe');
  const fixture = buildFixture();
  fs.writeFileSync(file, fixture);
  const p1 = u.patchFile(file);
  assert.equal(p1.ok, true, p1.error);
  assert.equal(p1.changed, true);
  assert.ok(fs.existsSync(file + u.BACKUP_SUFFIX));
  assert.ok(fs.readFileSync(file + u.BACKUP_SUFFIX).equals(fixture));
  const p2 = u.patchFile(file);
  assert.equal(p2.ok, true);
  assert.equal(p2.alreadyPatched, true);
  assert.equal(p2.changed, false);
  const r = u.restoreFile(file);
  assert.equal(r.restored, true);
  assert.ok(fs.readFileSync(file).equals(fixture));
  const r2 = u.restoreFile(file);
  assert.equal(r2.restored, false);
  assert.equal(r2.alreadyOfficial, true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('非 PE / 非 Go 文件给出明确错误码', () => {
  const notPe = Buffer.from('hello world this is not a binary');
  const r = u.analyzeRegionUnlockBuffer(notPe, 'x');
  assert.equal(r.ok, false);
  assert.equal(r.code, 'INVALID_PE');
  const noGo = buildFixture();
  const off = u.scanPclntab(noGo, u.parsePe64(noGo), u.TARGET_FUNCS).pclnOff;
  noGo.fill(0, off, off + 8);
  const r2 = u.analyzeRegionUnlockBuffer(noGo, 'x');
  assert.equal(r2.ok, false);
  assert.equal(r2.code, 'PCLNTAB_NOT_FOUND');
});

test('本机官方 language_server.exe（若存在）：只读分析 + 内存修补自检', (t) => {
  const candidates = u.discoverTargets().filter((c) => c.kind === 'desktop-official');
  if (!candidates.length) {
    t.skip('本机未安装 Antigravity 桌面版');
    return;
  }
  const file = candidates[0].path;
  const buf = fs.readFileSync(file);
  const res = u.analyzeRegionUnlockBuffer(buf, file);
  assert.equal(res.ok, true, res.error);
  const data = Buffer.from(buf);
  res.patchedBytes.copy(data, res.branchOffset);
  const after = u.analyzeRegionUnlockBuffer(data, file);
  assert.equal(after.ok, true, after.error);
  assert.equal(after.status, 'patched');
  let diff = 0;
  for (let i = 0; i < buf.length; i++) if (buf[i] !== data[i]) diff++;
  assert.ok(diff <= 2, `仅应改写 1~2 字节，实际 ${diff}`);
});
