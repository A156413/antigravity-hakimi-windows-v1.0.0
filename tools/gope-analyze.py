"""只读分析辅助工具（需要 `pip install capstone`）：在 PE32+ Go 二进制里定位函数并反汇编。

用法:
  python gope-analyze.py <language_server.exe>                              # 概览 + pclntab
  python gope-analyze.py <language_server.exe> 'checkFreeTierEligibility'  # 列出匹配符号
  python gope-analyze.py <language_server.exe> '<完整符号名>' 400           # 反汇编该函数（最多 400 条）

新版反重力改了指令模式时，用它核对 hakimi-unlock.js 的匹配逻辑。
"""
import re
import struct
import sys

import capstone


def parse_pe(buf):
    pe_off = struct.unpack_from('<I', buf, 0x3C)[0]
    assert buf[pe_off:pe_off + 4] == b'PE\0\0', 'not a PE file'
    machine, nsec = struct.unpack_from('<HH', buf, pe_off + 4)
    opt_off = pe_off + 24
    image_base = struct.unpack_from('<Q', buf, opt_off + 24)[0]
    secs = []
    so = opt_off + struct.unpack_from('<H', buf, pe_off + 20)[0]
    for i in range(nsec):
        o = so + i * 40
        name = buf[o:o + 8].rstrip(b'\0').decode()
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', buf, o + 8)
        secs.append(dict(name=name, vsize=vsize, va=va, rawsize=rawsize, rawptr=rawptr))
    return dict(machine=machine, image_base=image_base, sections=secs)


def find_pclntab(buf):
    for magic_byte in (0xF1, 0xF0):
        for min_lc in (1, 4):
            for ptr in (8, 4):
                pat = bytes([magic_byte, 0xFF, 0xFF, 0xFF, 0, 0, min_lc, ptr])
                pos = 0
                while True:
                    i = buf.find(pat, pos)
                    if i < 0:
                        break
                    pos = i + 8
                    nfunc = struct.unpack_from('<Q', buf, i + 8)[0]
                    nfiles = struct.unpack_from('<Q', buf, i + 8 + ptr)[0]
                    text_start = struct.unpack_from('<Q', buf, i + 24)[0]
                    fnoff = struct.unpack_from('<Q', buf, i + 32)[0]
                    pclnoff = struct.unpack_from('<Q', buf, i + 64)[0]
                    if 1 <= nfunc < 5_000_000 and nfiles < 1_000_000 and pclnoff > 0 and fnoff > 0:
                        return dict(off=i, nfunc=nfunc, text_start=text_start, fnoff=fnoff, pclnoff=pclnoff, min_lc=min_lc, ptr=ptr)
    return None


def cstr(buf, off):
    return buf[off:buf.index(0, off)].decode('utf-8', 'replace')


def iter_funcs(buf, pcln):
    functab = pcln['off'] + pcln['pclnoff']
    fnname = pcln['off'] + pcln['fnoff']
    for k in range(pcln['nfunc']):
        entry, fo = struct.unpack_from('<II', buf, functab + k * 8)
        nxt = struct.unpack_from('<I', buf, functab + (k + 1) * 8)[0]
        nameoff = struct.unpack_from('<i', buf, functab + fo + 4)[0]
        yield cstr(buf, fnname + nameoff), entry, nxt


def va_to_off(pe, va):
    rva = va - pe['image_base']
    for s in pe['sections']:
        if s['va'] <= rva < s['va'] + max(s['vsize'], s['rawsize']):
            return s['rawptr'] + (rva - s['va'])
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    buf = open(sys.argv[1], 'rb').read()
    pe = parse_pe(buf)
    pcln = find_pclntab(buf)
    print('machine=%#x image_base=%#x' % (pe['machine'], pe['image_base']))
    for s in pe['sections']:
        print('  sec %-8s va=%#x vsize=%#x rawptr=%#x rawsize=%#x' % (s['name'], s['va'], s['vsize'], s['rawptr'], s['rawsize']))
    if not pcln:
        print('pclntab not found')
        sys.exit(1)
    print('pclntab: off=%#x nfunc=%d text_start=%#x minLC=%d ptr=%d' % (pcln['off'], pcln['nfunc'], pcln['text_start'], pcln['min_lc'], pcln['ptr']))
    funcs = list(iter_funcs(buf, pcln))
    if len(sys.argv) > 2 and not (len(sys.argv) > 3 and sys.argv[3].isdigit()):
        pat = re.compile(sys.argv[2])
        for name, entry, nxt in funcs:
            if pat.search(name):
                print('%-90s entry=%#x size=%#x' % (name, entry, nxt - entry))
    if len(sys.argv) > 3 and sys.argv[3].isdigit():
        target, maxins = sys.argv[2], int(sys.argv[3])
        text = [s for s in pe['sections'] if s['name'] == '.text'][0]
        for name, entry, nxt in funcs:
            if name != target:
                continue
            fo = text['rawptr'] + entry  # Windows PE 上 textStart=0，entry 相对 .text
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            print('--- %s @ file %#x' % (name, fo))
            for n, ins in enumerate(md.disasm(buf[fo:fo + (nxt - entry)], fo)):
                print('%#x: %-24s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
                if n + 1 >= maxins:
                    break


if __name__ == '__main__':
    main()
