"""
patch.py <in> <out> jump|callswap

Byte edits on the arm64 Mach-O built from ctrlflow.c that change only branch or call targets:
  jump      in _place, the first b.gt (x > 7: reject) goes where the last b.le goes (the write)
  callswap  in _drop, the two bl instructions swap targets
"""
import struct
import subprocess
import sys

TEXT_VMADDR = 0x100000000  # __TEXT maps at file offset 0


def function_range(path, name):
    syms = sorted((int(addr, 16), sym) for addr, _, sym in
                  (line.split() for line in subprocess.run(['xcrun', 'nm', '-n', path], capture_output=True,
                                                           text=True, check=True).stdout.splitlines()
                   if len(line.split()) == 3))
    for i, (addr, sym) in enumerate(syms):
        if sym == name:
            return addr, syms[i + 1][0]
    raise SystemExit(f'{name} not found in {path}')


def words(data, start, end):
    for addr in range(start, end, 4):
        yield addr, struct.unpack_from('<I', data, addr - TEXT_VMADDR)[0]


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def put(data, addr, word):
    struct.pack_into('<I', data, addr - TEXT_VMADDR, word)


def jump(data, path):
    start, end = function_range(path, '_place')
    conds = [(addr, w) for addr, w in words(data, start, end) if w & 0xff000010 == 0x54000000]
    target = lambda addr, w: addr + signed((w >> 5) & 0x7ffff, 19) * 4  # noqa: E731
    gt = next((addr, w) for addr, w in conds if w & 0xf == 0xc)
    write = target(*[(addr, w) for addr, w in conds if w & 0xf == 0xd][-1])
    put(data, gt[0], (gt[1] & ~(0x7ffff << 5)) | ((((write - gt[0]) // 4) & 0x7ffff) << 5))


def callswap(data, path):
    start, end = function_range(path, '_drop')
    bls = [(addr, w) for addr, w in words(data, start, end) if w & 0xfc000000 == 0x94000000]
    assert len(bls) == 2, bls
    (a1, w1), (a2, w2) = bls
    t1, t2 = a1 + signed(w1 & 0x3ffffff, 26) * 4, a2 + signed(w2 & 0x3ffffff, 26) * 4
    put(data, a1, 0x94000000 | (((t2 - a1) // 4) & 0x3ffffff))
    put(data, a2, 0x94000000 | (((t1 - a2) // 4) & 0x3ffffff))


src, dst, edit = sys.argv[1:4]
data = bytearray(open(src, 'rb').read())
{'jump': jump, 'callswap': callswap}[edit](data, src)
open(dst, 'wb').write(bytes(data))
