#!/usr/bin/env python3
"""z1_gpt_redirect.py — 「GPT 坍塌」：把 lk 分区条目指向 logdump 区，重算主/备 GPT CRC。

用法：
  python z1_gpt_redirect.py <ph.bin> <pe.bin> <bh.bin> <be.bin>

输入来自设备（4K 扇区）：
  dd if=/dev/block/sdc bs=4096 skip=1         count=1 of=ph.bin   # 主头 4K
  dd if=/dev/block/sdc bs=4096 skip=2         count=4 of=pe.bin   # 主条目 16K
  dd if=/dev/block/sdc bs=4096 skip=31240191  count=1 of=bh.bin   # 备头 4K
  dd if=/dev/block/sdc bs=4096 skip=31240184  count=4 of=be.bin   # 备条目 16K

输出：<ph>.new / <pe>.new / <bh>.new / <be>.new，用 dd seek 写回原位置。
脚本会同时改 entry 里名为 "lk" 的条目，把它的 first_lba/last_lba 拷成 "logdump"
那一条的（两个分区都是 16384 个 4K 块 = 64MB）。写回前请先在 logdump 区写入补丁 LK 镜像。
"""
import struct
import sys
import zlib


def ent(b, i):
    return b[i * 128:(i + 1) * 128]


def find_entry(entries, name):
    for i in range(len(entries) // 128):
        e = ent(entries, i)
        if e[:16] == b"\0" * 16:
            continue
        if e[56:128].decode("utf-16le").split("\0")[0] == name:
            return i, e
    raise SystemExit("no entry named %s" % name)


def hdr_crc(h):
    x = bytearray(h[:92])
    struct.pack_into("<I", x, 16, 0)
    return zlib.crc32(x) & 0xffffffff


def main():
    ph_p, pe_p, bh_p, be_p = sys.argv[1:5]
    pe = bytearray(open(pe_p, "rb").read())
    be = bytearray(open(be_p, "rb").read())
    ph = bytearray(open(ph_p, "rb").read())
    bh = bytearray(open(bh_p, "rb").read())
    assert pe == be, "primary/backup entry arrays differ"
    li, lk = find_entry(pe, "lk")
    di, ld = find_entry(pe, "logdump")
    first, last = struct.unpack_from("<QQ", ld, 32)
    print("lk entry[%d] -> logdump entry[%d] range %d..%d" % (li, di, first, last))
    for arr in (pe, be):
        e = bytearray(ent(arr, li))
        struct.pack_into("<QQ", e, 32, first, last)
        arr[li * 128:(li + 1) * 128] = e
    ecrc = zlib.crc32(pe) & 0xffffffff
    for h in (ph, bh):
        struct.pack_into("<I", h, 88, ecrc)
        struct.pack_into("<I", h, 16, hdr_crc(h))
    for p, b in ((ph_p, ph), (pe_p, pe), (bh_p, bh), (be_p, be)):
        open(p + ".new", "wb").write(b)
    print("wrote *.new (entries crc=%#x, hdr crcs=%#x/%#x)" % (ecrc, hdr_crc(ph), hdr_crc(bh)))


if __name__ == "__main__":
    main()
