#!/usr/bin/env python3
"""z1_lk_build.py — 从 lk 分区镜像生成「打过补丁 + cert2 hash-override」的 64MB LK 容器。

用法：python z1_lk_build.py <原 lk 分区镜像> <输出文件>

做了什么（详见 README §9.4）：
1. 在 lk 子镜像载荷偏移 0x306bc（VA 0x4c4306bc）把
   `fastboot_authorization_verify` 的入口 `2d e9 f0 4f` 改成 `00 20 70 47`
   （movs r0,#0; bx lr）→ 0x4c4308e8 处的唯一调用点拿到 0 就认为验签通过。
2. 按 MTK cert2 的 OID 规则重算两个 SHA-256（hdr 512B / 载荷补零到 16B 对齐），
   在未改动的已签名 cert2 前面插入 90 字节 DER `[0]` 覆盖块（OID 2.16.886.2454.2.4
   和 .2.1），cert2 头的 dsize 933 → 1023，其后内容整体后移 80 字节，尾部截掉 80 字节
   保持容器 64MB 不变。
"""
import hashlib
import struct
import sys

MAGIC = bytes([0x88, 0x16, 0x88, 0x58])
OID = bytes([0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16])  # 2.16.886.2454
PATCH_PAYLOAD_OFF = 0x306bc          # 0x4c4306bc - 0x4c400000（LK 装载基址 0x4c400000）
PATCH_OLD = bytes.fromhex("2de9f04f")  # push.w {r4,r5,r6,r7,r8,sb,sl,fp,lr}
PATCH_NEW = bytes.fromhex("00207047")  # movs r0,#0 ; bx lr


def align16(n):
    return (n + 15) & ~15


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def bits_value(data):
    return b"\x03" + der_len(len(data) + 1) + b"\x00" + data


def oid_field(g, a, value):
    return OID + bytes([g, a]) + value


def override_block(header_hash, image_hash):
    content = oid_field(2, 4, bits_value(header_hash)) + oid_field(2, 1, bits_value(image_hash))
    return b"\xa0" + der_len(len(content)) + content


def parse_lk(img):
    """返回第一个子镜像 (lk) 的布局：hdr=0, dsize, c1/c1len, c2/c2len。"""
    assert img[0:4] == MAGIC, "not an MTK lk container"
    dsize = struct.unpack_from("<I", img, 4)[0]
    assert img[8:0x28].split(b"\0")[0] == b"lk"
    nxt = 0x200 + dsize
    c1 = img.find(MAGIC, nxt)
    assert c1 >= 0 and img[c1 + 8:c1 + 0x28].split(b"\0")[0] == b"cert1"
    c1len = struct.unpack_from("<I", img, c1 + 4)[0]
    c2 = img.find(MAGIC, c1 + 0x200 + c1len)
    assert c2 >= 0 and img[c2 + 8:c2 + 0x28].split(b"\0")[0] == b"cert2"
    c2len = struct.unpack_from("<I", img, c2 + 4)[0]
    return dict(dsize=dsize, c1=c1, c1len=c1len, c2=c2, c2len=c2len)


def build(src_path, dst_path):
    img = open(src_path, "rb").read()
    info = parse_lk(img)
    c = bytearray(img)
    p = 0x200 + PATCH_PAYLOAD_OFF
    if bytes(c[p:p + 4]) != PATCH_OLD:
        raise SystemExit("patch site mismatch: %s" % bytes(c[p:p + 4]).hex())
    c[p:p + 4] = PATCH_NEW

    hdr = bytes(c[0:0x200])
    raw = bytes(c[0x200:0x200 + info["dsize"]])
    hh = hashlib.sha256(hdr).digest()
    ih = hashlib.sha256(raw + b"\0" * ((-len(raw)) % 16)).digest()
    print("hdr sha256:", hh.hex())
    print("img sha256:", ih.hex())

    c2, c2len = info["c2"], info["c2len"]
    start = c2 + 0x200
    end = start + align16(c2len)
    orig_cert2 = bytes(c[start:start + c2len])
    new_cert2 = override_block(hh, ih) + orig_cert2
    out = bytearray(bytes(c[:start]) + new_cert2 + b"\0" * (align16(len(new_cert2)) - len(new_cert2))
                    + bytes(c[end:]))
    struct.pack_into("<I", out, c2 + 4, len(new_cert2))
    grown = align16(len(new_cert2)) - (end - start)
    if grown > 0:
        out = out[:len(img)]
    elif len(out) < len(img):
        out += b"\0" * (len(img) - len(out))
    assert len(out) == len(img)
    open(dst_path, "wb").write(out)
    print("cert2 %d -> %d (grown %d); wrote %s  sha256=%s" % (
        c2len, len(new_cert2), grown, dst_path, hashlib.sha256(out).hexdigest()))


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2])
