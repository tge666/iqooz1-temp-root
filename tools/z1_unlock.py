#!/usr/bin/env python3
"""z1_unlock.py — iQOO Z1 (PD1986) 解锁 BL 的 fastboot 会话（UsbDk 直连，bare 帧）。

前提：设备已用「GPT 重定向 + logdump 里的补丁 LK」启动（见 README §9），
此时 fastboot 里的 `veify unlock` 走的是补丁后的恒成功分支。

用法：
  python z1_unlock.py           # 只读探测：getvar 一串 + reboot 回 Android
  python z1_unlock.py unlock    # download 0x280 零字节 → veify unlock → 查 getvar unlocked

UsbDkHelper.dll（UsbDk 1.0.22）需要已安装。pc_usbdk.py 取自 v2339fa-unlock-and-root
(MIT, © 2026 V2339FA-unlock contributors)，和该机 LK 相同，这里的 fastboot gadget
同样是 0E8D:201C，接口 class 0xFF / subclass 0x42 / protocol 0x03，命令帧为裸串
（没有 "host"+len 头）。
"""
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pc_usbdk as UD2

ADB = os.environ.get("ADB") or "adb"
VID_PID = (0x0E8D, 0x201C)
T0 = time.monotonic()


def log(*a):
    print("[%6.1f]" % (time.monotonic() - T0), *a, flush=True)


def adb(*args, timeout=20):
    r = subprocess.run([ADB] + list(args), capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


class Fastboot(object):
    """AOSP fastboot framing over a UsbDk redirector (bare command frame)."""

    def __init__(self, red, ep_out, ep_in, timeout_ms=8000):
        self.red, self.ep_out, self.ep_in, self.timeout_ms, self.buf = red, ep_out, ep_in, timeout_ms, b""

    def command(self, payload, timeout_ms=None):
        tmo = timeout_ms or self.timeout_ms
        self.red.write(self.ep_out, payload, tmo)
        self.buf = b""
        return self.wait_status(tmo)

    def wait_status(self, timeout_ms=None):
        tmo = timeout_ms or self.timeout_ms
        infos = []
        while True:
            while len(self.buf) < 4:
                self.buf += self.red.read(self.ep_in, 65536, tmo)
            status, self.buf = self.buf[:4], self.buf[4:]
            if status == b"INFO":
                infos.append(self.buf)
                self.buf = b""
                continue
            msg, self.buf = self.buf, b""
            return status.decode("ascii", "replace"), msg.decode("utf-8", "replace"), infos

    def getvar(self, name):
        st, msg, infos = self.command(b"getvar:" + name.encode())
        return st, msg, infos

    def download(self, payload, what, timeout_s=60):
        st, msg, _ = self.command(b"download:%08x" % len(payload))
        log("  download:%08x (%s) -> %s %r", len(payload), what, st, msg)
        if st != "DATA":
            raise RuntimeError("no DATA phase for %s" % what)
        if len(msg) >= 8 and int(msg[:8], 16) != len(payload):
            raise RuntimeError("size mismatch")
        sent = 0
        while sent < len(payload):
            sent += self.red.write(self.ep_out, payload[sent:sent + 0x10000], timeout_s * 1000)
        st, msg, _ = self.wait_status(timeout_s * 1000)
        log("  %s sent -> %s %r", what, st, msg)
        if st != "OKAY":
            raise RuntimeError("%s failed" % what)


def attach(dll, wait_s=90, redirect_delay=20.0):
    """等 fastboot gadget 出现，等 20s 让 PnP 稳定，再 UsbDk redirect 并打开端点。"""
    t0 = time.monotonic()
    seen = None
    while time.monotonic() - t0 < wait_s:
        if UD2.find(dll, *VID_PID):
            seen = time.monotonic()
            break
        time.sleep(0.3)
    if not seen:
        raise RuntimeError("never saw 0E8D:201C")
    log("gadget seen after %.1fs, wait %.0fs for PnP" % (seen - t0, redirect_delay))
    time.sleep(redirect_delay)
    c = UD2.find(dll, *VID_PID)
    if not c:
        raise RuntimeError("gadget vanished")
    blob = UD2.config_descriptor(dll, c[0]["id"], 0)
    ifs = UD2.parse_config(blob)
    fbi = [i for i in ifs if i[2] == 0xFF and i[3] == 0x42 and i[4] == 0x03]
    if not fbi:
        raise RuntimeError("no fastboot interface")
    epo = [e[0] for e in fbi[0][5] if not e[0] & 0x80][0]
    epi = [e[0] for e in fbi[0][5] if e[0] & 0x80][0]
    red = UD2.Redirector(dll, c[0]["id"])
    red.start()
    log("redirect ok, ep out=%#x in=%#x" % (epo, epi))
    return Fastboot(red, epo, epi), red


def main():
    dll = UD2.load()
    if adb("get-state") != "device":
        log("no adb device")
        return 1
    log("flash.locked=%s verifiedbootstate=%s",
        adb("shell", "getprop", "ro.boot.flash.locked"),
        adb("shell", "getprop", "ro.boot.verifiedbootstate"))
    if UD2.find(dll, *VID_PID):
        log("a fastboot gadget is already visible; refusing")
        return 1
    log("adb reboot bootloader")
    adb("reboot", "bootloader")
    fb, red = attach(dll)
    try:
        for v in ["unlocked", "secure", "product", "version-bootloader", "slot-count",
                  "is-userspace", "serialno", "warranty"]:
            st, msg, _ = fb.getvar(v)
            log("  getvar:%-20s -> %s %r", v, st, msg)
        if "unlock" not in sys.argv[1:]:
            st, msg, _ = fb.command(b"reboot")
            log("  reboot -> %s %r", st, msg)
            return 0
        fb.download(b"\x00" * 0x280, "token")
        st, msg, _ = fb.command(b"veify unlock", 60000)
        log("  veify unlock -> %s %r", st, msg)
        for v in ["unlocked", "secure", "warranty"]:
            st, msg, _ = fb.getvar(v)
            log("  getvar:%-20s -> %s %r", v, st, msg)
        return 0
    finally:
        try:
            red.stop()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
