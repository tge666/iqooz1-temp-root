#!/usr/bin/env python3
"""Z1 fastboot flash helper over UsbDk (reuses z1_unlock.py Fastboot).

Usage: python z1_fb_flash.py <partition> <image-file> [--reboot]
  1. adb reboot bootloader
  2. UsbDk redirect, getvar unlocked
  3. download:<size> -> DATA -> payload -> OKAY
  4. flash:<partition> -> OKAY/FAIL
"""
import os, sys, time, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import z1_unlock as U
import pc_usbdk as UD2

ADB = os.environ.get("ADB") or r"D:\ai工作目录\realme\tools\platform-tools\adb.exe"
U.ADB = ADB


def main():
    part = sys.argv[1]
    path = sys.argv[2]
    data = open(path, "rb").read()
    log = U.log
    dll = UD2.load()
    if U.adb("get-state") != "device":
        log("no adb device"); return 1
    if UD2.find(dll, *U.VID_PID):
        log("fastboot gadget already visible"); return 1
    log("adb reboot bootloader")
    U.adb("reboot", "bootloader")
    fb, red = U.attach(dll, wait_s=120, redirect_delay=20.0)
    try:
        st, msg, _ = fb.getvar("unlocked")
        log("getvar unlocked -> %s %r", st, msg)
        if msg != "yes":
            log("not unlocked"); return 2
        fb.download(data, "%s (%d bytes)" % (os.path.basename(path), len(data)), timeout_s=180)
        st, msg, _ = fb.command(("flash:%s" % part).encode(), timeout_ms=300000)
        log("flash:%s -> %s %r", part, st, msg)
        if st != "OKAY":
            return 3
        if "--reboot" in sys.argv:
            st, msg, _ = fb.command(b"reboot")
            log("reboot -> %s %r", st, msg)
        return 0
    finally:
        try:
            red.stop()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
