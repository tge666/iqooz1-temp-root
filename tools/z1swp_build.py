#!/usr/bin/env python3
"""Build z1swp.ko with fresh KASLR addresses read from the device.

usage:  z1swp_build.py [out.ko]
env:    ADB, NDK_CC  (optional overrides)

After every reboot /proc/kallsyms addresses change (KASLR), so always
(freely) rebuild before pushing+insmod.
"""
import os
import re
import subprocess
import sys

ADB = os.environ.get("ADB", r"D:/ai工作目录/realme/tools/platform-tools/adb.exe")
NDK_CC = os.environ.get(
    "NDK_CC",
    r"C:/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android24-clang.cmd",
)
SYMS = {
    "A_GETRAW": "ufs_mtk_rpmb_get_raw_dev",
    "A_CMDSEQ": "rpmb_cmd_seq",
    "A_PRINTK": "printk",
    "A_ALLOCF": "rpmb_alloc_frames",
}


def adb(*args):
    return subprocess.run([ADB, *args], capture_output=True, text=True)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "z1swp.ko"
    here = os.path.dirname(os.path.abspath(__file__))
    adb("shell", "su -c 'echo 0 > /proc/sys/kernel/kptr_restrict'")
    ks = adb("shell", "su -c 'cat /proc/kallsyms'").stdout
    up = adb("shell", "su -c 'cat /proc/uptime'").stdout.split()[0]
    defs = []
    for macro, sym in SYMS.items():
        m = re.search(r"^([0-9a-f]{16})\s\w\s+%s$" % re.escape(sym), ks, re.M)
        if not m:
            sys.exit("symbol not found: " + sym)
        addr = int(m.group(1), 16)
        if addr == 0:
            sys.exit("zero address for %s (kptr_restrict?)" % sym)
        defs.append("-D%s=0x%xUL" % (macro, addr))
    cmd = [
        NDK_CC, "-c", "-O2", "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables", "-fno-common", "-fno-pic",
        *defs, "-o", out, os.path.join(here, "z1swp.c"),
    ]
    print("uptime", up)
    print(" ".join(defs))
    subprocess.check_call(cmd)
    print("built", out)


if __name__ == "__main__":
    main()
