#!/usr/bin/env python3
"""rootd writehex / query helper for the z1 rootd (debug.z1f.*)."""
import subprocess, sys, time, itertools

ADB = r"D:\ai工作目录\realme\tools\platform-tools\adb.exe"
PFX = "debug.z1f"
_seq = itertools.count(int(time.time()) % 100000)


def sh(cmd):
    return subprocess.run([ADB, "shell", cmd], capture_output=True, text=True).stdout


def getprop(n):
    return sh("getprop %s.%s" % (PFX, n)).strip()


def call(cmd, timeout=30):
    cmd = "%s #%d" % (cmd, next(_seq))
    sh("setprop %s.meta '8 0 0'" % PFX)
    sh("setprop %s.cmd -" % PFX)
    sh("setprop %s.cmd '%s'" % (PFX, cmd.replace("'", "'\\''")))
    deadline = time.time() + timeout
    meta = ""
    while time.time() < deadline:
        meta = getprop("meta")
        if meta and not meta.startswith("8 ") and not meta.startswith("9 "):
            break
        time.sleep(0.15)
    if not meta or meta.startswith("8 ") or meta.startswith("9 "):
        return -1, b"timeout meta=%r" % meta
    p = meta.split()
    rc, n, nch = int(p[0]), int(p[1]), int(p[2])
    data = b""
    for i in range(nch):
        data += bytes.fromhex(getprop("o%03d" % i))
    return rc, data[:n]


def writehex(path, off, data, chunk=46):
    chunks = [data[i:i + chunk] for i in range(0, len(data), chunk)]
    for c in range(0, len(chunks), 20):
        part = chunks[c:c + 20]
        for i, ch in enumerate(part):
            sh("setprop %s.h%02d %s" % (PFX, i, ch.hex()))
        rc, d = call("writehex %s %d %d" % (path, off, len(part)))
        print("writehex off=%d n=%d rc=%d data=%r" % (off, len(part) * chunk, rc, d[:80]))
        if rc != 0:
            return rc
        off += sum(len(x) for x in part)
    return 0


def wrfile(path, data):
    """write text bytes to a selinuxfs/sysfs node without offset."""
    hexs = data.hex()
    n = (len(hexs) + 1) // 2
    # writehex always lseek(off); use off=0, O_WRONLY|O_CREAT
    return writehex(path, 0, data)


if __name__ == "__main__":
    if sys.argv[1] == "call":
        rc, d = call(" ".join(sys.argv[2:]))
        print("rc=%d" % rc)
        sys.stdout.buffer.write(d)
        if not d.endswith(b"\n"):
            print()
    elif sys.argv[1] == "wr":
        # wr <path> <string>
        rc = wrfile(sys.argv[2], sys.argv[3].encode())
        print("rc=%d" % rc)
    elif sys.argv[1] == "wrf":
        rc = wrfile(sys.argv[2], open(sys.argv[3], "rb").read())
        print("rc=%d" % rc)
