#!/usr/bin/env python3
import subprocess, sys, time

ADB = r"D:\ai工作目录\realme\tools\platform-tools\adb.exe"
PREFIX = "debug.z1f"

def sh(cmd):
    return subprocess.run([ADB, "shell", cmd], capture_output=True, text=True).stdout

def getprop(name):
    return sh("getprop %s.%s" % (PREFIX, name)).strip()

def main():
    if len(sys.argv) < 2:
        print("usage: rootd.py <command line> [outfile]")
        return 1
    cmd = sys.argv[1]
    outfile = sys.argv[2] if len(sys.argv) > 2 else None
    sh("setprop %s.meta '8 0 0'" % PREFIX)
    sh("setprop %s.cmd -" % PREFIX)
    sh("setprop %s.cmd '%s'" % (PREFIX, cmd.replace("'", "'\\''")))
    deadline = time.time() + 60
    while time.time() < deadline:
        meta = getprop("meta")
        if meta and not meta.startswith("9 ") and not meta.startswith("8 "):
            break
        time.sleep(0.2)
    else:
        print("timeout waiting for meta; last=%r" % meta)
        return 2
    parts = meta.split()
    rc, n, nch = int(parts[0]), int(parts[1]), int(parts[2])
    data = b""
    if nch:
        for i in range(nch):
            h = getprop("o%03d" % i)
            data += bytes.fromhex(h)
    data = data[:n]
    if outfile:
        open(outfile, "wb").write(data)
        print("rc=%d n=%d -> %s" % (rc, len(data), outfile))
    else:
        sys.stdout.buffer.write(data)
        if not data.endswith(b"\n"):
            sys.stdout.write("\n")
    return 0 if rc == 0 else 3

if __name__ == "__main__":
    sys.exit(main())
