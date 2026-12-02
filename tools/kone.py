#!/usr/bin/env python3
"""Client for the KEYone transient root shell (served on 127.0.0.1:PORT by the
GhostLock trigger; forward it with: adb forward tcp:4444 tcp:4444)."""
import argparse
import socket
import sys
import time
import uuid


def _connect(port, timeout):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    return s


def run(cmd, port=4444, timeout=30):
    """Run one shell command, return output up to a unique end marker."""
    mark = "__KROOT_" + uuid.uuid4().hex[:12] + "__"
    s = _connect(port, timeout)
    # stdin of the command is /dev/null so it cannot eat the marker line.
    payload = "{ %s ; } </dev/null\necho %s\n" % (cmd, mark)
    s.sendall(payload.encode())
    data = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        if mark.encode() in data:
            break
    s.close()
    return data.split(mark.encode())[0].decode(errors="replace")


def check(port=4444):
    try:
        out = run("id", port, 6)
    except OSError as e:
        return False, str(e)
    return ("uid=0" in out), out


def interactive(port=4444):
    print("connected to KEYone root shell on 127.0.0.1:%d" % port)
    print("system binaries only (exec from /data is blocked after root); "
          "'exit' to quit")
    while True:
        try:
            line = input("root@keyone# ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line.strip() in ("exit", "quit"):
            break
        if not line.strip():
            continue
        try:
            sys.stdout.write(run(line, port, 60))
            sys.stdout.flush()
        except OSError as e:
            print("connection lost: %s" % e)
            break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=4444)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--check", action="store_true",
                    help="send 'id' and exit 0 only if uid=0")
    ap.add_argument("--shell", action="store_true", help="interactive line shell")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    if a.check:
        ok, out = check(a.port)
        sys.stdout.write(out)
        sys.exit(0 if ok else 1)
    if a.shell:
        interactive(a.port)
        return
    cmd = " ".join(a.cmd) if a.cmd else "id"
    try:
        sys.stdout.write(run(cmd, a.port, a.timeout))
    except OSError as e:
        sys.stderr.write("connect failed: %s\n" % e)
        sys.exit(1)


if __name__ == "__main__":
    main()
