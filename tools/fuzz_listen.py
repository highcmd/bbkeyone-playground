#!/usr/bin/env python3
"""One-shot TCP listener for the on-device fuzzer's pre-send log stream.

Usage: fuzz_listen.py PORT OUTFILE
The device reaches the host through `adb reverse tcp:PORT tcp:PORT`.
Every line is flushed immediately so a hung phone cannot lose the stream.
"""
import socket
import sys

port = int(sys.argv[1])
out = sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(1)
c, _ = s.accept()
f = open(out, "ab", buffering=0)
while True:
    d = c.recv(4096)
    if not d:
        break
    f.write(d)
f.close()
