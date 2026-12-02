#!/usr/bin/env python3
"""Reach the ghostlock-rootsh2 root shell (device 127.0.0.1:4444) via adb
forward and launch the probe client as root immediately (the driver reboots
within seconds, but the chain runs fast and its log is collected by the pull)."""
import socket, subprocess, sys, time

HOST_PORT = 14444
LAUNCH = (
    b"nohup env LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 "
    b"/data/local/tmp/qsee3 --fuzz --ta-wait 0 --hog-mb 0 "
    b">/data/local/tmp/manual.log 2>&1 & echo LAUNCHED; "
    b"id; getenforce; cut -d. -f1 /proc/uptime\n"
)

def forward():
    try:
        subprocess.run(["adb", "forward", f"tcp:{HOST_PORT}", "tcp:4444"],
                       capture_output=True, timeout=8)
    except Exception:
        pass

deadline = time.time() + 1200
last_fwd = 0
while time.time() < deadline:
    if time.time() - last_fwd > 20:
        forward(); last_fwd = time.time()
    try:
        s = socket.create_connection(("127.0.0.1", HOST_PORT), timeout=1.2)
        s.settimeout(1.2)
        s.sendall(LAUNCH)
        time.sleep(0.9)
        data = b""
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                data += d
        except socket.timeout:
            pass
        s.close()
        text = data.decode(errors="replace")
        print("ROOT_SHELL_CONNECTED")
        print(text)
        if "uid=0" in text or "root" in text:
            sys.exit(0)
    except Exception:
        pass
    time.sleep(2)
print("NO_ROOT_SHELL")
