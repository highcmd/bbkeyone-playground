#!/usr/bin/env python3
"""Host-side sweep for the Pico EDL trigger.

Needs pyserial (`pip install pyserial`) and a Pico running edl.py importable.
Sweeps (pre_ms, hold_ms), issuing `import edl; edl.run(pre, hold)` over the
Pico REPL, then watches lsusb for the Qualcomm EDL id 05c6:9008.

Usage: host_sweep.py [port] [--pre 1200:2000:100] [--hold 200:500:100]
Re-power the phone (long POWER press) before each attempt when prompted.
"""
import subprocess
import sys
import time

QUALCOMM_EDL = ("05c6", "9008")


def have_edl():
    out = subprocess.run(["lsusb"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        low = line.lower()
        if "05c6" in low and "9008" in low:
            return line.strip()
    return None


def main():
    port = "/dev/ttyACM0"
    args = sys.argv[1:]
    if args and not args[0].startswith("--"):
        port = args.pop(0)
    pres = range(1200, 2601, 100)
    holds = range(200, 501, 100)
    for a in args:
        if a.startswith("--pre="):
            lo, hi, st = (int(x) for x in a.split("=", 1)[1].split(":"))
            pres = range(lo, hi + 1, st)
        elif a.startswith("--hold="):
            lo, hi, st = (int(x) for x in a.split("=", 1)[1].split(":"))
            holds = range(lo, hi + 1, st)
    try:
        import serial
    except ImportError:
        print("pyserial missing: pip install pyserial")
        return 2
    ser = serial.Serial(port, 115200, timeout=0.3)
    time.sleep(0.5)
    ser.write(b"\x03\r\n")  # Ctrl-C to the REPL
    time.sleep(0.3)
    for pre in pres:
        for hold in holds:
            hit = have_edl()
            if hit:
                print("EDL already present:", hit)
                return 0
            input("Power the phone OFF, then press Enter to attempt pre=%d hold=%d... " % (pre, hold))
            cmd = "import edl; edl.run(%d,%d)\r\n" % (pre, hold)
            ser.write(cmd.encode())
            ser.flush()
            for _ in range(20):
                time.sleep(0.25)
                hit = have_edl()
                if hit:
                    print("EDL FOUND pre=%d hold=%d: %s" % (pre, hold, hit))
                    return 0
            print("  miss pre=%d hold=%d" % (pre, hold))
    print("sweep exhausted")
    return 1


if __name__ == "__main__":
    sys.exit(main())
