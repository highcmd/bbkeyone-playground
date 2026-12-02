#!/usr/bin/env python3
"""Summarize keymaster fuzz logs / host streams.

Accepts files containing "SEND cmd=0xNNN it=I kind=K len=L" lines and
"RESP cmd=0xNNN it=I rc=R errno=E[ ALARM] resp=W W W W" lines (the client
writes both; the host stream may be cut mid-run).

Reports per command: number of attempts, status distribution (resp[0]),
transport failures, ALARMs, and any SEND with no RESP (the hang candidate).
"""
import collections
import re
import sys

SEND = re.compile(r"SEND cmd=(0x[0-9a-f]+) it=(\d+) kind=(\d+) len=(0x[0-9a-f]+)")
RESP = re.compile(r"RESP cmd=(0x[0-9a-f]+) it=(\d+) rc=(-?\d+) errno=(\d+)(\s+ALARM)? resp=([0-9a-f ]+)")


def main(paths):
    for path in paths:
        sends = {}
        status = collections.defaultdict(collections.Counter)
        transports = collections.Counter()
        alarms = collections.Counter()
        unmatched = []
        lines = 0
        with open(path, errors="replace") as f:
            for line in f:
                lines += 1
                m = SEND.search(line)
                if m:
                    sends[(m.group(2), m.group(1))] = (m.group(3), m.group(4))
                    continue
                m = RESP.search(line)
                if m:
                    key = (m.group(2), m.group(1))
                    sends.pop(key, None)
                    st = m.group(6).split()[0] if m.group(6).split() else "?"
                    status[m.group(1)][st] += 1
                    if m.group(3) != "0":
                        transports[m.group(1)] += 1
                    if m.group(5):
                        alarms[m.group(1)] += 1
        unmatched = list(sends.items())
        print("=====", path, "lines=%d" % lines)
        for cmd in sorted(status, key=lambda c: int(c, 16)):
            dist = ", ".join("%s:%d" % (s, n) for s, n in status[cmd].most_common(6))
            extra = ""
            if transports[cmd]:
                extra += " transport_fail=%d" % transports[cmd]
            if alarms[cmd]:
                extra += " alarm=%d" % alarms[cmd]
            print("  %-8s n=%-4d %s%s" % (cmd, sum(status[cmd].values()), dist, extra))
        if unmatched:
            print("  UNMATCHED SENDS (hang candidates):")
            for (it, cmd), (kind, ln) in unmatched[:20]:
                print("    cmd=%s it=%s kind=%s len=%s" % (cmd, it, kind, ln))


if __name__ == "__main__":
    main(sys.argv[1:])
