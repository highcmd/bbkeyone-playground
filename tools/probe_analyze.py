#!/usr/bin/env python3
"""Classify TA probe-sweep results (/tmp/probe_<pid>.txt).

Prints a compact table of command IDs whose response differs from the most
common rejection signature, plus counts. Usage: probe_analyze.py FILE...
"""
import collections
import re
import sys


def parse(path):
    out = collections.defaultdict(list)
    app = None
    for line in open(path, errors="replace"):
        m = re.match(r"## app=(\S+) start rc=(-?\d+)", line)
        if m:
            app = m.group(1)
            out[app].append(("start", int(m.group(2)), line.strip()))
            continue
        m = re.match(r"cmd=(0x[0-9a-f]+) rc=(-?\d+) errno=(\d+)(\s+ALARM)? resp=(.*)", line)
        if m and app:
            resp = m.group(5).split()
            out[app].append(("cmd", int(m.group(1), 16),
                             (int(m.group(2)), int(m.group(3)), bool(m.group(4)), tuple(resp))))
    return out


def main(paths):
    for path in paths:
        print("=====", path)
        for app, rows in parse(path).items():
            cmds = [r for r in rows if r[0] == "cmd"]
            if not cmds:
                continue
            starts = [r for r in rows if r[0] == "start"]
            print("---- app=%s start=%s" % (app, starts[0][2] if starts else "?"))
            sig = collections.Counter((v[0], v[1], v[2], v[3]) for _, _, v in cmds)
            common = sig.most_common(3)
            print("  common signatures:")
            for s, n in common:
                print("    n=%3d rc=%d errno=%d alarm=%s resp=%s" % (n, s[0], s[1], s[2], " ".join(s[3][:4])))
            print("  non-common IDs:")
            for _, cmd, v in cmds:
                if (v[0], v[1], v[2], v[3]) not in dict(common[:1]):
                    print("    cmd=%#06x rc=%d errno=%d%s resp=%s" %
                          (cmd, v[0], v[1], " ALARM" if v[2] else "", " ".join(v[3][:6])))


if __name__ == "__main__":
    main(sys.argv[1:])
