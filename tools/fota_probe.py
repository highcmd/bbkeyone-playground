#!/usr/bin/env python3
"""Read-only probe of TCL's FOTA check_new.php for a given curef.

No third-party deps; mirrors tcl-fw's request signing (public app credentials).
"""
import hashlib
import random
import ssl
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import OrderedDict

SERVER = "master.tctsdc.com"
UA = "com.tcl.fota.system/7.2321.07.14078.141.0 , Android"
NEW = "".join(format(b, "08b") for b in b"How are you get this key word?")


def salt():
    return "%d%06d" % (int(time.time() * 1000), random.randint(0, 999999))


def vk(params, secret):
    items = list(params.items())
    q = "".join(
        ("%s=%s%s" % (k, v, secret)) if i == len(items) - 1 else ("%s=%s&" % (k, v))
        for i, (k, v) in enumerate(items)
    )
    return hashlib.sha1(q.encode()).hexdigest()


def post(path, params, timeout=25):
    req = urllib.request.Request(
        "https://%s/%s" % (SERVER, path),
        data=urllib.parse.urlencode(params).encode(),
        headers={"User-Agent": UA},
    )
    ctx = ssl._create_unverified_context()
    return urllib.request.urlopen(req, timeout=timeout, context=ctx).read()


def discover(curef, fv="000000", mode=4):
    pre = OrderedDict(
        id="543212345000000", salt=salt(), curef=curef, fv=fv,
        type="Firmware", mode=str(mode), cltp="10",
    )
    p = OrderedDict(pre)
    p["vk"] = vk(pre, NEW)
    p["cktp"] = "2"; p["rtd"] = "1"; p["chnl"] = "2"; p["osvs"] = "15"; p["ckot"] = "2"
    raw = post("check_new.php", p)
    try:
        root = ET.fromstring(raw.decode("utf-8", "replace"))
    except ET.ParseError:
        return None, None, raw
    return root.findtext(".//TV"), root.findtext(".//FW_ID"), raw


def main():
    curefs = sys.argv[1:] or ["PRD-63117-036", "PRD-63117-036-V"]
    for curef in curefs:
        for fv in ("000000", "ABT975"):
            try:
                tv, fw, raw = discover(curef, fv=fv)
                print(f"curef={curef} fv={fv} -> TV={tv!r} FW_ID={fw!r} ({len(raw)} bytes)")
                if tv or fw:
                    print(raw[:1200].decode("utf-8", "replace"))
            except Exception as e:
                print(f"curef={curef} fv={fv} -> ERROR {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
