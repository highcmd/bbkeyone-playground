#!/usr/bin/env python3
"""Request the TCL FOTA fileset for the KEYone (PRD-63117-036 / ABT975).

Read-only unless --download is given. Mirrors tcl-fw's download_request signing.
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
OLD = (
    "1271941121281905392291845155542171963889169361242115412511417616616958244916823523421516924614"
    "3771311619514022614511610020510420117572167139126116825320315911818610818366126430165962312128"
    "72211620511861302106446924625728571011411121471811641125920123641181975581511602312222261817375"
    "462445966911723844130106116313122624220514"
)
CTX = ssl._create_unverified_context()


def salt():
    return "%d%06d" % (int(time.time() * 1000), random.randint(0, 999999))


def vk(params, secret):
    items = list(params.items())
    q = "".join(
        ("%s=%s%s" % (k, v, secret)) if i == len(items) - 1 else ("%s=%s&" % (k, v))
        for i, (k, v) in enumerate(items)
    )
    return hashlib.sha1(q.encode()).hexdigest()


def post(path, params, timeout=40):
    req = urllib.request.Request(
        "https://%s/%s" % (SERVER, path),
        data=urllib.parse.urlencode(params).encode(),
        headers={"User-Agent": UA},
    )
    return urllib.request.urlopen(req, timeout=timeout, context=CTX).read()


def request_download(curef, tv, fw_id, fv="AAA000", mode=4):
    pre = OrderedDict(
        id="543212345000000", salt=salt(), curef=curef, fv=fv, tv=tv,
        type="Firmware", fw_id=fw_id, mode=str(mode), cltp="10",
    )
    p = OrderedDict(pre)
    p["vk"] = vk(pre, OLD)
    p["cktp"] = "2"; p["rtd"] = "1"; p["foot"] = "1"; p["chnl"] = "2"
    return post("download_request.php", p)


def main():
    curef = sys.argv[1] if len(sys.argv) > 1 else "PRD-63117-036"
    tv = sys.argv[2] if len(sys.argv) > 2 else "ABT975"
    fw_id = sys.argv[3] if len(sys.argv) > 3 else "363508"
    for fv in ("AAA000", "000000", "ABT975"):
        try:
            raw = request_download(curef, tv, fw_id, fv=fv)
            print(f"--- fv={fv} ({len(raw)} bytes) ---")
            print(raw.decode("utf-8", "replace")[:4000])
            if b"<FILE_LIST" in raw:
                break
        except Exception as e:
            print(f"--- fv={fv} ERROR {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
