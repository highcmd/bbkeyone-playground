#!/usr/bin/env python3
"""AuthBoot isolation harness: drive fastboot (iface 0) and the AuthBoot
socket (iface 1) from one process.

Purpose: reproduce the type-1 password handshake with a BENIGN command
(oem parthash:) so a reset can be attributed to the AuthBoot message
path instead of the command name (previous attempt used
`oem enable-usb-reset`).

Sequence (default):
  1. send fastboot command "oem parthash:boot" on iface 0 EP 0x01
  2. wait up to --wait-chal s for the 0x2002 challenge on iface 1 EP 0x82
  3. optionally send --send HEX on iface 1 EP 0x02
  4. read iface 0 EP 0x81 for the fastboot response
  5. report whether the device is still enumerated / LK alive

Usage:
  authboot_iso.py --cmd 'oem parthash:boot'
  authboot_iso.py --send <hex>            # 528-byte 0x2005 etc.
  authboot_iso.py --no-cmd --wait-chal 0  # passive listen
"""
import argparse
import ctypes as C
import sys
import time

LIB = C.CDLL("libusb-1.0.so.0")
VID, PID = 0x0FCA, 0x8040
IF0_EP_OUT, IF0_EP_IN = 0x01, 0x81
IF1_EP_OUT, IF1_EP_IN = 0x02, 0x82


class Desc(C.Structure):
    _fields_ = [("bLength", C.c_uint8), ("bDescriptorType", C.c_uint8),
                ("bcdUSB", C.c_uint16), ("bDeviceClass", C.c_uint8),
                ("bDeviceSubClass", C.c_uint8), ("bDeviceProtocol", C.c_uint8),
                ("bMaxPacketSize0", C.c_uint8), ("idVendor", C.c_uint16),
                ("idProduct", C.c_uint16), ("bcdDevice", C.c_uint16),
                ("iManufacturer", C.c_uint8), ("iProduct", C.c_uint8),
                ("iSerialNumber", C.c_uint8), ("bNumConfigurations", C.c_uint8)]


LIB.libusb_init.argtypes = [C.POINTER(C.c_void_p)]
LIB.libusb_get_device_list.argtypes = [C.c_void_p, C.POINTER(C.POINTER(C.c_void_p))]
LIB.libusb_get_device_descriptor.argtypes = [C.c_void_p, C.POINTER(Desc)]
LIB.libusb_open.argtypes = [C.c_void_p, C.POINTER(C.c_void_p)]
LIB.libusb_claim_interface.argtypes = [C.c_void_p, C.c_int]
LIB.libusb_release_interface.argtypes = [C.c_void_p, C.c_int]
LIB.libusb_close.argtypes = [C.c_void_p]
LIB.libusb_free_device_list.argtypes = [C.POINTER(C.c_void_p), C.c_int]
LIB.libusb_exit.argtypes = [C.c_void_p]
LIB.libusb_bulk_transfer.argtypes = [C.c_void_p, C.c_ubyte, C.c_char_p,
                                     C.c_int, C.POINTER(C.c_int), C.c_uint]


def list_rm():
    ctx = C.c_void_p()
    LIB.libusb_init(C.byref(ctx))
    devs = C.POINTER(C.c_void_p)()
    n = LIB.libusb_get_device_list(ctx, C.byref(devs))
    out = []
    for i in range(n):
        d = Desc()
        if LIB.libusb_get_device_descriptor(devs[i], C.byref(d)) == 0:
            if d.idVendor == VID:
                out.append(d.idProduct)
    LIB.libusb_free_device_list(devs, 1)
    LIB.libusb_exit(ctx)
    return out


def open_dev():
    ctx = C.c_void_p()
    if LIB.libusb_init(C.byref(ctx)) != 0:
        return None
    devs = C.POINTER(C.c_void_p)()
    n = LIB.libusb_get_device_list(ctx, C.byref(devs))
    target = None
    for i in range(n):
        d = Desc()
        if LIB.libusb_get_device_descriptor(devs[i], C.byref(d)) == 0:
            if d.idVendor == VID and d.idProduct == PID:
                target = devs[i]
    if target is None:
        print(f"no {VID:04x}:{PID:04x} device; seen {list_rm()}")
        LIB.libusb_free_device_list(devs, 1)
        LIB.libusb_exit(ctx)
        return None
    h = C.c_void_p()
    if LIB.libusb_open(target, C.byref(h)) != 0:
        print("libusb_open failed (permissions?)")
        LIB.libusb_free_device_list(devs, 1)
        LIB.libusb_exit(ctx)
        return None
    LIB.libusb_free_device_list(devs, 1)
    return ctx, h


def claim(h, iface):
    rc = LIB.libusb_claim_interface(h, iface)
    print(f"claim iface {iface}: rc={rc}")
    return rc == 0


def bulk_out(h, ep, data, timeout=3000):
    buf = C.create_string_buffer(data, max(len(data), 1))
    xfer = C.c_int(0)
    rc = LIB.libusb_bulk_transfer(h, ep, buf, len(data), C.byref(xfer), timeout)
    return rc, xfer.value


def bulk_in(h, ep, n=1024, timeout=2000):
    buf = C.create_string_buffer(n)
    xfer = C.c_int(0)
    rc = LIB.libusb_bulk_transfer(h, ep, buf, n, C.byref(xfer), timeout)
    return rc, buf.raw[:xfer.value]


def ts():
    return time.strftime("%H:%M:%S")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", default="oem parthash:boot")
    ap.add_argument("--no-cmd", action="store_true")
    ap.add_argument("--wait-chal", type=float, default=5.0,
                    help="seconds to wait for a 0x2002 challenge")
    ap.add_argument("--send", default=None, help="hex payload for iface1 OUT")
    ap.add_argument("--send-delay", type=float, default=0.0)
    ap.add_argument("--read-fb", type=float, default=6.0,
                    help="seconds to collect iface0 IN after the flow")
    ap.add_argument("--chal-in", action="store_true",
                    help="read iface1 IN regardless of challenge")
    ap.add_argument("--dev-info", action="store_true",
                    help="first send the 0x2000 request and read the 548B reply")
    ap.add_argument("--auth-read", type=float, default=0.7,
                    help="seconds to wait for an AuthBoot reply after --send")
    a = ap.parse_args()

    print(f"{ts()} start: cmd={a.cmd!r} send={'yes' if a.send else 'no'}")
    print(f"{ts()} usb before: {[hex(p) for p in list_rm()]}")
    dev = open_dev()
    if not dev:
        sys.exit(2)
    ctx, h = dev
    alive = True
    try:
        if not claim(h, 0) or not claim(h, 1):
            sys.exit(2)

        if a.dev_info:
            req = (bytes.fromhex("0187a7bb") + (0x2000).to_bytes(4, "little")
                   + (0x00010003).to_bytes(4, "little")
                   + b"Linux\0".ljust(16, b"\0"))
            rc, tx = bulk_out(h, IF1_EP_OUT, req, 3000)
            d = b""
            t0 = time.time()
            while time.time() - t0 < 3 and len(d) < 548:
                rc, part = bulk_in(h, IF1_EP_IN, 1024, 500)
                d += part
            print(f"{ts()} dev-info out rc={rc} tx={tx} reply n={len(d)} "
                  f"head={d[:16].hex()}")

        if not a.no_cmd:
            cmd = a.cmd.encode()
            rc, tx = bulk_out(h, IF0_EP_OUT, cmd, 2000)
            print(f"{ts()} fb cmd out rc={rc} tx={tx} data={cmd!r}")

        chal = b""
        t0 = time.time()
        if a.wait_chal > 0 or a.chal_in:
            while time.time() - t0 < max(a.wait_chal, 0.01):
                rc, d = bulk_in(h, IF1_EP_IN, 1024, 500)
                if d:
                    print(f"{ts()} chal in rc={rc} n={len(d)} hex={d.hex()}")
                    chal += d
                    if len(chal) >= 8:
                        break
            if not chal:
                print(f"{ts()} no challenge within {a.wait_chal}s")

        if a.send:
            if a.send_delay:
                time.sleep(a.send_delay)
            payload = bytes.fromhex(a.send.replace(" ", ""))
            rc, tx = bulk_out(h, IF1_EP_OUT, payload, 3000)
            print(f"{ts()} auth out rc={rc} tx={tx} len={len(payload)}")
            if rc != 0:
                alive = False

        # Collect any auth replies that come back.
        t0 = time.time()
        while time.time() - t0 < a.auth_read:
            rc, d = bulk_in(h, IF1_EP_IN, 1024, min(500, int(a.auth_read * 1000)))
            if d:
                print(f"{ts()} auth reply rc={rc} n={len(d)} hex={d.hex()}")
                break

        # Fastboot response (INFO/OKAY/FAIL), if the loop is alive.
        if a.read_fb > 0:
            t0 = time.time()
            got = b""
            while time.time() - t0 < a.read_fb:
                rc, d = bulk_in(h, IF0_EP_IN, 1024, 500)
                if d:
                    got += d
                    print(f"{ts()} fb in rc={rc} n={len(d)} data={d!r}")
                    if b"OKAY" in got or b"FAIL" in got or b"INFO" in got:
                        break
            if not got:
                print(f"{ts()} no fastboot response within {a.read_fb}s")
    except Exception as e:  # noqa: BLE001
        print(f"{ts()} exception: {e!r}")
        alive = False
    finally:
        try:
            LIB.libusb_release_interface(h, 1)
            LIB.libusb_release_interface(h, 0)
        except Exception:  # noqa: BLE001
            pass
        LIB.libusb_close(h)
        LIB.libusb_exit(ctx)
    time.sleep(0.5)
    after = list_rm()
    print(f"{ts()} usb after: {[hex(p) for p in after]}")


if __name__ == "__main__":
    main()
