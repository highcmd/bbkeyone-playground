import ctypes, sys
lib=ctypes.CDLL("libusb-1.0.so.0")
lib.libusb_init.argtypes=[ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_open_device_with_vid_pid.argtypes=[ctypes.c_void_p,ctypes.c_uint16,ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype=ctypes.c_void_p
lib.libusb_control_transfer.argtypes=[ctypes.c_void_p,ctypes.c_uint8,ctypes.c_uint8,ctypes.c_uint16,ctypes.c_uint16,ctypes.POINTER(ctypes.c_ubyte),ctypes.c_uint16,ctypes.c_uint]
lib.libusb_control_transfer.restype=ctypes.c_int
ctx=ctypes.c_void_p(); lib.libusb_init(ctypes.byref(ctx))
h=lib.libusb_open_device_with_vid_pid(ctx,0x0fca,0x8040)
print("handle",h)
buf=(ctypes.c_ubyte*1024)()
def ctl(rt,req,wv,wi,ln=0,data=None):
    if data:
        for i,b in enumerate(data): buf[i]=b
    return lib.libusb_control_transfer(h,rt,req,wv,wi,buf,ln,1500)
def show(tag,r):
    if r>0: print(tag,"rc",r,":","".join(f"{buf[i]:02x}" for i in range(min(r,64))))
    else: print(tag,"rc",r)
# oversize device/config descriptors
for wl in (18,64,255,1024):
    show(f"DEV wl={wl}",ctl(0x80,6,0x0100,0,wl))
for wl in (9,55,255,1024):
    show(f"CFG wl={wl}",ctl(0x80,6,0x0200,0,wl))
# get status
for idx in (0,1,2,0x80,0x81,0x82,0xff):
    show(f"GET_STATUS idx={idx:#x}",ctl(0x80,0,0,idx,2))
# set/clear feature variants
for feat in (0,1,2,3):
    for idx in (0,1,2,0x81,0x82):
        r=ctl(0x00,3,feat,idx,0); print(f"SET_FEATURE f={feat} idx={idx:#x} rc={r}")
        r=ctl(0x00,1,feat,idx,0); print(f"CLR_FEATURE f={feat} idx={idx:#x} rc={r}")
# SET_DESCRIPTOR type 3 index 0x10 with 32 bytes
d=bytes(range(32))
for wv in (0x0300,0x0308,0x030f,0x0310):
    show(f"SET_DESC wv={wv:#06x}",ctl(0x00,7,wv,0x0409,32,d))
# vendor/class requests
for rt in (0x40,0xc0,0x41,0xc1):
    for wv in (0,0x0100,0xffff):
        r=ctl(rt,0x42,wv,0,16,bytes(16) if rt&0x80==0 else None)
        print(f"VEND rt={rt:#x} wv={wv:#06x} rc={r}")
