import ctypes
lib=ctypes.CDLL("libusb-1.0.so.0")
lib.libusb_init.argtypes=[ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_open_device_with_vid_pid.argtypes=[ctypes.c_void_p,ctypes.c_uint16,ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype=ctypes.c_void_p
lib.libusb_control_transfer.argtypes=[ctypes.c_void_p,ctypes.c_uint8,ctypes.c_uint8,ctypes.c_uint16,ctypes.c_uint16,ctypes.POINTER(ctypes.c_ubyte),ctypes.c_uint16,ctypes.c_uint]
lib.libusb_control_transfer.restype=ctypes.c_int
ctx=ctypes.c_void_p(); lib.libusb_init(ctypes.byref(ctx))
h=lib.libusb_open_device_with_vid_pid(ctx,0x0fca,0x8040)
buf=(ctypes.c_ubyte*1024)()
def ctl(rt,req,wv,wi,ln):
    return lib.libusb_control_transfer(h,rt,req,wv,wi,buf,ln,800)
# unknown/standard request sweep, IN and OUT
odd=[]
for rt in (0x80,0x00):
    for req in range(0,0x30):
        for wl in (0,16):
            r=ctl(rt,req,0,0,wl)
            if r>=0 and req not in (0,1,3,5,6,7,8,9):
                odd.append((hex(rt),req,wl,r))
print("non-stall odd:",odd[:20])
# setup state edges
tests=[("SET_CONFIG 0",0x00,9,0,0,0),("SET_CONFIG 1",0x00,9,1,0,0),
       ("SET_CONFIG 2",0x00,9,2,0,0),("SET_CONFIG 255",0x00,9,255,0,0),
       ("SET_ADDR 1",0x00,5,1,0,0),("SET_ADDR 0",0x00,5,0,0,0),
       ("GET_CONFIG",0x80,8,0,0,1),("GET_IFACE",0x81,10,0,0,1),
       ("GET_DESC dev wl0",0x80,6,0x0100,0,0),("GET_DESC dev wl1",0x80,6,0x0100,0,1)]
for name,rt,req,wv,wi,wl in tests:
    r=ctl(rt,req,wv,wi,wl); print(name,"rc",r, ("" if r<=0 else "".join(f"{buf[i]:02x}" for i in range(min(r,16)))))
# liveness: device descriptor still fine?
r=ctl(0x80,6,0x0100,0,18); print("liveness DEV rc",r)
