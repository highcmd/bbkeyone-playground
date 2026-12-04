import ctypes, sys
lib = ctypes.CDLL("libusb-1.0.so.0")
lib.libusb_init.argtypes=[ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_init.restype=ctypes.c_int
lib.libusb_open_device_with_vid_pid.argtypes=[ctypes.c_void_p,ctypes.c_uint16,ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype=ctypes.c_void_p
lib.libusb_control_transfer.argtypes=[ctypes.c_void_p,ctypes.c_uint8,ctypes.c_uint8,ctypes.c_uint16,ctypes.c_uint16,ctypes.POINTER(ctypes.c_ubyte),ctypes.c_uint16,ctypes.c_uint]
lib.libusb_control_transfer.restype=ctypes.c_int
ctx=ctypes.c_void_p()
print("init",lib.libusb_init(ctypes.byref(ctx)))
h=lib.libusb_open_device_with_vid_pid(ctx,0x0fca,0x8040)
print("handle",h)
if not h: sys.exit(1)
buf=(ctypes.c_ubyte*256)()
def ctl(rtype,req,wval,widx,wlen=255):
    return lib.libusb_control_transfer(h,rtype,req,wval,widx,buf,wlen,1500)
# device descriptor
r=ctl(0x80,6,(1<<8)|0,0,18)
print("DEV rc",r,":","".join(f"{buf[i]:02x}" for i in range(max(r,0))))
# config descriptor
r=ctl(0x80,6,(2<<8)|0,0,64)
print("CFG rc",r,":","".join(f"{buf[i]:02x}" for i in range(max(r,0))))
# string descriptors: index sweep, langid 0x0409 and 0
for lang in (0x0409,0):
    print("== lang",hex(lang))
    for idx in list(range(0,16))+[0x20,0x40,0x80,0xff]:
        r=ctl(0x80,6,(3<<8)|idx,lang,255)
        if r>0:
            data="".join(f"{buf[i]:02x}" for i in range(min(r,32)))
            print(f"idx {idx:#04x} rc {r} data {data}")
        else:
            print(f"idx {idx:#04x} rc {r}")
