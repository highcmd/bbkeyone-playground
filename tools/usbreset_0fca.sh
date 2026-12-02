#!/bin/bash
# Reset the BlackBerry USB device to unwedge the adb gadget.
line=$(lsusb | grep -m1 0fca) || exit 1
b=$(echo "$line" | awk '{print $2}')
d=$(echo "$line" | awk '{print $4}' | tr -d ':')
python3 - "$b" "$d" <<'EOF' || exit 1
import sys, fcntl, os
p = '/dev/bus/usb/%s/%s' % (sys.argv[1], sys.argv[2])
fd = os.open(p, os.O_WRONLY)
fcntl.ioctl(fd, 0x5514, 0)
EOF
echo "usbreset bus=$b dev=$d"
