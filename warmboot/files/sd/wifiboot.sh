#!/system/bin/sh
# Fallback at boot_completed: ensure wlan0 exists (load prima if early failed)
if [ ! -d /sys/class/net/wlan0 ]; then
    echo sta > /sys/module/wlan/parameters/fwpath
fi
