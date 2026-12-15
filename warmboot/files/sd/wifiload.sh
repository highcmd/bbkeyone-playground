#!/system/bin/sh
# Wait until wcnss-service has triggered WCNSS via /dev/wcnss_wlan, then
# kickstart the built-in prima driver early enough for WifiService.
sleep 3
if [ ! -d /sys/class/net/wlan0 ]; then
    echo sta > /sys/module/wlan/parameters/fwpath
fi
