#!/system/bin/sh
dump() {
  echo "=== date"; date
  echo "=== media.settings.xml"; getprop media.settings.xml
  echo "=== input devices"; cat /proc/bus/input/devices
  echo "=== leds"; ls -l /sys/class/leds 2>&1
  for d in /sys/class/leds/*; do
    echo "-- $d"; cat "$d/name" 2>/dev/null
    echo -n "brightness="; cat "$d/brightness" 2>/dev/null
    echo -n "max="; cat "$d/max_brightness" 2>/dev/null
    echo -n "manual_override_en="; cat "$d/manual_override_en" 2>/dev/null
    echo -n "brightness_override="; cat "$d/brightness_override" 2>/dev/null
    echo -n "trigger="; cat "$d/trigger" 2>/dev/null | head -c 120; echo
  done
  echo "=== i2c drivers"; ls -l /sys/bus/i2c/devices/*/driver 2>&1
  echo "=== power_supply"; ls /sys/class/power_supply 2>&1
  echo "=== wlan"; ls -l /sys/module/wlan/parameters 2>&1; echo -n "fwpath="; cat /sys/module/wlan/parameters/fwpath 2>/dev/null; echo
  echo -n "wlan.status="; getprop wlan.driver.status
  ls -l /sys/class/net /sys/class/net/wlan0 /persist /persist/WCNSS* /data/misc/wifi 2>&1
  cat /sys/class/net/wlan0/operstate 2>/dev/null
  echo "=== smd"; ls /sys/bus/platform/devices 2>&1 | grep -iE 'wlan|wcnss|ctrl'
  echo "=== wcnss_version"; cat /sys/devices/soc/a000000.qcom,wcnss-wlan/wcnss_version 2>&1; echo
  echo "=== mount"; mount
  echo "=== ps"; ps -A
  echo "=== interrupts"; cat /proc/interrupts
  echo "=== anr"; ls -l /data/anr 2>&1; cp /data/anr/traces.txt /haret_sd/haret-lineage/anr.txt 2>/dev/null
  echo "=== done"
}
light_override() {
  for l in keyboard-backlight keyboard-backlight_1 keyboard-backlight_2 keyboard-backlight_3 keyboard-backlight_4; do
    echo 0 > /sys/class/leds/$l/manual_override_en 2>/dev/null
    echo 63 > /sys/class/leds/$l/brightness_override 2>/dev/null
  done
}
sleep 45
dmesg > /haret_sd/haret-lineage/dmesg.txt 2>&1
dump > /haret_sd/haret-lineage/diag.txt 2>&1
light_override
sleep 1
{
  echo "=== after light_override"
  for d in /sys/class/leds/keyboard-backlight*; do
    echo -n "$d brightness="; cat "$d/brightness" 2>/dev/null
    echo -n "brightness_override="; cat "$d/brightness_override" 2>/dev/null
  done
  dmesg | tail -40
} > /haret_sd/haret-lineage/ledtest.txt 2>&1
sleep 60
dump > /haret_sd/haret-lineage/diag2.txt 2>&1
