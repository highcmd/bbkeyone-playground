#!/system/bin/sh
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null
while true; do
  sleep 8
  echo t > /proc/sysrq-trigger 2>/dev/null
done
