#!/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
echo "HELLO FROM ALPINE $(cat /etc/alpine-release)"
uname -a
id
echo "cmdline: $(cat /proc/cmdline)"
echo "--- / ---"
ls /
echo "--- busybox: $(busybox 2>&1 | head -1)"
echo "--- busybox applets: $(busybox --list 2>/dev/null | wc -l)"
echo "--- apk ---"
/sbin/apk --version 2>/dev/null || echo no-apk
echo "SHELL-OK"
