#!/system/bin/sh
# Runs as uid 0 from the GhostLock ROOT_DUMP trigger; keep the early part fast.
LOG=/data/local/tmp/postroot.log
exec >>"$LOG" 2>&1
echo "[post] start"
id
setenforce 0 2>&1 || true
echo -n "[post] enforce="; getenforce 2>&1

D=/dev/block/bootdevice/by-name
[ -d "$D" ] || D=/dev/block/platform/soc/7824900.sdhci/by-name
echo "[post] dump devinfo"
dd if="$D"/devinfo of=/data/local/tmp/devinfo.bin bs=4096 2>&1

echo "[post] qsee inline off:0"
timeout 15 /data/local/tmp/qsee_client --dev /data/local/tmp/devinfo.bin --ptr off:0 --inline --cmd 0x203 --start-size 16384
echo "[post] qsee header phys"
timeout 15 /data/local/tmp/qsee_client --dev /data/local/tmp/devinfo.bin --ptr phys --cmd 0x203 --start-size 16384
echo "[post] qsee header user"
timeout 15 /data/local/tmp/qsee_client --dev /data/local/tmp/devinfo.bin --ptr user --cmd 0x203 --start-size 16384
echo "[post] qsee header zero"
timeout 15 /data/local/tmp/qsee_client --dev /data/local/tmp/devinfo.bin --ptr zero --cmd 0x203 --start-size 16384
echo "[post] qsee inline off:12"
timeout 15 /data/local/tmp/qsee_client --dev /data/local/tmp/devinfo.bin --ptr off:12 --inline --cmd 0x203 --start-size 16384

echo "[post] dump aboot/tz/misc"
dd if="$D"/aboot of=/data/local/tmp/aboot.bin bs=4096 2>&1
dd if="$D"/tz of=/data/local/tmp/tz.bin bs=4096 2>&1
dd if="$D"/misc of=/data/local/tmp/misc.bin bs=4096 2>&1
echo "[post] firmware listing"
ls -lZ /firmware/image 2>&1 | head -120
echo "[post] libs"
ls -lZ /vendor/lib64/libQSEEComAPI.so /system/lib64/libQSEEComAPI.so 2>&1

sync
chmod 644 /data/local/tmp/postroot.log /data/local/tmp/devinfo.bin \
  /data/local/tmp/aboot.bin /data/local/tmp/tz.bin /data/local/tmp/misc.bin 2>/dev/null
echo "[post] done"
sync
