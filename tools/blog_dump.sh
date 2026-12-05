#!/system/bin/sh
# Started pre-window by wait_mem.sh; dumps the XBL log partition (blog) once
# the GhostLock capable window is active (CAP_DAC_OVERRIDE makes the raw
# block node readable from the shell uid).
i=0
while [ $i -lt 900 ]; do
  if dd if=/dev/block/bootdevice/by-name/blog of=/data/local/tmp/blog.bin bs=4096 2>/dev/null; then
    ls -l /data/local/tmp/blog.bin > /data/local/tmp/blog_done 2>&1
    exit 0
  fi
  sleep 2
  i=$((i+1))
done
echo timeout > /data/local/tmp/blog_done
