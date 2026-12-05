#!/system/bin/sh
# Wait until order-3+ free pages drop below THRESH (boot services consuming
# high-order blocks), then print the state. Bounded, no awk needed.
THRESH=${1:-45000}
MAX=${2:-100}
i=0
while [ $i -lt $MAX ]; do
  S=0
  while read line; do
    set -- $line
    [ $# -ge 5 ] || continue
    shift 4
    n=0
    for c in "$@"; do
      if [ $n -ge 3 ]; then S=$((S + c * (1 << n))); fi
      n=$((n+1))
    done
  done < /proc/buddyinfo
  echo "o3p=$S t=$i"
  [ "$S" -lt "$THRESH" ] && break
  sleep 3
  i=$((i+1))
done
# Start the MMC HWI helper early: this runs pre-window, where exec from
# /data is allowed; the helper then waits for the GhostLock capable window.
if [ -x /data/local/tmp/mmc_one ]; then
  if command -v setsid >/dev/null 2>&1; then
    ( setsid /data/local/tmp/mmc_one >/data/local/tmp/mmc_one.log 2>&1 & )
  else
    ( /data/local/tmp/mmc_one >/data/local/tmp/mmc_one.log 2>&1 & )
  fi
  echo "mmc_one started"
fi
if [ -x /data/local/tmp/blog_dump.sh ]; then
  ( setsid /data/local/tmp/blog_dump.sh >/data/local/tmp/blog_dump.log 2>&1 & )
  echo "blog_dump started"
fi
uptime
