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
uptime
