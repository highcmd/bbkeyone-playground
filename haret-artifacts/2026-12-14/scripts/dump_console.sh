#!/bin/bash
cd /home/dev/deeps/keyone-re || exit 1
adb forward tcp:4444 tcp:4444 >/dev/null 2>&1
timeout 6 python3 tools/kone.py --check >/dev/null 2>&1 || { echo "NO ROOT"; exit 3; }
timeout 20 python3 tools/kone.py --timeout 15 'rmmod prd 2>/dev/null; /system/bin/insmod /data/local/tmp/prd.ko pa=0x9FF80000 len=16; dmesg | grep prd:' 2>/dev/null | grep prd: > /tmp/console_hdr.txt
python3 - <<'PY'
import re,struct
h=open('/tmp/console_hdr.txt').read()
m=re.search(r'9ff80000 ((?:[0-9a-f]{2} )+)',h)
if not m:
    print("no header"); open('/tmp/console_meta','w').write("0 0"); raise SystemExit
b=bytes.fromhex(m.group(1).replace(' ',''))
sig,start,size=struct.unpack_from('<III',b,0)
print("sig=%08x start=%#x size=%#x"%(sig,start,size))
open('/tmp/console_meta','w').write("%d %d"%(start,size))
PY
read START SIZE < /tmp/console_meta
TOTAL=$SIZE
[ "$TOTAL" -eq 0 ] && exit 0
BASE=$((0x9FF8000C)); OFF=0; : > /tmp/console_full.txt
while [ $OFF -lt $TOTAL ]; do
  LEN=3400; REM=$((TOTAL-OFF)); [ $LEN -gt $REM ] && LEN=$REM
  PA=$(printf '0x%X' $((BASE+OFF)))
  timeout 25 python3 tools/kone.py --timeout 20 "rmmod prd 2>/dev/null; /system/bin/insmod /data/local/tmp/prd.ko pa=$PA len=$LEN; dmesg | grep 'prd:'" 2>/dev/null | grep 'prd:' >> /tmp/console_full.txt
  OFF=$((OFF+LEN))
done
python3 - <<'PY'
import re
regs={}
for ln in open('/tmp/console_full.txt',errors='replace'):
    m=re.search(r'prd: ([0-9a-f]{8}) ((?:[0-9a-f]{2} )+)',ln)
    if m: regs[int(m.group(1),16)]=bytes.fromhex(m.group(2).replace(' ',''))
start,size=map(int,open('/tmp/console_meta').read().split())
base=0x9FF8000C
out=bytearray()
for off in range(0,size,16):
    pa=base+off
    out+=regs.get(pa,b'\x00'*16)[:min(16,size-off)]
open('/tmp/console_new.bin','wb').write(out)
txt=out.decode('latin1',errors='replace')
open('/tmp/console_new.txt','w').write(txt)
lines=txt.splitlines()
print("bytes=%d lines=%d"%(len(out),len(lines)))
print("--- tail 25 ---")
print('\n'.join(lines[-25:]))
PY
