#!/usr/bin/env bash
# Pull /data/local/tmp/bide_ctx.bin and summarize the candidates.
# Usage (one line, after a successful driver run): bash tools/pull_bide_ctx.sh
# Output: /tmp/bide_ctx_dump.txt
set -u
OUT=/tmp/bide_ctx_dump.txt
adb pull /data/local/tmp/bide_ctx.bin /tmp/bide_ctx.bin >/dev/null 2>&1 || {
  echo "pull failed (root run without [B] dump?)" > "$OUT"; echo "wrote $OUT"; exit 1; }
python3 -I - <<'EOF' > "$OUT" 2>&1
import struct
d=open('/tmp/bide_ctx.bin','rb').read()
print("file bytes", len(d), "candidates", len(d)//0x108)
for i in range(0, len(d)-0x107, 0x108):
    idx, off = struct.unpack('<II', d[i:i+8])
    c = d[i+8:i+0x108]
    q0 = struct.unpack('<Q', c[0:8])[0]
    session = c[8:8+64]
    cnt = struct.unpack('<Q', c[8+64:8+72])[0]
    ent = len(set(session))
    print(f"cand {idx} vaoff={off:08x} q0={q0:016x} kptr={q0>>56==0xff} "
          f"counter={cnt} ubytes={ent}")
    print("   session=" + session.hex())
EOF
echo "wrote $OUT"
