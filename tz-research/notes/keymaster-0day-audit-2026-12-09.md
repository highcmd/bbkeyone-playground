# keymaster TA — exhaustive reachable-surface audit (2026-12-09)

Target: `keyone-re/tz-research/artifacts/extracted/keymaster_dev.elf` (ELF32
ARM, Thumb-2, stripped; text VA = file_off − 0x3000, RW VA = file_off −
0x2080) and its `.img` container. Host-only, read-only.

## Bottom line

**No HLOS-reachable TZ write primitive was verified.** The confirmed faults are
read-only/DoS. The best un-audited parser — the external RSA ASN.1/DER
provider behind IMPORT_KEY — is the next target. For the persistent goal, the
missing piece is a 4-byte TZ write to clear the milestone bit at 0x8661c03c
(or a way to call the RPMB driver below the TA's bounded storage API).

## Dispatch map (dispatcher 0x978, ID table 0x30244)

Checks `cmd_len>3`, `rsp_len>3`. "0x77c gate" = storage bring-up latch; "fuse"
= milestone gate 0x156dc (returns −15 after `boot_linux`).

| cmd | name | handler | min len | gate |
|---|---|---|---|---|
| 0x101-0x106 | GET_SUPPORTED_* | 0x2b3c..0x3190 | 4-0xc | none |
| 0x108 | GENERATE_KEY | 0x1810 | 0xc/0x20 | none |
| 0x109 | GET_KEY_CHARACTERISTICS | 0x2118 | 0x1c/0x18 | none |
| 0x10b | IMPORT_KEY | 0x12edc | 0x18/0x20 | none |
| 0x10c | EXPORT_KEY | 0x138f8 | 0x20/0x18 | none |
| 0x10d | DELETE_KEY | 0x5a78 | 0xc/4 | 0x77c |
| 0x10e | DELETE_ALL_KEYS | 0x5d30 | 4/4 | 0x77c |
| 0x10f | BEGIN | 0x4b9c | 0x18/0x1c | none |
| 0x111 | UPDATE | 0x3fd8 | 0x1c/0x14 | none |
| 0x112 | FINISH | 0x34c8 | 0x1c/0x10 | none |
| 0x113 | ABORT | 0x32c8 | 0xc/4 | none |
| 0x200 | GET_VERSION | 0xb5e | 4/4 | 0x77c |
| 0x201 | SET_ROT | 0x12a18 | 0x2c/4 | fuse |
| 0x202 | READ_KM_DEVICE_STATE | 0x12658 | 0xc/0xc | fuse |
| 0x203 | WRITE_KM_DEVICE_STATE | 0x12838 | 0xc/0xc | fuse |
| 0x204 | MILESTONE_CALL | 0x15684 | 4/4 | none |
| 0x205 | GET_AUTH_TOKEN_KEY | 0x1571c | 8/0xc | 0x77c |
| 0x206 | SECURE_WRITE_PROTECT | 0x12c80 | — | fuse |
| 0x207 | SET_VERSION | 0xc4c | 0x18/4 | none |
| 0x1001/0x1002 | GK_ENROLL/VERIFY | 0x11068/0x11d34 | 0x20/0xc | 0x77c |
| 0x1003/0x1004 | GK deletes | 0x123c8/0x12448 | 8 or 4/4 | 0x77c |
| 0x10001-0x10005 | SOTER | 0x19628 | 4/4 | none |
| 1-4 | legacy v0 | 0x1745c | 0x20 | — |

Ungated layouts: 0x108 `{cmd;L;N;blobs;N×{tag,val/off,len}}`;
0x109 `{cmd;off;size;c;d;blob@cmd+off}`; 0x10b `{cmd;W;L;N;K;M;keymat;
params}`; 0x10c `{cmd;off;size;p_off;p_len;q_off;q_len;blob}`;
0x10f `{cmd;fmt;blob_off;blob_len;params_off;count;blob;params}`;
0x10d `{cmd;A;B;blob@cmd+A}`.

## Ranked candidates

### C1 — blob `size − 0x120` underflow (VERIFIED, read-only DoS)

Sites: 0x109 at 0x260c (sub at 0x25cc), 0x10c at 0x13ab8 (0x13a80), 0x10f at
0x5244 (0x5200), 0x10d at 0x5cac (0x5c6c). Blob routine 0x90f8 does a bounded
0x120 copy (0x144d4), then allocates a fixed 0x20 tag buffer (0x144a0) and
calls 0x16b44(op=4, src=cmd+off+0x120, len=B−0x120, out=0x20, tagbuf)
(HMAC-SHA-256-shaped), then compares 0x20 bytes (0x144d8). The huge length is
an **input** length; output is fixed 0x20. Reads TZ until an abort; auth
cannot pass after a fault. Primitive: TZ OOB read / TA data abort
(`scm_call ... -22`, app_id 65537). No write statically.

Exact 0x10c request: cmd 0x10c, cmd_len 0x140, rsp_len 0x400;
`{0x10c, off=0x20, size=0x100, p_off=0, p_len=0, q_off=0, q_len=0, 0}` +
0x120 filler. Control with size=0x120 (clean −33).

### C2 — IMPORT_KEY unchecked K (VERIFIED OOB read; prior on-device TA kill)

0x12edc → 0x10868 → per-alg table 0x326f8 (+0x18: AES 0xade4, HMAC 0x10f3c,
RSA 0xc464, EC 0xda9c); dispatch call 0x109a4. `K=u32@+0x10` is used as
`cmd+K` with **no range check** (only M is validated); AES/HMAC copy M bytes
from arbitrary cmd+K; RSA passes cmd+K and `(u16)M` to the ASN.1 parser; EC
parses a struct bounded by M. Known on-device: K=0x80000000, M=0x20 → TA
death (`scm_call ... 0xffffffffffffffa6`). No exfil statically.

### C3 — External RSA ASN.1/DER provider (HYPOTHESIS; top un-audited)

RSA import 0xc464 (W=1) calls 0x16fd0(K,(u16)M,&local[0x48]); veneer to
0x1d850 → 0x1dd9c dispatches through BSS global 0x2e470 (PIC slot 0x6b0e0):
table=[0x2e470], vtable=[table+0xc], fptr=[vtable+4]; output is a fixed
0x48-byte stack object (0xc480). The parser is not in keymaster_dev.elf;
`cmnlib64_dev.elf` RX carries the PKCS#8 `rsaEncryption` OID and DER tag
tables at VA 0x37960 (file 0x3a960); tz_dev also has RSA OIDs. DER length
handling (nested SEQUENCE, 0x81/0x82 long forms, declared-vs-actual) is the
classic OOB source. If buggy → TZ read/write depending on the provider.

### C4 — Legacy old-keyblob parser 0x17e3c (low confidence, OOB read)

Version check `u32[blob+4]&~1==2`; `off=u32[blob+8]`; `0x144d4(dst,dst_len,
blob+off,0x644)` with no bounds check on off; magic 0x4B4D4B42 on the
destination; write bounded by caller dst_len. BEGIN reaches it only if the
old-path selector applies (not captured).

### C5 — 0x205 fixed-size write past rsp_len (VERIFIED, NS only)

0x1571c builds a token on the stack, then 0x2151c writes ~0x40 bytes at
rsp+0xc even when rsp_len=0xc. Corrupts the NS QSEECom shared buffer only; not
a TZ write.

### C6 — Operation handle lifecycle (no UAF found; residual UPDATE parser)

BEGIN 0x4b9c creates entries via 0x14120 (20-entry table 0x31080+0x1c8, PRNG
handle, ctx ptr at +0x10). ABORT 0x32c8 frees via 0x14358 then clears
0x1435c. FINISH 0x34c8 frees at 0x3e9c then clears 0x3ed8 on every return.
UPDATE 0x3fd8 requires ctx+0x48==1, checks descriptors 0x40e4-0x44d8 with
overflow tests, dispatches 0x18c58 → 0x184c4/0x18318 or 0x6fc4. Full audit of
0x184c4 is the remaining gap; best residual write candidate once a valid
handle exists.

### C7 — Gatekeeper 0x1001/0x1002 (bounded)

ENROLL 0x11068 validates three regions with wrap tests (0x11194-0x113ba),
requires region-B length == 0x3a, allocates 0x5a, bounded copies. VERIFY
mirrors. No attacker offset escapes the request. Deletes write partition 1
through the validated 0x15570.

### C8 — TZ SSD (from the same-day audit; read-only)

XML length under-subtraction at 0x865a43c8 → OOB read/heap DoS; latent
class-0 pointer-as-length at 0x865a50d4 is signature-gated.

## RPMB / record 2012 path

- keymaster writer `0x15570(part,buf,len,off)` validates part<3, 512-byte
  alignment, and `base_sector[part]+off_sectors+len_sectors ≤ size[part]`
  (0x155b2-0x15604), then 0x1ee0c → SVC 0xFFFFFFD7 → tz syscall table
  0x865eab28 index 0x50 → handler 0x86583610 → storage service
  0x865aea7c(unit_ptr,sector,nsectors,buf). Reader 0x1545c → 0x1edd4 → SVC
  0xFFFFFFD8 → 0x86583650 → 0x865ae808.
- The TZ service maps unit ids via a 20-byte descriptor table at 0x8661c046
  and bounds the sector against the unit. There is **no raw RPMB LBA API** in
  the TA. Record 2012 (LK boot mode) is outside these logical units; the RPMB
  key stays in TZ.
- A TZ exploit for the persistent goal must either (a) get a 4-byte TZ write
  to clear the milestone bit at 0x8661c03c and use the LK/pre-milestone route,
  or (b) call the RPMB driver below 0x865aea7c with a crafted unit
  descriptor/LBA — no TA command exposes that.

## Next steps

1. **Emulator (paper design; unicorn not installed):** top target 0x10b RSA
   import through the external DER provider — map keymaster + cmnlib64, hook
   0x16fd0/0x1d850/0x1dd9c, resolve 0x2e470; corpus = valid PKCS#8 from
   keymaster-legacy.md §13.2/§14.2 plus malformed DER (declared>M, nested
   SEQUENCE, 0x81/0x82 lengths, zero lengths, K at/after cmd_len). Secondary:
   drive 0x10c C1 bytes and hook 0x16b44 to confirm the length argument is
   0xffffffe0 and the provider writes only 0x20 bytes.
2. **Host-only audit of the provider** (cmnlib64 / tz_dev ELF1 crypto service)
   for DER length handling; the dispatch table owner must be identified.
3. Device tests (sacrificial only, never 0x10e/0x1003/0x1004 on data):
   control 0x10c size=0x120 (−33), underflow size=0x100 (TA death, reboot);
   0x109/0x10f on separate boots; IMPORT control K=0x18/M=0x10 (status 0) and
   K=0x1000/M=0x10; RSA DER probe with `30 82 FF FF ...` (expect −44 unless
   the provider is unsafe).

## Verified vs hypotheses

Verified statically: dispatch map; 0x90f8 call sites and the underflow;
0x90f8's fixed 0x20 tag buffer and 0x16b44 use; IMPORT K unchecked and RSA
16-bit M truncation; RSA provider external dispatch (0x1dd9c/0x2e470);
cmnlib64 RSA OID at VA 0x37960; handle free-then-clear; GK bounds; no UAF in
FINISH/ABORT; TZ storage chain and unit table; no raw RPMB LBA API.

Hypotheses: a write inside the external HMAC/DER provider on edge lengths;
old-blob selector reachability of 0x17e3c; UPDATE 0x184c4; the exact owner of
the crypto dispatch table; whether record 2012's RPMB blocks overlap any QSEE
unit descriptor at runtime.

## Addendum — RSA/DER provider resolved (completed TZ audit)

- The RSA import DER provider is **cmnlib32 VA 0x62dc** (vtable+4; GOT
  0x2c050 = 0x62dd). It is strictly bounds-checked; no write primitive. The
  keymaster 3×m length bug is neutralized by the parser's caps. **C3 closed.**
- The 0x2e500 indirection is the **kmod crypto-primitive registry**, not a
  DER/HMAC service. tz_dev dispatcher 0x86582aec (QSEE callback 0x86584c04);
  storage is cmd −41/−40 → 0x86583610/0x86583650. kmod provider
  `{invoke=0x865894b0, ctx}` at 0x866056e0; op 0 with w3==0x1001
  (0x86589580) requires a descriptor length of exactly 4 (0x86589590) and
  looks up a 4-byte algorithm ID. keymaster's 0x1e50c call is an algorithm
  lookup; the actual HMAC handler (returned by the lookup, invoked via
  0x21240/0x212b4) remains unlocated — the C1 huge-length question stays
  open, though the keymaster-side 0x20 buffer is safe.
- tz_dev has **no PKCS#8/private-key parser**; its ASN.1 is secx509
  (X.509/SubjectPublicKeyInfo, 0x86598484 region) plus PKCS#1 v1.5. This
  confirms the import parser must be cmnlib32 0x62dc.
- 0x8661c03c is a **TZ crypto feature bitmap** (bit index bounded by
  `cmp w8,#0xc`, used as a shift; writers 0x865a6110/0x865a6128/0x865a6178
  stay within +0x3c..+0x3f). It does **not** overlap the RPMB unit table at
  0x8661c046 (touched only by storage handlers, id-bounded). No TA-writable
  path to either.
- New residual TZ **read-only** lead: cmd −67 (0xFFFFFFBD) → cert-container
  helper 0x8659c9a0; record walker 0x8659dae4 reads BE32 at `cur+0x24`
  before its size comparison → possible 4-byte over-read past a validated
  container (DoS/adjacent read, not returned to the caller). Cert provider
  op 0x22 (0x86595e88) validates lengths only against header fields (safe
  only if the descriptor length is trustworthy). No write, no milestone/RPMB
  reachability; 32-bit TA exposure unproven.

**Net:** no TZ write primitive, no milestone-mask or RPMB reachability found.
Next surfaces: the BEGIN/UPDATE/FINISH operation pipeline (residual parser
0x184c4, reachable with a legitimately generated key), the kmod HMAC handler,
and other TAs (SOTER 0x19628, cmnlib/cmnlib64, BIDE/blackber, FPC, IFAA).
