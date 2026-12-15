# TZ SSD SCM surface — static audit (2026-12-09)

Target: `keyone-re/tz-research/artifacts/extracted/tz_dev.elf` (AArch64,
stripped) and the ABT975 LK. Host-only, read-only.

## Bottom line

The pre-auth `flash:` → TZ SSD path does **not** yield an unlock primitive.
The SSD handler is not a binary header parser with attacker-controlled
offsets; it is an **XML metadata parser**, and the write-back/decrypt paths
run only after an RSA-2048/SHA-256 signature chain succeeds. One real
pre-auth bug exists: a length under-subtraction in the parser gives a TZ OOB
read / heap-exhaustion DoS (no write). `protect_keystore` is pre-auth
reachable with attacker data but its container parser is bounds-sound and
performs no persistent I/O. The most serious latent defect (huge in-place NS
writes) needs a valid OEM-signed SSD image.

## SIP surface

Table VA 0x865f8400, 24-byte records
`{u64 handler; u32 0; u32 fn_id; u32 arginfo; u32 argc}`:

| fn_id | handler | arginfo | role |
|---|---|---|---|
| 0x02000701 | 0x8657d824 | 0xa2 | stub `mov w0,#-2; ret` (svc7 cmd1 disabled) |
| 0x02000702 | 0x865a3ddc | 0xa2 | SSD image encrypt/parse |
| 0x02000705 | 0x8659e57c | 0x22 | protect_keystore |
| 0x02000706 | 0x865a3f24 | 0x82 | is_encrypted classifier |
| 0x02000707 | 0x865a3b88 | 0x804 | full-image decrypt (not attacker-reachable) |
| 0x02000708 | 0x865a3db0 | 0x8006 | full-image variant |
| 0x02000603 | 0x86574a88 | 0x1 | version/mode gate |

Correction to the LK note: 0x865a0ef4 is a no-arg getter returning the 0x2000
cap, not a protect callee.

## SSD header (XML, verified)

- magic1 `<SSD_METADATA>` (14 B at 0x865f41c9) must lie in the first 0x26 bytes
  at an even offset (0x865a5d60).
- magic2 `<?xml version="1.0" encoding="UTF-8"?>` (38 B at 0x865ebf58) must be
  4-byte aligned; its offset is not otherwise bounded (0x865a5da0).
- Matcher 0x865a5a9c is a byte-wise memmem; 0x865a5328 is a 22-state machine
  over 11 tag pairs (jump tables 0x865ebdf8/0x865ebea8; tags at 0x865ebf80:
  SSD_METADATA, MD_SIGN, ... MD_SIGNATURE).
- Values are base64-decoded into fixed ctx fields (0x10/0x20/0x100
  capacities; decoded length must equal the capacity).
- Header size H at ctx+0x270; `new_image_ptr = align4(xml_magic + H)`.
- Algorithm strings: AES-128-ENCRYPT (0x865f4184), NULL, NO_PAD, CBC_MODE,
  AES-128, RSA-2048, PKCS#1-V1.5, SHA-256.

## Finding 1 — pre-auth XML length under-subtraction (OOB read / heap DoS)

In classifier 0x865a42e0:

```
0x865a43c0  sub x5,x22,x21     ; d = magic2 - P
0x865a43c4  lsr x6,x5,#2       ; d >> 2
0x865a43c8  sub w23,w23,w6     ; L = S - (d>>2)   (should be S - d)
0x865a4410  bl  0x865a5328     ; parser(magic2, L, ...)
```

`L > S-d` by `0.75*d`, so the parser scans up to ~`0.75*(S-38)` bytes past the
validated `[P,P+S)` range (endpoint up to ~`P+1.75*S`), before any signature
check. The parser mallocs/copies the matched `<MD_SIGN>` span
(0x865a5570: `malloc(span); memcpy(...)`), so a large span gives an
attacker-sized TZ heap allocation/copy.

Reachability: LK `cmd_flash` 0x8f6304ac calls the SSD SCM logic before
`authboot_check_partition_permission` 0x8f63a6a0. `flash:ssd`/`flash:tqs` →
encrypt_scm; any other name → decrypt_scm_v2. For version <=1, encrypt is
entered only if the download buffer starts with `ssdksimg` (0x8f62fe9c), so a
blob beginning with that magic triggers it on either branch.

Minimal blob: S = download size; `ssdksimg` at 0; `<SSD_METADATA>` at even
offset <= 0x25; filler; `<?xml ...?>` at d (d%4==0, d<=S-38). A large d gives
the over-read; no close tag is needed.

Severity: pre-auth (no root/password), TZ-context OOB read of NS RAM, possible
data abort/reset, attacker-sized TZ heap allocation (up to hundreds of MB).
**No write, no host-visible leak, no persistence.** Low-to-medium DoS.

Minimal later test (sacrificial unit): `download:` the blob, `flash:tqs`
(almost certainly not a real partition → no eMMC write); control with
d=0x28; confirm `partition-type:tqs` is absent via getvar first.

## protect_keystore 0x8659e57c / 0x8659d36c (bounded, no persistence)

- `size = min(*size,0x2000)`; requires ptr 4-byte aligned, no 32-bit ptr+size
  carry, range validation via 0x86546f98, `size >= 0x1e9`, and
  `memcmp(ptr,"ssdksimg",8)==0`.
- `malloc(size-8)`, copy `[ptr+8,ptr+size)`, run container parser 0x8659d36c
  on the copy, copy back to ptr+8, update LK ptr/size.
- Bounds verified: entry `len=u32[entry+0x24]` nonzero; rejects `len+0x38`
  overflow and ptr wrap; `len+0x38 <= remaining`; remaining decreases by the
  validated stride. First-entry minimum bounds the 0x24-byte descriptor table
  (`u32[buf+0x24] >= count*0x24+8` in 64-bit, or >=0x170). Entry processor
  `malloc(len+0x40)`, `memcpy(dst,entry+0x38,len)`, destination offsets
  +0x1c/+0x3c + len stay within len+0x40. Tag lookup copies <=0x40 bytes.
- **No MMC/RPMB/keymaster storage calls** in the path; crypto is local on the
  heap copy; write-back is only to the caller's NS buffer. No pre-auth
  persistent write (no RPMB 2012 / device-info write).

## is_encrypted 0x865a3f24 and full-image 0x707/0x708

- Checks sound: `size >= 0x328`, `size=min(size,0x2000)`, 4-byte alignment,
  32-bit ptr+size carry, range validation; binary classifier 0x8659d8a0;
  status 0/1/2/3/5/6 written to the SCM out word.
- LK wrapper 0x8f616d10 builds SCM args `{min(*size,0x80), *ptr}` for fn 0x706,
  so the 0x328 minimum fails immediately (status 2) or the small-value range
  check fails (status 1); LK does not invoke fn 0x707/0x708 with attacker
  data on plausible mappings.
- Residual unknown: the SCM dispatcher was not located, so arginfo
  0x82/0x22/0xa2 marshalling is inferred. A dispatcher audit or one
  sacrificial observation is needed to fully close this.

## NS validator 0x86546f98

No copy; validates `[ptr,ptr+len)` in two stages: a per-1 MiB page bitmap at
0x8661bc54 (fail if any bit set) and a runtime table at
`[0x865ff0f8]=0x865fef78` (18-byte entries {key,flags,start,end}; static
entries include 0x20000-0x10000000, 0-0xfffffffff, 0x866fd000-0x866fe000,
0x86500000-0x86700000 (TZ image)). Callers do the 32-bit overflow checks.
Caveat: the 8-byte pointer load includes the next word; LK's parser leaves it
uninitialized at sp+8, so if nonzero the second check sees a >4 GiB pointer —
runtime-dependent reachability caveat for the whole encrypt path.

## Latent defect — class-0 decrypt pointer-as-length (signature-gated)

The other caller 0x865a41b0 proves the ABI of 0x865a4ce4:
`w4 = length, x5 = buffer`, with alignment/overflow checks. The encrypt
worker 0x865a5240 does not set x4/x5 at its call 0x865a52d4; on the class-0
success block 0x865a42e0 leaves `w4 = align4_ptr+3`, `x5 = newptr`. The cipher
loop 0x865a50d4 then uses `w24 = newptr+3` as the byte count and decrypts in
place over ~newptr (~2.7 GB) from the valid NS buffer. Reachable only with a
valid OEM-signed SSD image (class 0 requires the RSA/SHA chain and
IMG_ENC_ALGO=AES-128-ENCRYPT). Massive NS corruption/DoS, cannot reach LK
(0x8f600000 is below the buffer). Not attacker-reachable without a signed
image.

## Ranked assessment

1. Pre-auth TZ OOB read + heap-exhaustion DoS via `S-(d>>2)` — verified;
   low-medium; no write.
2. Latent class-0 decrypt pointer-as-length — high-confidence code defect;
   needs a valid signature; severe NS corruption if reachable.
3. Unresolved SCM arg marshalling for fn 0x706/707/708 — static evidence
   fail-safe; needs a dispatcher audit/observation.
4. protect_keystore pre-auth container parser — reachable, bounds-sound, no
   persistent I/O (verified negative).
5. is_encrypted — sound; size capped at 0x80 by LK.

## Conclusion

The pre-auth TZ SSD surface is closed for the unlock goal: the only confirmed
attacker-triggerable bug is an OOB read/DoS, and the write paths require an
OEM signature. Together with the LK fastboot audit, this closes the
fastboot-reachable attack surface found so far. Remaining for a persistent
unlock: a TZ/TA memory-corruption 0day (e.g. keymaster RPMB access) or the
high-risk crafted Area 2.

Verified: SIP table/mapping; LK wrapper structs/call order; encrypt checks;
XML tag vocabulary/parser; the >>2 arithmetic and resulting over-read;
protect_keystore caps/minimum/magic/container checks and memcpy bounds;
absence of storage I/O in the seen protect path; class gating.

Hypotheses/unknowns: dispatcher arginfo semantics; runtime svc6/cmd3 version;
whether LK's uninitialized sp+8 high word is zero; realm-table/bitmap
acceptance; existence of a signed AES image; RSA/verification helper length
bugs (not audited in depth).
