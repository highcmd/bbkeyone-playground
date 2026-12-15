# LK ABT975 follow-up audit — DWC3/UDC, SVC/SSD, bbauthtool (2026-12-09)

Target: `keyone-re/autoloader_abt975/target/product/bbry_qc8953/emmc_appsboot.mbn`
(VA→file `0xa000+(VA-0x8f600000)`); reference 2017 LK with symbols;
TZ: `keyone-re/tz-research/artifacts/extracted/tz_dev.elf` (AArch64, stripped).

## Bottom line

No controllable write to the LK RWE segment was found on any surface — the
whitelist type field `0x8f6e10d4`, the insecure flag `0x8f798fb4`, and the
verify code remain unpatchable from fastboot. DWC3/UDC is clean (one pre-auth
panic DoS). The highest-value new lead is a **live pre-auth TZ surface**: the
SSD image encrypt/protect_keystore SCM calls reachable with attacker data via
`flash:ssd` before the partition permission check. bbauthtool remains a
secure-random-canary-gated DoS.

## Part 1 — DWC3/UDC class and vendor paths: CLOSED

- `udc_handle_setup` 0x8f625310 indexes only on `(bmRequestType<<8)|bRequest`.
  Handled: SET_ADDRESS 0x0005, SET_CONFIGURATION 0x0009, SET_SEL 0x0030,
  SET_ISOCH_DELAY 0x0031, interface SET_FEATURE 0x0103, endpoint
  CLEAR/SET_FEATURE 0x0201/0x0203, GET_STATUS 0x8000/0x8100/0x8200,
  GET_DESCRIPTOR 0x8006, GET_CONFIGURATION 0x8008.
  **SET_INTERFACE (0x010B), GET_INTERFACE (0x810A), all class (0x21xx/0xA1xx)
  and vendor (0x40xx) requests fall to the unimplemented path 0x8f625398**
  (log + return −1).
- GET_DESCRIPTOR 0x8f625584: `memcpy(udc+0x20, desc, min(desc->len,wLength))`,
  qualifier clamped to 10; descriptors are device-static (no SET_DESCRIPTOR).
- SET_CONFIGURATION 0x8f6256e4: walks the device's own descriptor list; host
  wValue only tested zero/nonzero.
- SET_ADDRESS 0x8f6254bc → 0x8f62426c: writes DCFG bits, MMIO only.
- Endpoint SET/CLEAR_FEATURE 0x8f6256b0/0x8f625404: idx 0..31 used as
  `DEPCMD` register offset `0xc80c+16*idx`, fixed stack command struct; no
  RAM array indexing. Reserved endpoint can spin on CMDACT (DoS).
- SET_SEL 0x8f6254d8 → `dwc_transfer_request` 0x8f623c50: fixed 512-byte UDC
  request buffer (memalign(64,512) in usb30_udc_init 0x8f625b54), data
  bounded by wLength and the request; completion 0x8f624da8 never parses it.
- `dwc_request_queue` 0x8f621d38 rejects endpoint index >7; fixed-stride TRB
  rings; host length only splits payload TRBs (≤0xFFF8), no RWE destination.
- `usb30_usb_read/write` 0x8f631268/0x8f631108: chunk caller buffer by actual
  completion count (16 MiB cap); completion 0x8f630dd4 writes length/status.
- `bbusb_receive` 0x8f675648: single caller 0x8f63b0a0 with a 0x400 stack
  buffer and fixed length; rejects <8/>0x224, copies ≤0x224 into malloc(0x224).
  `bbusb_send` 0x8f6757d4: 0x440 stack buffer with a length check.
- **New DoS:** GET_CONFIGURATION with `wValue≠0 || wIndex≠0 || wLength≠1`
  (0x8f625460→0x8f6259dc→0x8f625a00) and SET_SEL with `wLength==0`
  (0x8f6254d8→0x8f625a84→0x8f625a78) route to `_panic` 0x8f67c21c.
  Pre-auth LK reset, no memory write.

## Part 2 — SVC/SSD pre-permission calls: LK safe, live pre-auth TZ surface

- `cmd_flash` 0x8f6304ac calls the constant-return-1 gate 0x8f6286bc, so every
  `flash:` tail-calls parser 0x8f62fd68 with
  `(partition_name, download_buf=0xa0100000, download_size)` **before**
  `authboot_check_partition_permission` 0x8f63a6a0 (at 0x8f62fe40) and the
  writers (0x8f62ffa8/c0/d0).
- SCM call sites (2017-name mapping, delta 0x18a4):
  - `encrypt_scm` 0x8f616bbc — SCM `0x02000702` (svc7 cmd2), arginfo 0xa2,
    args `{&image_ptr,&image_size}`; called at 0x8f62fdec.
  - `decrypt_scm` 0x8f61698c — `0x02000701` (svc7 cmd1), args
    `{&ptr,&size}` (magic path "tzssdimg"/"ssdksimg").
  - `decrypt_scm_v2` 0x8f616f9c; header classifier
    `ssd_image_is_encrypted` 0x8f616d10 — `0x02000706` (svc7 cmd6),
    args `{ptr,min(size,0x80)}`.
  - `scm_svc_version` 0x8f6171f4 — `0x02000603` (svc6 cmd3); version gate on
    `out>>22`.
  - `scm_protect_keystore` 0x8f617330 — `0x02000705` (svc7 cmd5), args
    `{ptr,size}`.
- Flow by partition name (before permission): `"ssd"` or `"tqs"` →
  `encrypt_scm(&ptr,&size)`; `"ssd"` and encrypt returned 0 →
  `scm_protect_keystore(ptr,size)`; any other name → `decrypt_scm_v2`.
  String anchors: "ssd" 0x8f6d0a54, "tqs" 0x8f6dacf8.
- LK-side preparation is cache maintenance only (0x8f627c40); no allocation or
  copy; SCM structs are fixed 4-6 word stack frames. encrypt/decrypt pass
  `&size`, so TZ can rewrite the size word later consumed by
  protect_keystore (a TZ→LK→TZ length, not an LK write).
- Reachability: `flash:` is AuthBoot type 1; a nonexistent name passes the
  partition check but the later lookup fails (no eMMC write). Thus `flash:zzz`
  exercises `decrypt_scm_v2` on attacker data; `flash:ssd` exercises
  `encrypt_scm` + `protect_keystore`. If the svc6/cmd3 version gate returns
  ≤1 the non-magic path skips the full-image SCM call; prepend the SSD header
  ("tzss"+"dimg" or "ssdk"+"simg") to force it either way.
- TZ dispatch table: VA 0x865f8400 (PT_LOAD off 0xc8800, VA 0x865e5000),
  24-byte records `{handler,0,0,fn_id,arginfo,argc}`. Handlers:
  - decrypt 0x8657d824 — stub `mov w0,#-2; ret` (**svc7 cmd1 disabled**).
  - encrypt 0x865a3ddc — real; secure-copies the 4-byte size and 8-byte
    pointer from NS (0x86546f98), checks alignment and `ptr+size` overflow,
    encrypts in place.
  - protect_keystore 0x8659e57c — real; same NS reads, then 0x865a0ef4.
  - is_encrypted 0x865a3f24 — real; header field sums with a bounds check.
  - svc6/cmd3 0x86574a88 — version/mode handler.
- Assessment: attacker data lands in the download/scratch buffer and TZ
  validates the NS pointer/size; a forward in-place write cannot reach
  `0x8f6xxxxx`. **Open:** whether `protect_keystore` writes persistent
  protected storage pre-auth, and whether an SSD header internal length/offset
  can drive a TZ out-of-range write. That is a TZ audit + sacrificial-unit
  test — now the highest-value lead.

## Part 3 — bbauthtool RTAS_SIGN: DoS, two variants, canary-gated

- Event 0x8f63cdf4 frame: `push {r4-r9,lr}`, `sub sp,#0x21c`; out = sp+16
  (512 B); canary at sp+532 (out+516); saved LR at sp+564 (out+548).
- Wrapper 0x8f65c434 builds descriptors `{tag5,strlen(a),a}`,
  `{tag6,c,msg+40}` with `c=u32[msg+296]`. Builder 0x8f65be14: total
  `r2=4+len0+c`, `r7=r2+0x81`, `malloc(r2+0x1e)`, `malloc(r7)`; outlen check
  at 0x8f65bef0 uses **`uxth`**; encoder 0x8f65b780 writes `2+len` per
  descriptor and always copies both; final `memcpy(out+0x28,enc,r7)` at
  0x8f65c09c (out+0x28 = out+24+[key+4]; NVSIG key entry 0x8f79926c,
  [key+4]=0x10).
- **Variant A:** `c=2^32-4-len0` → total wraps to 0 → ~30 B allocation,
  ~500 B descriptor-0 heap overflow, then descriptor-1 ~4 GB memcpy faults.
  Data-abort handler 0x8f6264c4 → exception_die; no setjmp/longjmp. Heap is
  above both target globals; forward copies cannot reach them. DoS.
- **Variant B (new):** choose `c≈0x1007A` so `uxth(r7+0x10+0x18) ≤ 512`
  while real `r7≈0x10100`; encoder reads ~64 KB from msg+40, signer
  0x8f66fe44 runs, final memcpy writes ~64 KB to out+0x28, overwriting the
  canary (out+516) and saved LR (out+548), both inside the attacker-controlled
  payload (b starts near copy offset 0x12). **The gate is the stack canary**:
  `__stack_chk_guard` 0x8f7d1034 comes from `secure_random` 0x8f617a2c
  (SCM svc10/cmd1) per boot; the LCG fallback 0x8f67d96c is used only if the
  SCM fails. The canary check at 0x8f63ce4c runs before the epilogue;
  `__stack_chk_fail` 0x8f67c2a4 → `_panic`. Reliable pre-auth reset, control
  only with a canary leak (hypothesis). No other attacker descriptor builder
  call exists (0x8f65c3b0 passes count=0).

## Ranked candidates

1. **Pre-auth TZ SSD SCM surface** — `flash:ssd` → encrypt_scm
   (0x02000702) → protect_keystore (0x02000705); `flash:<other>` →
   decrypt_scm_v2. Attacker data, pre-permission, **no root**. Not an LK RWE
   write; highest research value (possible TZ corruption or persistent
   keystore write). Handlers: encrypt 0x865a3ddc, protect_keystore 0x8659e57c,
   is_encrypted 0x865a3f24, secure-copy 0x86546f98; decrypt 0x8657d824 is a
   −2 stub.
2. **RTAS 0x1016 16-bit-truncation stack overflow** — 0x8f65bef0/0x8f65c09c;
   ~64 KB stack write; DoS via canary; RCE only with a canary leak.
3. **RTAS 0x1016 descriptor-sum wrap** — 4 GB memcpy fault after ~500 B heap
   overflow; DoS, cannot reach the globals.
4. **DWC3 malformed-request panics** — GET_CONFIGURATION param mismatch,
   SET_SEL wLength=0; pre-auth LK reset DoS.
5. **DWC3/UDC, bbusb, fastboot bulk endpoints** — closed clean for RWE writes.

## Later test plan (sacrificial unit only; nothing run)

- TZ/SSD: finish the AArch64 audit of 0x865a3ddc, 0x8659e57c, 0x865a3f24 and
  callees (0x86546f98, 0x865a0ef4), focusing on SSD-header internal
  lengths/offsets vs the validated [ptr,ptr+size). Then on a sacrificial unit
  `download:` a minimal crafted image and `flash:zzz` (nonexistent) — the
  partition lookup fails, so no eMMC write while the TZ path runs. Only after
  static confirmation try `flash:ssd` to reach protect_keystore; treat it as
  potentially persistent/destructive and back up first.
- RTAS Variant B: confirm with c≈0xFFxx on a sacrificial unit; expect a clean
  reset; check the log for "Secure canary SCM failed" (if present, the LCG
  fallback makes the guard predictable).
- DWC3 panics: a host control-endpoint tool sending GET_CONFIGURATION
  wLength=2 or SET_SEL wLength=0; expect an LK reset.

## Verified vs hypothesis

Verified: all target VAs and dispatch ranges; SET_INTERFACE/class/vendor
fallthrough; descriptor clamping; buffer sizes; endpoint-index range; SET_SEL;
bbusb bounds; cmd_flash→parser→SSD SCM ordering; 2017-name mapping; SCM fn
IDs; the TZ dispatch table and live/stub handlers; event frame offsets,
encoder copy semantics, both length bugs, canary initialization.

Hypothesis: whether protect_keystore writes persistent protected storage and
whether an SSD header field can drive a TZ out-of-range write; whether Variant
B reaches the final memcpy on hardware; whether any unit exposes a predictable
canary via the SCM-failure fallback; the runtime value of the svc6/cmd3
version gate.
