# LK ABT975 fastboot write-primitive audit (2026-12-09)

Target: `keyone-re/autoloader_abt975/target/product/bbry_qc8953/emmc_appsboot.mbn`
(ABT975 2019 LK, ELF32 ARM, stripped; one RWE `PT_LOAD` file `0xa000` → VA
`0x8f600000`, filesz `0x1a9b00`, memsz `0x1e8320`; sha256 `b554f9a6…dc2ee`).
Reference with symbols: `firmware/bbb100-3-2017/emmc_appsboot.mbn`.

## Bottom line

The type-0/type-1 fastboot command surface is **memory-safe with respect to
RAM writes**. No controllable write into the RWE segment was found; the
AuthBoot whitelist (`0x8f6e10d4`) and the insecure flag (`0x8f798fb4`) remain
unpatchable from this surface. The only host-reachable corruption is a
pre-auth `bbauthtool` integer wrap that faults before it can be used.

## Verified facts

- **Whitelist**: 38 × 16 B at `0x8f6e0ed0`, matches the survey.
  Type 1 (password-only, usable on a no-password unit): `flash:` 0x8f6304ac,
  `erase:` 0x8f62ef08, `download:` 0x8f6319d0, `oem enable-usb-reset`
  0x8f633910, `oem led:` 0x8f633bd8, `oem setled:` 0x8f633a84,
  `oem parthash:` 0x8f635100, `oem set-product-mode` 0x8f6356d4,
  `oem erase-ddr-training-primary/backup`.
  Type 0: `getvar:` 0x8f631cb8, `reboot`, `reboot-bootloader`, `continue`,
  `oem info` 0x8f634d28, `oem enable-usb-shutdown` 0x8f6338c0.
- **Type-0 flags policy corrected**: `authboot_check_permission` 0x8f63a4a4
  allows type 0 at 0x8f63a508 regardless of the flags byte; flags≠0 only
  calls `add_lal_event(67,name)` and still allows.
- **Download plumbing**: `fastboot_init` 0x8f631ed4 stores buffer
  `0xa0100000` and max size `0x1FE00000`; `cmd_download` parses hex into a
  32-bit register, checks `size <= 0x1FE00000`, calls `usb_if.read(buf,size)`;
  the wrapper 0x8f631268 chunks in 16 MiB and advances by the actual count.
  Exactly `size` bytes land in `0xa0100000..0xbff00000`; no length override.
- **Fastboot core**: 4096-byte command buffer (`memalign(64,4096)`), reads
  capped at 64, NUL-terminated; handlers get `(arg, download_buf,
  download_size)`; `authboot_check_command_permission` 0x8f63a800.
- **Verification payoff semantics**: `bbry_is_secure` 0x8f6577e4 loads
  `0x8f798fb4` and returns insecure for any nonzero value;
  `verify_hlos_image` 0x8f656494 on failure branches to 0x8f6565b8
  ("Ignoring auth failure on insecure device") and succeeds.
- **Sparse parser** 0x8f62f634 (fill 0x8f62f938, raw 0x8f62fa84): writes are
  `mmc_write` to eMMC; sources in the download buffer; 64-bit `umull` bounds;
  fill buffer `memalign(64,round_up(blk_sz,64))` with checked overflow.
  No RAM destination.
- **Meta parser** 0x8f62f3e8: 32-bit `off+len` guards at
  0x8f62f470-0x8f62f494 / 0x8f62f4cc-0x8f62f4e8; version via
  `strlcpy/strlcat` into device fields capped at 64; descriptor names reach
  `cmd_flash_mmc_img` 0x8f62efb4 which `strtok_r`s on `:` and never copies
  the name to a stack buffer.
- **GPT writer** `write_partition` 0x8f606bc4: `memset(sb,0,size)` at
  0x8f6075a0 with `sb = data + block_size = 0xa0100200`, size = declared
  download size; max end 0xbff00200 (0x200 past the reserved region). Zero
  fill only, fixed destination.
- **DWC3 standard setup** `udc_handle_setup` 0x8f625310: GET_DESCRIPTOR copies
  `min(static_desc_len,wLength)`; qualifier clamped to 10 from a stack
  buffer; other copies 1-2 bytes. No host length reaches a fixed write.
- **Auth path**: `rtas2_cmd_authorization_check` 0x8f63a39c →
  `auth_password` 0x8f63aae8 → bbauthtool USB thread 0x8f63b1f0; receive
  0x8f63b0a0 copies ≤0x400 into a stack buffer, rejects <8 or >0x224,
  copies ≤0x224 into `malloc(0x224)`; event loop 0x8f63b4e8; RTAS_SIGN
  event 0x8f63cdf4 (code 0x1016).

## Candidates (ranked)

1. **Pre-auth `bbauthtool` RTAS_SIGN descriptor sum wrap** — event
   0x8f63cdf4 → RTAS wrapper 0x8f65c434 → marshaller 0x8f65be14; per-
   descriptor copy 0x8f65b780 `memcpy(dest+2, desc->ptr, desc->len)`.
   548-byte message: `+0x00` cookie 0xBBA70801, `+0x04` event 0x1016;
   descriptor 0 = string at msg+8; descriptor 1 = {type=6, len=[msg+0x128],
   ptr=msg+0x28}; `total = 4 + len0 + len1`, only a negative check.
   Choose `len1 = 2^32-4-len0` (e.g. len0=500, len1=0xFFFFFE18) → total wraps
   to 0 → `malloc(0x1e)` ~30 B, then descriptor 0 copies 500 controlled
   bytes past it, then descriptor 1 attempts a ~4 GB memcpy and faults.
   **Heap is above the whitelist/flag; copies go upward; no path to
   0x8f798fb4/0x8f6e10d4.** Crash/DoS, plus possible heap-metadata
   corruption (unproven). Not exploitable to the goal as analyzed.
   Test only on a sacrificial unit with a bbauthtool-framing host tool.
2. **GPT writer zero-fill** 0x8f6075a0 — fixed destination, zeros only,
   ≤0x200 past the download region. Low/DoS. Do not test with real
   `partition`/`gpt` names.
3. **Meta descriptor name over-read** 0x8f62f3e8/0x8f62efb4 — up to ~155 B
   past the declared size, read-only inside the download buffer. Low.
4. **DWC3/UDC control path** 0x8f625310 — standard requests clamped;
   class/vendor request paths and SET_INTERFACE bookkeeping not exhausted.
   Unknown; main remaining USB surface.
5. **Secure-image/SVC pre-permission check** 0x8f616bbc / 0x8f616f9c /
   0x8f6171f4 / 0x8f617330 — runs on every `flash:` before the partition
   permission check, passing the attacker image ptr/size to a secure-monitor
   call struct `{0x02000702, 0xa2, ptr, size}`. No LK-side copy found; the
   parser is in TZ. Needs a Thumb/ARM SVC audit; unknown severity.
6. **`oem parthash:`** 0x8f635100 — type 1, parses `name [size]`, refuses
   userdata/cache, clamps size, reads in 1 MB chunks into the download
   buffer, hashes. Partition-hash oracle / info disclosure. Low.
7. **Verified clean**: `download:`, `getvar:`, `oem led:`/`setled:` (3-byte
   clamped stack array), `erase:`, `oem set-product-mode` (set_bootmode(1,0)),
   `oem enable-usb-reset`/`shutdown` (fixed-byte stores at
   0x8f7cb5c1/0x8f7cb5c0), `oem info`.

## Payoff payload (ready if an arbitrary write is ever found)

- **Best, one word**: write `0x00000001` to `0x8f798fb4` — `bbry_is_secure`
  reports insecure, `verify_hlos_image` takes 0x8f6565b8 and returns success;
  then `fastboot flash boot twrp-mfi.img; fastboot reboot`.
- **Whitelist alternative, one word**: write `0x00000000` to `0x8f6e10d4`
  (the type field of entry 32, `oem set-factory-mode`; table 0x8f6e10d0).
  Type 0 always allows; then `fastboot oem set-factory-mode` →
  `set_bootmode(0,0)` → RPMB 2012 = FACTORY_MODE (keymaster 0x203 works
  pre-milestone in fastboot), reboot, and the unsigned image is accepted.
- Whole-entry variant: overwrite 16 bytes at 0x8f6e10d0 with
  `{name_ptr,0,0,0}`; changing only `+4` is safer.

## Recommendation

1. Do not build a fastboot-exploit prototype for the whitelist: no reachable
   parser yields a write to the RWE segment.
2. Prototype candidate 1 in Unicorn only to confirm the wrap/overflow/fault
   (map 0x8f600000+0x1e8320, a heap, the download buffer, a stack; start at
   0x8f63cdf4 with the fabricated message). `unicorn` is not installed here;
   capstone 5.0.7 is. If no fault-tolerant path exists, discard.
3. Next surfaces to audit/emulate: class/vendor DWC3 setup requests and the
   SVC/secure-image parser at 0x8f616bbc (attacker data, pre-permission).
4. Self-observation only: `fastboot getvar max-download-size` should return
   0x1fe00000; crafted meta/sparse images with nonexistent partition names
   exercise the parsers without MMC writes (`tools/meta_image.py null`).
   Avoid any `flash:` named `partition`/`gpt` with a large declared size.

## Verified vs hypothesis

Verified: ELF layout/hash; whitelist; handler addresses; download buffer and
chunking; sparse/meta/GPT/DWC3-standard behavior; type-0 flags; bbry_is_secure
and verify_hlos_image semantics; bbauthtool receive bound and RTAS descriptor
layout/arithmetic.

Unproven: exact runtime reachability/timing of the bbauthtool event thread
during `auth_password`; whether the fault path leaves usable corrupted heap;
class/vendor DWC3 handling; the TZ-side SVC parser; whether 0xbff00200 is
mapped/used.
