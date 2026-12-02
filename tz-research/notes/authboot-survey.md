# AuthBoot / fastboot whitelist survey (static)

Artifacts (user-supplied firmware, read-only):
- `firmware/bbb100-3-2017/emmc_appsboot.mbn` — ARM32 LK, ELF with symbols,
  sha256 `46457b9481a8591acdff26ae942b5ef944fed92b58c8bd389ec67da2964c07d8`,
  1,944,341 B. Single RWX `PT_LOAD` (0x8f600000, file base 0x8f5f8000).
- `firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn` —
  device ABT975 aboot, stripped/no sections, sha256
  `b554f9a67d8c6f3476839a748d0e24b0164db28662f73a8e685f5402e8fdc2ee`,
  1,784,576 B. Single RWX `PT_LOAD` (0x8f600000, file base 0x8f5f6000).
- Symbol addresses below are 2017-build VAs; ABT975 addresses were recovered by
  string/pointer/instruction patterns (disassembled via a synthetic `.text`
  section; `llvm-objdump --mcpu=cortex-a53` needed for movw/movt).

## 1. Fastboot dispatch (both builds, same structure)

2017: `fastboot_handler` 0x8f62ed34. ABT975: 0x8f6316c4.

- `memalign(64,4096)` command buffer; each command read is capped at 64 bytes
  (`read(buf,64)`), zero-filled, NUL-terminated. Command names/args ≤ 63 chars.
- Handler list is a linked list built at init by `fastboot_register`
  (2017 0x8f62eba4; table 0x8f6d62f0). Entry: `{next, name, name_len, handler}`.
- Dispatch: `memcmp(buf,name,name_len)`; on match calls
  `authboot_check_command_permission(buf, name_len)` **unconditionally** and
  executes the handler only if the return is exactly 1.
- Denial: `"user does not have permission to run command %s"` +
  `"authboot command permission denied"` (2017 0x8f6d8724/0x8f6d8758;
  ABT975 0x8f6db8f4/0x8f6db928).
- The 21-byte `getvar:partition-type` and 5-byte `flash`/`erase` prefixes only
  drive a battery SoC/voltage gate; they do not bypass AuthBoot.
- Handler args are `buf + name_len`; command buffer is NUL-terminated before
  any parser sees it.

Registered commands (both builds): `flash:`, `erase:`, `continue`, `reboot`,
`reboot-bootloader`, `oem unlock`, `oem unlock-go`, `oem lock`,
`flashing unlock/lock`, `flashing lock_critical/unlock_critical`,
`flashing get_unlock_ability`, `oem device-info`, `preflash`,
`oem enable-charger-screen`, `oem disable-charger-screen`,
`oem off-mode-charge`, `oem select-display-panel`; ABT975 adds `set_active`.
`fastboot_register_bbry` (2017 0x8f633ecc) adds the `oem parthash:`, `oem
mmcinfo`, `oem info`, `oem bootlog`, `oem securewipe`, `oem blocklist-wipe`,
`oem grswipe`, `oem usb-reset/shutdown`, `oem led:/setled:`, `oem setprd:`,
`oem clear-anti-theft`, `oem format`, `oem gptinfo`, `oem set-factory-mode`,
`oem set-product-mode`, `oem erase-ddr-training-*`, `oem getvarp:`, `oem read:`,
`oem mmchealth`, `oem console`, `oem clear-lal`, `oem bide-storage-wipe`.

## 2. Command whitelist (identical in both builds)

`authboot_cmd_whitelist`:
- 2017: 0x8f6ddc28, 38 entries × 16 B (0x260).
- ABT975: 0x8f6e0ed0, 38 entries × 16 B.
Entry layout: `struct { const char *name; u32 type; u32 aux; u32 flags; }`.
Matching is **exact**: name length is taken from the registration record, and
`get_perm_item` (2017 0x8f637888, ABT975 0x8f63a2e4) requires
`strncmp(name, entry, strlen(entry))==0 && strlen(name)==strlen(entry)`.

| type | policy (authboot_check_permission, 2017 0x8f637a48 / ABT975 0x8f63a4a4) |
|------|---------------------------------------------------------------------------|
| 0 | allow iff `flags` byte (+12)==0; otherwise `add_lal_event(67,name)` must return 0 |
| 1 | `rtas2_cmd_authorization_check(1,0,0)` = auth_password handshake only, then allow |
| 2..10 | `rtas2_cmd_authorization_check(1,1,0x1000+(type-2))` = auth_password + TEE-granted RTAS permission 0x1000..0x1008 |
| not found | return −1 → command denied |

`rtas2_cmd_authorization_check` (2017 0x8f637940, ABT975 0x8f63a39c) with
args `(require_password, require_rtas_perm, code)`:
- calls `auth_password` (2017 0x8f63808c) if arg0 != 0;
- if arg1 == 0 returns 0 (allow);
- else `auth_rtas_init` + `auth_rtas_has_permission(code)` (2017 0x8f638324)
  and allows only on 1.

Full table (name, type, flags):
`flash:` 1/0, `erase:` 1/0, `download:` 1/0, `getvar:` 0/0, `reboot` 0/0,
`reboot-bootloader` 0/0, `continue` 0/0, `oem securewipe` 0/**1**,
`oem setprd:` **9**/0, `oem enable-usb-reset` 1/0, `oem led:` 1/0,
`oem setled:` 1/0, `oem erase-ddr-training-primary` 1/**1**,
`oem erase-ddr-training-backup` 1/**1**, `oem enable-usb-shutdown` 0/0,
`oem info` 0/0, `oem bootmetrics` **9**/0, `oem enable-charger-screen` **9**/0,
`oem disable-charger-screen` **9**/0, `oem console` **9**/0,
`oem mmcinfo` **8**/0, `oem parthash:` 1/0, `oem ddrinfo` **8**/0,
`oem bootlog` **8**/0, `oem grswipe` **4**/**1**, `oem getvarp:` **2**/0,
`oem read:` **8**/0, `oem dmesg` **8**/0, `oem blocklist-wipe` **3**/**1**,
`oem mmchealth` **8**/0, `oem gptinfo` **3**/0, `oem format` **3**/**1**,
`oem set-factory-mode` **6**/**1**, `oem set-product-mode` **1**/**1**,
`oem clear-lal` **8**/0, `oem test-ddr` **3**/0,
`oem bide-storage-wipe` **3**/**1**, `oem clear-anti-theft` **5**/**1**.

Consequences:
- **The unlock/lock/device-info/off-mode-charge/select-display-panel/preflash
  commands are registered but absent from the whitelist and are therefore
  always denied** (they never reach their handlers) — `oem unlock`,
  `flashing unlock`, `oem unlock-go`, `unlock_critical`.
- Fully unauthenticated (type 0): `getvar:`, `reboot`, `reboot-bootloader`,
  `continue`, `oem info`, `oem enable-usb-shutdown`.
- Type 1 (device-password / pcauthtool handshake only): `flash:`, `erase:`,
  `download:`, `oem set-product-mode`, `oem enable-usb-reset`, `oem led:`/
  `setled:`, `oem parthash:`. The bundled `flashall.sh`/`aveflash.lua` skips
  pcauthtool when the device has no device password, so on a no-password retail
  unit type-1 commands are expected to succeed without credentials.
- Types 2–10 require an RTAS permission granted by TEE, driven by the host
  `pcauthtool` with RIMNET/RTAS credentials (see `pcauthtool.ps1`,
  `avecommon.lua:start_pcauthtool`). Factory mode, BIDE/GRS/secure wipe,
  anti-theft clear, charger-screen, protected reads all sit here.

## 3. Partition permission (fastboot flash/erase)

`authboot_check_partition_permission` (2017 0x8f637c44, ABT975 0x8f63a6a0):
- If `get_bootmode()==0` (FACTORY_MODE) → allow immediately.
- Otherwise it only checks a 5-entry prefix list (2017 0x8f6dd590):
  `phyboot0`, `phyboot0hwi`, `boot0hwi`, `phyboot`, `phyboothwi`; partition
  names containing `debug_token:` are mapped to `debug_token` and checked.
- **All other partition names return allow without consulting the partition
  whitelist.** The 67-entry (2017 0x8f6dd5a4) / 82-entry (ABT975 0x8f6e0700)
  table is used by `authboot_check_partition_readable_permission`
  (2017 0x8f637d28, ABT975 0x8f63a784) and the phy*/debug-token path.
- ABT975 table adds `cmnlib, keymaster, dip, mdtp, devinfo, dpo, splash,
  limits, syscfg, mota, mcfg, hdcp, msadp, cmnlib64, lksecapp, nvuser`, etc.;
  `devinfo` is entry 55, type 3.

Therefore, once the command-level check passes (type 1 / no device password),
`fastboot flash boot|aboot|tz|...` is permitted at the partition layer. Secure
boot still authenticates those images at load.

## 4. Unlock state and `set_device_unlock` — lock-only in BOTH builds

2017: `set_device_unlock` 0x8f62c1cc, `set_device_unlock.part.4` 0x8f62c120;
ABT975: 0x8f62e7cc / 0x8f62e70c. Devinfo state at `[device+0x10]` (critical:
`+0x18`).

Callers (only these):
- `cmd_oem_unlock` 0x8f62c2a4 → `set_device_unlock(0,1)` (shared with
  `flashing unlock`)
- `cmd_oem_lock` 0x8f62c2e4 → `(0,0)`; `flashing lock` same
- `cmd_flashing_lock_critical` 0x8f62c324 → `(1,0)`
- `cmd_flashing_unlock_critical` 0x8f62c364 → `(1,1)`
- `cmd_oem_unlock_go` 0x8f62c3a4 → only checks `[device+0x10]`; fails if 0

Logic: if requested value equals current, report "Device already unlocked/locked"
and return OK. If different and the requested value is 0 → write lock. If the
requested value is 1 (unlock) → **fail with `"oem unlock is not allowed"`
(2017 0x8f6d74a0; ABT975 0x8f6da414)**. ABT975 additionally prints
`"unlock critical is not supported"` (0x8f6da450).

So there are **two independent barriers** to a fastboot unlock: (1) the command
is not whitelisted, and (2) even if it were, the handler refuses any 0→1
transition. The unlock bit can only be set by writing the RPMB device-info
record out-of-band (HLOS keymaster is fuse-blocked per findings; see below).

## 5. Device-info / RPMB path

`struct device_info` ("device", 228 B):
- 2017 global 0x8f792714 (`devinfo_present` 0x8f792710); ABT975 0x8f798bdc.
- +0x00 `"ANDROID-BOOT!"`; +0x10 unlocked; +0x14 tampered; +0x18
  unlock_critical; +0x1c charger-screen; +0x20 display_panel[64];
  +0x60 and +0xa0 64-byte version/ID strings; +0xe0 flag.
- `.data` template ships with **+0x10 = 1 (unlocked)**; a successful RPMB read
  at boot replaces it with the persisted record.

Write chain (2017):
`write_device_info` 0x8f62bdc4 → if `is_secure_boot_enable()` →
`write_device_info_rpmb(buf,4096)` 0x8f62551c; else `write_device_info_mmc`
0x8f62af70 / `write_device_info_flash` 0x8f62b17c.
ABT975 equivalents: `write_device_info` 0x8f62d934, RPMB write 0x8f627258.

`write_device_info_rpmb` request = `{u32 cmd=0x203, void *buf, u32 len}` +
12-byte response, sent by `qseecom_send_command(get_secapp_handle(), ...)`.
`get_secapp_handle` (2017 0x8f6091e8) returns the handle created by
`load_sec_app` (0x8f609168), which calls `qseecom_start_app("keymaster")`
(string 0x8f6d05a4). **LK's device-info RPMB write therefore uses the same
keymaster TA cmd 0x203 that HLOS gets −15 on** (`km_check_is_sw_fuse_blown
failed or fuse already blown`, findings.md). The LK request carries no caller
identity or flag. If the TA returns negative, `write_device_info` calls
`_panic` (2017 0x8f62be84).

`write_device_info` callers (2017): charger-screen on/off (0x8f62bf24 /
0x8f62bf88, both whitelist type 9), off-mode-charge 0x8f62c054 and
select-display-panel 0x8f62c0f0 (not whitelisted), lock helper 0x8f62c158,
`reset_device_info` 0x8f62c414 / `set_device_root` 0x8f62c468 (invoked from
`_emmc_recovery_init` 0x8f630520/0x8f630544), and `cmd_flash_meta_img`
0x8f62ce1c.

Notably, `cmd_flash_meta_img` (2017 0x8f62ccd0; reached from `cmd_flash_mmc`
0x8f62d81c when the downloaded image header magic is **0xCE1AD63C**; sparse
magic 0xED26FF3A takes the sparse path) writes attacker-controlled strings into
`device+0x60` / `+0xa0` with bounded `strlcpy/strlcat(...,64)` and then calls
`write_device_info`. This is a **type-1-reachable** (no RTAS permission) way to
invoke the keymaster 0x203 device-info write from fastboot. It cannot change
+0x10.

## 6. Boot verification

- eMMC boot: `boot_linux_from_mmc` 0x8f629ee4 → `verify_hlos_image`
  0x8f653874 at 0x8f62a35c.
- `verify_hlos_image` parses an AuthBoot token (magic 0x0EF50B53), matches the
  key/tag name against known lists, and verifies with `image_verify_with_key`
  0x8f653788: SHA-512 of image+token and **ECDSA P-521**. Debug-token hooks:
  `dbg_token_is_unsigned_hlos_allowed`, `dbg_token_get_hlos_public_key_name`,
  `dbg_token_get_hlos_tag_override`.
- Return convention: nonzero = authenticated/allow. On failure the caller
  prints `"Authenticating boot image failed!"` and **only continues if
  `get_bootmode()==0` (FACTORY_MODE)** (`"Device is in factory mode
  continuing..."`, 0x8f6d6bc4); otherwise it falls into the backup/error path.
- `get_bootmode` 0x8f64aa44 / `set_bootmode` 0x8f64ad40 /
  `update_bootmode_type` 0x8f64a958: RPMB record 2012 stores `FACTORY_MODE`
  (→ mode 0) or `PRODUCT_MODE` (→ mode 1); uninitialised defaults to 2 unless a
  debug token says factory expiry is disabled.
- `"Device is unlocked! Skipping verification..."` and `"Keystore verification
  failed! Continuing anyways..."` exist in .rodata but have **no code
  reference** in either build — boot does not skip authentication based on the
  unlock bit.
- `cmd_oem_set_factory_mode` 0x8f632d5c calls `set_bootmode(0,0)`; it is
  whitelist type 6 → RTAS permission 0x1004. `cmd_oem_set_product_mode`
  0x8f632cc0 calls `set_bootmode(1,0)` and is type 1 (auth_password only), but
  writes PRODUCT_MODE (no verification bypass).
- NAND/legacy `verify_signed_bootimg` 0x8f62b090 calls the weak
  `image_verify` stub 0x8f62678c, which just returns 0; this path is not used
  for eMMC boot and its success handling even panics, so it is not a bypass on
  this target.

## 7. ABT975 vs 2017 — relevant differences

- Command whitelist: byte-identical semantics and all 38 entries/types/flags.
- Partition whitelist: 82 entries (vs 67), adding keymaster/cmnlib/lksecapp/
  devinfo/etc.; pre-list unchanged; flash/erase enforcement unchanged
  (non-phy* partitions bypass the table).
- Registration table adds `set_active`; unlock handlers re-laid-out but enforce
  the same lock-only policy with explicit `"oem unlock is not allowed"` /
  `"unlock critical is not supported"`.
- Device-info write still targets the keymaster TA cmd 0x203 via the same
  request structure; devinfo global moved to 0x8f798bdc.
- New strings `"unlock device to use this command"`, `"device is locked.
  Cannot erase"`, `"erase lal event failed"`, `"failed to erase userdata
  footer"` appear in 2019 code, but `"unlock device to use this command"` has
  no static reference in this image (dead/other-build).
- Both images place text, rodata (including the whitelist tables), data and bss
  in one RWE `PT_LOAD`; LK does not W^X-split them.

## 8. Candidate flaws / bypass assessment

1. **No bootloader path sets the unlock bit.** Unlock commands are not
   whitelisted; `set_device_unlock` refuses 0→1; the only writer of +0x10 is
   that helper. `write_device_info` always receives the fixed global pointer;
   no command lets an attacker choose the struct address (meta-image path only
   mutates +0x60/+0xa0, bounded to 64 bytes each).
2. **The LK device-info write hits the same keymaster fuse gate as HLOS.**
   `write_device_info_rpmb` → `qseecom_start_app("keymaster")` cmd 0x203 with an
   identity-less `{cmd,buf,len}` request. If the sw-fuse is blown on retail,
   this returns −15 and LK panics. This is testable and is the single most
   important open question: does the TEE gate distinguish the LK QSEECom client
   from HLOS? (Findings show HLOS → keymaster 0x203 = −15.)
3. **Type-1 commands are only device-password-gated.** On a unit with no device
   password, `flash:`/`erase:`/`download:` and `oem set-product-mode` should be
   usable without credentials (the official flashall skips pcauthtool in that
   case). Partition checks ignore everything except phy*/debug_token, so
   arbitrary partitions can be written. Boot authentication still blocks
   modified boot/aboot/tz images; no command sets FACTORY_MODE.
4. **Factory-mode boot bypass exists but is RTAS-gated.** If bootmode can ever
   be set to FACTORY_MODE, an unauthenticated boot image would be accepted
   ("continuing..."). The only writer is `oem set-factory-mode`
   (type 6 / RTAS perm 0x1004) or a direct RPMB write of record 2012.
5. **Writable whitelist/code.** The 16-byte whitelist entries, the partition
   table, and all code live in the RWE LOAD. Any memory-write primitive (see 6)
   would let one flip an entry to type 0/flags 0 or patch the unlock refusal;
   the whitelist table itself is the cleanest target.
6. **Parser candidates to audit for a memory-write primitive.** Sparse image
   header (`cmd_flash_mmc_sparse_img` 0x8f62cebc: 16-bit chunk counts, 32-bit
   chunk sizes), QCOM meta header (`cmd_flash_meta_img` 0x8f62ccd0: counts at
   +0x4a/+0x94/+0x98, entries at +0x9c, 80-byte stride), `cmd_download`
   (0x8f62f040 hex-size parser and max-download-size compare), and the
   download/USB buffer plumbing. The meta/sparse bounds checks use
   `mvn/cmp/blo` overflow idioms and looked sound in a first pass, but the
   32-bit size arithmetic and 16-bit counts deserve fuzzing.
7. **HLOS-side TA surface (outside LK).** The keymaster 0x203 write is gated,
   but the read path and `lksecapp` are untested from HLOS (findings only
   covered keymaster 0x203/0x204/0x200). The LK-written record proves the
   format; a `lksecapp` RPMB command that skips the fuse check would be the
   cleanest bypass.

## 9. Experiment ideas

1. `fastboot getvar is-password-set`, `getvar bootmode`, `getvar
   authboot_api_ver` (type 0) — determines whether type-1 commands are effectively
   unauthenticated and what mode the unit is in.
2. Send a crafted QCOM meta image (magic 0xCE1AD63C) via `fastboot flash boot`
   (type 1): expect `write_device_info_rpmb` → keymaster 0x203. Observe panic /
   RPMB error vs OK. This directly measures whether the LK QSEECom keymaster
   call is fuse-blocked like HLOS. Repeat for name `bootloader` vs another name
   (different devinfo field).
3. From HLOS QSEECom: `start_app("lksecapp")` and send RPMB command 0x203 (and
   keymaster 0x202 read) and compare to keymaster 0x203 = −15. Also try
   keymaster 0x202 to leak the persisted devinfo record.
4. Flash the `devinfo` partition with a valid `"ANDROID-BOOT!"` record having
   +0x10=1 (and misc/boot-select flags), then reboot: test whether
   `read_device_info` prefers RPMB or the partition on secure boot, and whether
   recovery/wipe paths (`set_device_root`/`reset_device_info`) accept it.
5. Fuzz `cmd_flash_mmc_sparse_img` and `cmd_flash_meta_img` headers under the
   type-1 `flash:` gate, watching for OOB reads/writes; a write into the RWE
   segment would allow whitelist/code patching.
6. If type 1 succeeds, try `oem set-product-mode` and watch RPMB record 2012
   write/transition; confirm whether any mode transition can land on
   FACTORY_MODE (currently it chooses PRODUCT_MODE for r0=1).

---

# Follow-up (1): `cmd_flash_meta_img` container format

Tool: `/home/dev/deeps/keyone-re/tz-research/tools/meta_image.py`
(build / null / inspect / selftest; run with `python3 -I`).

## Dispatch and addresses

2017:
- `cmd_flash` 0x8f62dc10 → `cmd_flash_mmc` 0x8f62d5d4.
- `cmd_flash_mmc` magic dispatch (data pointer in `[sp+4]`):
  `0xED26FF3A` (sparse) at 0x8f62d7d8 → `cmd_flash_mmc_sparse_img` 0x8f62d824;
  `0xCE1AD63C` (meta) at 0x8f62d7ec → `cmd_flash_meta_img` 0x8f62d81c;
  otherwise `cmd_flash_mmc_img` 0x8f62d804.
  Before dispatch it calls `add_lal_event(70, partition_name)` and
  `authboot_check_partition_permission(name)` (0x8f62d684).
- `cmd_flash_meta_img` 0x8f62ccd0.
- `cmd_flash_mmc_img` 0x8f62c958; generic part write at 0x8f62cbbc
  (`mmc_write`), `write_partition` 0x8f606780 (GPT/MBR validator for the
  `partition`/`gpt` special names).

ABT975 (stripped, recovered):
- cmd_flash_mmc equivalent ~0x8f62fdd0; magic tests 0x8f62ff7c (sparse) /
  0x8f62ff90 (meta); meta branch 0x8f62ffc0, plain 0x8f62ffa8, sparse 0x8f62ffc8.
- `cmd_flash_meta_img` 0x8f62f3e8; `cmd_flash_mmc_img` ~0x8f62f0e4;
  `write_device_info` 0x8f62d934, RPMB writer 0x8f627258.

## Layout (confirmed from code)

| off | size | field |
|-----|------|-------|
| 0 | 4 | u32 magic `0xCE1AD63C` |
| 4 | 4 | unused |
| 8 | 64 | version string (NUL terminated) |
| 72 | 2 | unused |
| 74 | u16 | `table_bytes = 80 * (1 + N_entries)` |
| 76 | 80 | primary descriptor: `name[72]` (ignored), +72 u32 `data_off`, +76 u32 `data_len` |
| 156 | 80·N | secondary descriptors: `name[72]` partition name, +72 u32 off, +76 u32 len |
| ... | | payload blobs referenced by file-relative offsets |

Parser semantics (`cmd_flash_meta_img`):
1. `size > 76`; `table_bytes != 0`; `size >= table_bytes`; `count = table_bytes/80`.
2. Primary `data_off/len` are read from image+148/+152; both nonzero;
   `size >= off+len`. It is flashed to the **outer fastboot partition name**
   (`fastboot flash <outer>`), passed through unchanged.
3. `count-1` further descriptors at `image+156+80*i`; each `name` (NUL
   terminated, used as-is; `:` starts LUN suffix parsing in
   `cmd_flash_mmc_img`) is flashed with `data_off/data_len`.
4. `cmd_flash_mmc_img` return values are **ignored**; the loop continues.
5. If all parser bounds checks pass, `write_device_info(&device)` is called
   **unconditionally**, even when every partition lookup/write failed.
6. Then: if the outer name begins with `"bootloader"` (strncmp len 10),
   `device+0x60 = "-" + version`; otherwise `device+0xa0 = "-" + version`.
   Destinations: 2017 0x8f792774 / 0x8f7927b4; ABT975 0x8f798c3c / 0x8f798c7c.
   The `"-"` is the string at 2017 0x8f6d8fc0; the version source is image+8.
   These two fields have no other reader in LK (they go into the RPMB record).
7. `write_device_info` 0x8f62bdc4: if `is_secure_boot_enable()` (0x8f616218,
   SCM boot fuses) → `write_device_info_rpmb(buf,4096)` 0x8f62551c
   (keymaster QSEECom cmd 0x203); negative result → `_panic`
   (`ASSERT FAILED at (app/aboot/aboot.c:2455)`, ABT975 :2636).
   Otherwise it writes the `devinfo` partition (`devinfo_present=1` at
   0x8f792710) or `aboot` tail.

## Version differences

- 2017 does **not** check `data_off + data_len` for 32-bit overflow, for the
  primary or any entry. `off=0xFFFFFFF0, len=0x20` wraps the sum to 0x10, passes
  `size >= off+len`, and `data_ptr = image - 16` is passed to
  `cmd_flash_mmc_img` with length 0x20. With `off=2^32-n, len=n` the sum wraps
  to 0 and an arbitrary n-byte window before the image buffer is read and
  written to the chosen partition (OOB read / memory disclosure to eMMC;
  partition permission bypass still applies for non-phy names).
- ABT975 adds `mvn/cmp` overflow guards at 0x8f62f470-0x8f62f494 and
  0x8f62f4cc-0x8f62f4e8, closing that wrap. The layout otherwise matches.
- ABT975 adds a pre-parse gate at 0x8f62f424 → `0x8f62b690`
  (= `platform_boot_dev_isemmc` 0x8f6289f4, returns 1 if storage id 304):
  if eMMC **and** `[device+0x10] == 0`, it prints
  `"device is in locked state, this command is not allowed"`
  (0x8f6d9378) and refuses. As shown below, `[device+0x10]` is the
  compiled-in template value 1, so this gate passes on retail.
- Both builds allow `size == table_bytes`, while descriptors extend to
  `table_bytes + 156`; a truncated image therefore causes up to ~155 bytes of
  OOB descriptor read from the download-buffer tail (name string and
  off/len). Low severity but a stale-heap read.

## Safe test procedure

```
python3 -I tools/meta_image.py selftest
python3 -I tools/meta_image.py null -o /tmp/meta_null.img --entries 2 --version META-TEST
# on the device:
fastboot flash __no_meta_test /tmp/meta_null.img
```
The outer name and all entry names are deliberately nonexistent, so the
primary and every entry partition lookup fails and **no MMC write occurs**.
The parser still reaches `write_device_info`. On a secure-boot retail unit:
- if the keymaster sw-fuse gate applies to the LK client (expected, since LK
  uses the same `"keymaster"` app and an identity-less `{0x203,buf,4096}`
  request), the TA returns −15, LK panics, the unit resets;
- if not, fastboot answers OKAY, and the RPMB devinfo record has been
  rewritten with `+0x10 = 1` and `+0xa0 = "-META-TEST"`.

Recovery: power-cycle; no partition was touched, so normal boot resumes. If a
panic loop appears, reflash from the signed FOTA package. Do not use real
partition names in the trigger image on a non-sacrificial unit.

# Follow-up (2): device-info READ path — there is none in LK

## Evidence (both builds)

- `device` global: 2017 0x8f792714, ABT975 0x8f798bdc. Every reference
  (movw/movt scan of the whole disassembly plus a raw pointer scan of the
  file) lies in fastboot handlers, `set_device_unlock`, `boot_linux_from_*`,
  `verify_signed_bootimg`, `reset_device_info`/`set_device_root`,
  `_emmc_recovery_init`, or `cmd_flash_meta_img`.
- The **only stores to `[device+0x10]`** are in `set_device_unlock.part.4`
  (2017 0x8f62c14c, ABT975 0x8f62e72c), reached only by the (non-whitelisted)
  lock commands. All other `+0x10` uses are reads.
- No function copies a record into `device`: no `memcpy/memmove` destination
  is the global; the meta function copies *out* of it.
- The only `get_secapp_handle` callers are the 0x203 write
  (`write_device_info_rpmb`) and the boot-time 0x201 challenge in
  `boot_linux_from_mmc` (44-byte template at 0x8f6d62c4; 4-byte response only
  sign-checked). No 0x200/0x201/0x202 read is used to populate `device`.
- The strings `"Reading device info failed: Error: %d"` and
  `"ERROR: Cannot read device info"` exist (2017 0x8f6d5a10/0x8f6d716c,
  ABT975 0x8f6d8888/0x8f6da0b0) but have **no code reference** in either
  image — dead literals, like `"Device is unlocked! Skipping verification..."`.
  (`"Failed to allocate memory for device info struct"` *is* referenced, but
  only by the write/alloc failure paths.)

## Consequences

- `device` stays the `.data` template for the whole boot:
  `"ANDROID-BOOT!"`, `+0x10 is_unlocked = 1`, `+0x14 tampered = 0`,
  `+0x18 unlock_critical = 0`, `+0x1c charger_screen = 1`,
  `+0x20 display_panel[64]`, `+0xe0 = 1`. Same template in ABT975.
- Therefore the "failed read leaves +0x10 = 1 then write commits unlock"
  hypothesis is **structurally correct but understated**: there is no read to
  fail. Unless a lock command runs in the same boot, every `write_device_info`
  call sends a 228-byte record whose unlock field is 1.
- LK's own consumer checks also see "unlocked" at boot: the ABT975 meta gate
  passes; `boot_linux_from_mmc` takes the unlocked/root branch and runs
  `bide_storage_patch`; `aboot_init` (ABT975 0x8f62dfd8) takes the non-zero
  (`+0x10 != 0`) branch. None of these skips `verify_hlos_image`; the dead
  "Skipping verification" string confirms boot auth is independent of unlock.
- RPMB vs eMMC decision is made only on the write side:
  `is_secure_boot_enable()` 0x8f616218 (cached SCM boot-fuse state at
  0x8f7917c8). Retail secure boot → RPMB/keymaster 0x203. Non-secure build →
  the `devinfo` partition (`devinfo_present` static 1) / `aboot` tail.

## What a type-1 partition writer can influence

- `devinfo` partition: ignored by this LK (no read). Only a non-secure build's
  write path would use it.
- `misc` / `bootselect`: change BCB/boot command/boot slot; force
  recovery or backup-bootchain. `_emmc_recovery_init` calls
  `set_device_root` / `reset_device_info` → `write_device_info`, i.e. an
  alternate trigger of the same RPMB 0x203 write (with template +0x10 = 1).
- `aboot`, `sbl1`, `tz`, `cmnlib`, `keymaster`, `boot`: authenticated by the
  secure-boot chain / AuthBoot ECDSA; modifications do not load.
- RPMB records (devinfo, bootmode 2012, blocklist/BIDE) are not partitions and
  are only writable through the corresponding TA/commands.

## Hypothesis test

The decisive experiment is the non-destructive meta image above: it isolates
"can LK make keymaster 0x203 succeed?" from all partition writes.
- Panic (`ASSERT FAILED at … aboot.c:2455/:2636`) ⇒ the sw-fuse gate applies
  to LK too; the missing read is moot and unlock-by-record is blocked in TEE.
- OKAY ⇒ the LK client bypasses the gate; reboot and check the persisted
  record from HLOS (`ro.boot.flash.locked`/verified-boot state, keymaster
  0x200/0x202 if readable, or a TEE debug log). A successful write should show
  `+0x10 = 1` even though no code ever loaded it.
Supporting tests:
1. On an engineering/non-secure unit, the same image takes the partition
   write path (no TA gate) and lets you read back the exact 228-byte record
   from the `devinfo` partition/aboot tail.
2. From HLOS, probe keymaster commands 0x200/0x201/0x202 with the same client
   to map which are gated; findings already show 0x203 = −15, 0x204 = 0.
3. Trigger `_emmc_recovery_init` via a crafted `misc` and watch whether it
   also reaches `write_device_info` (panic vs OKAY) — a second independent
   trigger of the same gate.
4. If the gate applies to LK, the remaining paths are a TEE-side bypass
   (lksecapp/other TA command, RTAS), factory-mode (RTAS-gated) + a modified
   boot image, or a memory-write primitive to patch the whitelist/TA request
   in the RWE segment.
