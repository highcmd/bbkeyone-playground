# Backup bootchain AAK171 — device-confirmed (2026-12-05)

## What the device reports

Android properties (read-only, no root):
- `ro.boot.binfo.primary_bc_ver = ABT975`
- `ro.boot.binfo.backup_bc_ver  = AAK171`  (Aug 2017 era)
- `ro.boot.binfo.model = BBB100-2`, variant `emea`, `svnumber=30`,
  `pcb_rev=9`, `pop_rev=1`, `bootcount=3541`, `bbss_insecure=false`,
  `bbss_wp_type=permanent`, `bsis_type=bsis_lite`, `builtby=JDM`.
- `ro.boot.flash.locked=1`, `ro.boot.veritymode=enforcing`.

Primary fastboot getvars (ABT975 LK):
`security=enabled`, `is-password-set=no`, `hlos_unsigned.tkn=disabled`,
`hlos_signature.tkn=NONE`, `bootmode=PRODUCT_MODE`, `product=MSM8953`,
`device=bbb100`, `variant=emea`, `version=0.5`.

## Device LK support for the backup chain (ABT975 binary strings)

ABT975 `emmc_appsboot.mbn` contains:
- `BlackBerry Backup BootLoader Menu`
- `Backup bootchain: booting to fastboot mode`
- `Backup BC`, `backup_bc_ver`, `back_up_bootchain`, `backup_bootchain`,
  `LK Backup`, ` Backup Version: `
- `continue not supported in backup bootchain`
- `/bootselect`, `Unable to locate /bootselect partition`,
  `partition /bootselect doesn't exist`, `mmc read failure /bootselect %d`,
  `Signature: 0x%08x or version: 0x%08x mismatched of /bootselect`
- `Bootchain does not pass blocklist check. Fuse Ct=%d, Blocklist=%d`
- `Bootchain fuse validation disabled in blocklist`
- `Insecure bootchain detected. Skipping fuse verification check`
- `HLOS/bootchain blocked`, `Attempting to switch mode to FACTORY MODE...`
- BCB vocabulary: `update-bootchain`, `update-backup-bootchain`,
  `update-pri-bootchain`, `update-pri-backup-bootchain`, `Primary BC:`,
  `Reading BC update from '%s'`, `Source partition name is invalid`.

The AAO autoloader (`avecommon.lua`, `wait_for_bbry_bootchain`) prints:
"Please reboot into the backup bootchain to continue loading
(POWER + VOLUME_UP) to reboot into the backup bootchain ...".

The device GPT (gpt_both0.bin, 56 entries) and the live
`fastboot getvar partition-size:` show **no** `bootselect` partition
(`bootselect`, `phyboot0/1`, `boot0hwi` all resolve empty).
`/proc/partitions` shows only `mmcblk0pN`; boot LUNs are not named there.
Conclusion: the backup chain and `/bootselect` live outside the user GPT
(most likely eMMC boot0/boot1 LUNs, matching the `phyboot*` names in the
AuthBoot partition table).

## Live confirmation (device, 2026-12-05)

The owner powered the phone with **POWER + VOLUME_UP** (coil whine noted,
normal for this mode). The device enumerated as fastboot `0fca:8040` and:

```
$ fastboot continue
Resuming boot   FAILED (remote: 'continue not supported in backup bootchain')
```

This is the decisive mode marker from the ABT975 LK strings → **the device
is running the backup bootchain's LK (2017-era AAK171), not the primary**.

Fingerprint getvars in backup mode are identical to primary
(`version 0.5`, `security enabled`, `is-password-set no`,
`hlos_unsigned.tkn disabled`, `bootmode PRODUCT_MODE`), so getvars alone do
not distinguish the builds.

Direct attempt at the goal in backup mode:

```
$ fastboot oem set-factory-mode
FAILED (remote: 'authboot command permission denied')
```

So the backup LK also gates the factory handler (same whitelist policy as
AAO/ABT975: `oem set-factory-mode` type 6). It does not give a free
factory-mode write.

## Static: set_bootmode callers in the 2017 LK (AAO, with symbols)

`readelf -s` + BL/BLX xref scan of `/tmp/aao_aboot.mbn`:

| callee | VA | callers |
|---|---|---|
| `set_bootmode` | 0x8f64ad40 | `aboot_init` (0x8f62e384), `cmd_oem_set_product_mode` (0x8f632cec), `cmd_oem_set_factory_mode` (0x8f632d88) |
| `factorymode_fastboot` | 0x8f64abb4 | `print_info` (0x8f6320d0) |
| `set_bootmode_count` | 0x8f64a89c | `decrement_bootmode_count`, `set_bootmode` |
| `update_bootmode_type` | 0x8f64a958 | `get_bootmode`, `set_bootmode` |

Only the product (1,0) and factory (0,0) handlers pass a host-visible
mode; the factory handler is type 6. `print_info` is behind RTAS 0x1006.
No other caller was found in the 2017 LK — so factory mode still requires
either RTAS 0x1004 or code execution that calls `set_bootmode(0,0)`.

## Next steps (autonomous)

1. Dump the eMMC boot LUNs (`/dev/block/mmcblk0boot0/1`), `devinfo` and
   `/proc/cmdline` via a GhostLock root window; identify the AAK171
   XBL/LK/TZ image layout and the `/bootselect` record.
2. If the backup LK/TZ images are in the boot LUNs, check whether the
   backup XBL authenticates its ABL (2017 chain) — a modified backup LK
   would give arbitrary code execution in the boot environment, enough to
   call `set_bootmode(0,0)` (RPMB record 2012 = FACTORY_MODE).
3. Re-enter the backup chain with POWER + VOLUME_UP (confirmed working) to
   test any crafted image. The primary chain (ABT975) remains intact and
   is the fallback.

## Primary aboot swap test — FAILED (device rejected the image)

Executed 2026-12-05 from the *backup chain* fastboot (official recovery role):

```
$ fastboot flash aboot /tmp/aao_aboot_factory.mbn
Warning: skip copying aboot image avb footer (aboot partition size: 0, aboot image size: 1949815).
Sending 'aboot' (1904 KB)  OKAY [  0.107s]
Writing 'aboot'        OKAY [  0.092s]
```

`/tmp/aao_aboot_factory.mbn` = AAO548 `emmc_appsboot.mbn` (hashesless, 3 phdrs) with a
single 4-byte patch: `cmd_oem_set_product_mode` at 0x8f632ce4 `mov r0,#1`
(`01 00 a0 e3`) -> `mov r0,#0` (`00 00 a0 e3`), so the whitelisted type-1
command `oem set-product-mode` calls `set_bootmode(0,0)` (FACTORY_MODE).

After `fastboot reboot`, the device produced **no USB enumeration for 117 s**
(no 0fca PID, no fastboot, no adb) and the owner reported the **white LED
blinks 3 times at even intervals** — a boot-error indication. Conclusion:
the ABT975/2019 XBL does **not** boot the hashless AAO LK on this device.
This is consistent with the 2019 aboot carrying a Qualcomm v3 hash segment
at 0x1000 (SHA-256 of its LOAD segment). The XBL SHA-256 verifier logic is
byte-for-byte equivalent between the 2017 and 2019 XBLs (same memcmp of the
0x20-byte hash, same fatal handler 0x72), and neither XBL embeds the ABL
hash; so the difference is in the loader/enforcement decision, or the LK
itself failed early in the 2019 boot environment.

Recovery (in progress): power-cycle, POWER+VOLUME_UP into the backup
bootchain, then reflash the stock ABT975 aboot:

```
fastboot flash aboot autoloader_abt975/target/product/bbry_qc8953/emmc_appsboot.mbn
```

The stock ABT975 image is 1,784,576 B (signed v3 LK). The backup chain
itself is stored in eMMC physical partition 1 (`BackupBC`, 8150 sectors,
plus `HWI`, 8 sectors) and the LK's `write_phyboot` refuses updates when
`bbss_wp_type=permanent`, so it is not writable through the LK.

### What this rules out / what remains

- Ruled out: dropping a hashless (stock or patched) 2017 LK onto the
  ABT975 primary chain under the 2019 XBL.
- Remaining primary-chain route: flash a **complete** AAO 2017 bootchain
  (sbl1 + rpm + tz + devcfg + aboot) so that the 2017 XBL itself loads the
  2017 LK. PBL anti-rollback is the open question, but the backup chain
  (AAK171, Aug 2017) boots under the current fuses, so the floor is at
  most AAK171; AAO548 (Sep 2017) is newer and should pass. This is
  recoverable only if the backup chain stays reachable from a bad primary
  XBL (unproven).
- Remaining non-flash route: a pre-auth code-exec in the always-reachable
  2017 backup LK (fastboot/authboot surface), then patch `set_bootmode`
  in RAM / call it directly.
- EDL: the official ABT975 firehose programmer is in the package; entry
  method still unproven (`cable_dload_check` = USB D+ to GND at boot).


## Recovery VERIFIED (2026-12-05)

With the patched hashless AAO LK in the primary `aboot` partition (the XBL
refusing to boot it: 3-blink white LED, no USB), the owner power-cycled and
held POWER+VOLUME_UP. The device enumerated as **0fca:8040 fastboot in the
backup bootchain** (`fastboot continue` -> "continue not supported in backup
bootchain"), i.e. the 2019 XBL reads the key combo **before** handing over to
the (invalid) primary ABL. The stock ABT975 aboot was then flashed back from
the backup chain:

```
fastboot flash aboot autoloader_abt975/.../emmc_appsboot.mbn   OKAY
```

After `fastboot reboot` the primary chain came back: Android `ABT975`,
`sys.boot_completed=1`. Two important facts:

- The backup-chain recovery works even with a **bad primary ABL** (the combo
  is handled pre-ABL by the XBL).
- The primary `aboot` partition is writable from the backup chain (the
  `bbss_wp_type=permanent` property does not block GPT-partition writes; it
  concerns the boot LUN / BBSS storage).

## Forensics in progress

GhostLock root dump (`boot0`, `boot1`, `devinfo`, `sbl1`, `tz`, `aboot`,
`blog`, `rcause`, `fsg`, `nvuser`, `/proc/cmdline`) is running to:
1. read the 2019 XBL's saved boot log (`blog`/`rcause`) from the failed boot
   to distinguish "XBL auth rejection" from "AAO LK crash";
2. extract the backup bootchain container (`BackupBC` in eMMC physical
   partition 1) and check whether the AAK171 LK is hashless (so a patched
   backup LK could run under the 2017 backup XBL) and whether the container
   carries external hashes;
3. confirm the primary XBL version (sbl1 dump vs the ABT975 sbl1_signed.mbn).
