# EDL recovery — KEYone BBB100-2 (ABT975)

Official signed firehose programmer (ABT975 package):
`autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn`

Minimal recovery flash (rewrites only the primary `aboot` partition from the
stock ABT975 `emmc_appsboot.mbn`):

```
qdl --debug --storage emmc \
    --include autoloader_abt975/target/product/bbry_qc8953 \
    autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn \
    tools/edl_recovery/rawprogram_aboot.xml
```

## Entering EDL (9008)

- Unproven on this unit. The 2019 XBL contains `cable_dload_check` /
  `Uf wcable_dload_check` / `USB D+ check`, i.e. the classic USB D+ to GND
  "EDL cable" check at boot.
- `adb reboot edl` did not work; `fastboot reboot edl` is ignored
  (`cmd_reboot` calls `reboot_device(0)`).
- With a bad primary ABL the device currently shows a 3-blink white LED and
  does not enumerate; the backup bootchain (POWER+VOLUME_UP) is the intended
  recovery, not EDL.

## Notes

- qdl is installed from Debian (`qdl 1.0+git...`).
- The programmer is the 2019 (ABT975) build; the AAO 2017 programmer exists
  in `AAO.zip` at `AAO/target/product/bbry_qc8953/qcbc/fh/`.
- `rawprogram_aboot.xml` uses the GPT entry from the package:
  aboot start_sector=10784, 5120 sectors, 512 B sectors.

## Reading the backup BC + HWI (physical partition 1)

```
qdl --debug --storage emmc \
    autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn \
    tools/edl_recovery/read_backupbc_hwi.xml
```

Pass `--include tools/edl_recovery` if qdl resolves filenames relative to an include path.

## Writing the HWI

`write_hwi.xml` programs 8 sectors (4096 B) at physical partition 1, sector
8151. The HWI text integrity is an FNV-1a (offset basis 0x811c9dc5) `chksum`
key parsed by the LK/XBL `hwi_parse`; any edit must update that value.

## Why: the insecure bypass

`verify_hlos_image` starts with `bbry_is_secure`; when the device is insecure
it logs `Ignoring auth failure on insecure device` and returns success,
skipping the full boot/recovery image signature check. The secure/insecure
state is derived from the boot secure info built from the HWI (keys
`bsis_type` = bsis_disabled/bsis_gv/bsis_lite/bsis_pka, `chksum`, plus
`bbss_*` counters). If `bsis_type` can be set to `bsis_disabled` (or the
BBSS counters changed) with a valid checksum, the LK should skip verification
and boot an unsigned TWRP/LineageOS image.
