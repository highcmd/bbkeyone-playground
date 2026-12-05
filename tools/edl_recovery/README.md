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

## HWI session runbook (when EDL is established)

Resolve filenames: run qdl from the repo root and pass `--include
tools/edl_recovery` (or place this directory in the include path), since the
XMLs reference bare names (`hwi_new.bin`).

1. Read BackupBC + HWI (safe, read-only):

```
qdl --debug --storage emmc --include tools/edl_recovery \
    autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn \
    tools/edl_recovery/read_backupbc_hwi.xml
```

2. Inspect the HWI text:

```
python3 tools/hwi_tool.py show  hwi_read.bin
python3 tools/hwi_tool.py check hwi_read.bin
```

Expect keys `product`, `variant`, `pcb_name`, `pop_name`, `bsis_type`,
`bbss_insecure=false`, `bbss_wp_type=permanent`, ... and a valid FNV `chksum`.

3. **WP probe** — write the identical 4096 bytes back:

```
cp hwi_read.bin hwi_new.bin
qdl --debug --storage emmc --include tools/edl_recovery \
    autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn \
    tools/edl_recovery/write_hwi.xml
```

- Write acknowledged -> boot LUN is writable; go to step 4.
- Write rejected (`/read/write errors`, firehose `NACK`) -> eMMC boot-area
  permanent WP (`B_PERM_WP_EN`); the HWI edit route is blocked. Do not retry
  destructively; switch to the BSI-store / other levers.

4. Craft the insecure HWI (keep line order; the tool rewrites only edited
   lines and the chksum):

```
python3 tools/hwi_tool.py set hwi_read.bin hwi_new.bin bbss_insecure=true
python3 tools/hwi_tool.py check hwi_new.bin
```

5. Write it, power-cycle, and boot the unsigned TWRP/LineageOS image. In the
   LK log look for `bbry_is_insecure: TRUE` / `Ignoring auth failure on
   insecure device` (blog partition) and on the device for the TWRP splash.

Note: `bbss_wp_type=permanent` only stops LK's own bootchain update; it is
not consulted by EDL. The real gate is the eMMC WP bit, tested by step 3.

## Step 0 (recommended): identify the real HWI location first

The physical HWI is documented at LUN 1 sector 8151, but the boot-LUN GPT
also contains inner partitions named `phyboot0`, `phyboot0hwi`,
`phyboothwi`, `phyboot1`, `phyboot1hwi` (visible in the LK string table).
Before writing anything, read the whole boot LUNs and locate the HWI text:

```
qdl --debug --storage emmc --include tools/edl_recovery \
    autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn \
    tools/edl_recovery/read_boot1_full.xml

qdl --debug --storage emmc --include tools/edl_recovery \
    autoloader_abt975/target/product/bbry_qc8953/qcbc/fh/prog_emmc_firehose_8953_ddr.mbn \
    tools/edl_recovery/read_boot2_full.xml   # may fail if LUN2 is absent

python3 tools/bootlun_find_hwi.py boot1_full.bin boot1_parts
```

`bootlun_find_hwi.py` lists every GPT it finds, the inner partitions, and
the absolute offset/sector of `bbss_insecure`/`bsis_type`/`chksum` text —
either in the physical region (sector 8151) or inside a container
partition. Use that exact sector for the write step and keep the write to
the 8-sector HWI block; do not touch `phyboot*` bootchain image partitions.

**Important HWI-content check (BBSS ambiguity).** After the read, inspect
the HWI text with `hwi_tool.py show`. The LK also has an inner-GPT **BBSS**
partition (`"Unable to find BBSS partition"`, container partition record of
0x19a8 bytes). If the HWI text does **not** contain a `bbss_insecure` line,
do not write it blindly: run `bootlun_find_hwi.py`, extract the inner
partitions, and analyse the BBSS record first (the effective insecure flag
may live there). Only the "HWI text contains bbss_insecure=false" case has
a confirmed patch path.

**Updated (2026-12-05):** the HWI text is confirmed as the single
`bbss_insecure` source for both boot stages — the 2019 XBL parses it with
the same FNV-1a (Thumb code at 0x8033dc4, seed 0x811c9dc5, prime
0x01000193) and passes the resulting BSI blob to the LK through
SMEM_ID_VENDOR1 (item 0x87); the LK's `bbry_target_hwi_init` (0x8f657058)
then reads it. The BBSS inner-GPT partition is for counters/anti-rollback,
not the insecure flag. Still verify on the read that the text contains
`bbss_insecure=false` before patching (format/keys can differ per unit).

**Chksum convention validation (mandatory).** After reading the HWI, run
`python3 tools/hwi_tool.py check hwi_read.bin`. This validates our FNV-1a
convention (key+value concatenation, seed 0x811c9dc5, prime 0x01000193)
against the real factory file. If it reports a mismatch, do NOT patch or
write: re-derive the exact coverage/algorithm from the dump first.

**Auto-detekcja konwencji FNV w `hwi_tool.py`.** `check` liczy FNV-1a w
kilku wariantach pokrycia (key+value, key=value, cała linia z LF/CRLF,
sama wartość) i pokazuje, który pasuje do zapisanego `chksum`. `set`
automatycznie wykrywa zwycięski wariant z pliku wejściowego, zachowuje
końce linii i format `chksum`; jeśli żaden wariant nie pasuje, odmawia
zapisu (chyba że podano `--force`, czego nie robić bez analizy). Wstawianie
nowych kluczy nie jest wspierane — jeśli `bbss_insecure` nie istnieje w
pliku, najpierw przeanalizować dump (m.in. „Data after chksum" w LK).

**Also in the inner GPT: `bootselect`.** The LK's normal boot reads a
`bootselect` partition (magic "BSel", version 0x00010001, flag word at
+0xc) that gates early aboot-init behaviour. It is not in the user-area
GPT, so it lives in the boot-LUN container. `bootlun_find_hwi.py` will
list it; dump/decode it during the read phase and treat it as a fallback
lever only if the HWI insecure patch does not boot TWRP.

## 2026-12-05 findings for the EDL session

The LUN1 inner GPT (read from Android via GhostLock, sha a2f21424...):

| partition | LBA range | notes |
|-----------|-----------|-------|
| hwi       | 8151..8158 | **empty on this unit** (zeros + 0x01) |
| padr1     | 8150      | 1 sector |
| bbss      | 34..206   | 86 KiB - expected HWI/BSI text/records |
| sblr      | 207..902  | backup SBL |
| devcfgr   | 903..979  | |
| tzr       | 980..3962 | |
| rpmr      | 3963..4303 | |
| abootr    | 4304..8059 | backup aboot |

EDL procedure update:
1. `read_boot1_full.xml` + `read_boot2_full.xml` (safe, full LUNs).
2. Locate the HWI text: `python3 tools/bootlun_find_hwi.py boot1_full.bin`
   prints every `bbss_insecure`/`bsis_type`/`chksum` occurrence with its
   absolute offset/sector and containing GPT partition. Expect it inside
   `bbss` (34..206) given the empty `hwi` partition.
3. Extract the 4 KiB block containing the `chksum` line, validate with
   `tools/hwi_tool.py check`, patch `bbss_insecure=true`
   (`hwi_tool.py set`), and write it back to the **exact sector** printed
   by step 2 with `make_write_xml.py <sector> hwi_new.bin write_region.xml`
   (8 sectors at LUN1).
4. Boot TWRP (unsigned; insecure device). Verify `bbry_is_insecure: TRUE`
   / "Ignoring auth failure on insecure device".

Do not flash any `phyboot*`/`sblr`/`abootr` bootchain partitions; only the
HWI text sector is modified.
