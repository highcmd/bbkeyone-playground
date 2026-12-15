# KEYone unlock program — status 2026-12-09

## TL;DR

- The HWI route (`bbss_insecure = true` in eMMC boot Area 1, LBA 8151) is
  **blocked by permanent eMMC boot-Area-1 write protection**. A CMD24 to that
  sector returns a clean R1 (TRAN/READY, `WP_VIOLATION=0`) but the card
  silently discards the data. This is a one-time/OEM configuration; CMD6,
  EDL and firehose cannot clear it.
- AuthBoot, the device-unlock bit, and the TA stack were audited. No software
  lever makes the bootloader accept an unsigned HLOS image.
- Remaining frontiers are hard research: an LK memory-write primitive
  (USB/DWC3/parsers), a fully crafted boot Area 2 clone, or a TZ-side memory
  corruption that clears the milestone bit.
- Unit 2 (BBB100-2 ABT975, serial 1164199050, eMMC RX1BMB) is healthy;
  temporary root (GhostLock) works. **No boot-LUN write was ever persisted**
  on either unit; `fastboot getvar security` is still `enabled`.

## Devices

| unit | model/build | eMMC | state |
|------|-------------|------|-------|
| 1 | BBB100-2 ABT975 | RH64AB | dead (hardware) after the RPMB CMDQ wedge + sysrq-b; boot LUN was read, never written |
| 2 | BBB100-2 ABT975, serial 1164199050 | RX1BMB | healthy; diagnostics/read only; HWI identical to unit 1 (`chksum 0xbdb49a49`) |

Both units run kernel 3.18.71, LK ABT975 (2019), locked (`ro.boot.flash.locked=1`),
AuthBoot active.

## What was proven (with detail docs)

- **eMMC / boot LUN** → `emmc-bootlun-2026-12-09.md`
  - Full boot-LUN read works with the correct switch: prime on the RPMB node
    (entry part_switch disables CMDQ), raw CMD6 with the PART_CONFIG upper
    bits preserved, CMD17 on the rpmb fd.
  - `BOOT_WP[173]=0x04` (B_PERM_WP_EN) and `BOOT_WP_STATUS[174]=0x02`
    (JEDEC Area-1 = `0b10` permanent) explain the silent write discard.
  - Raw CMD18 without CMD23/CMD12 and the `MMC_IOC_RPMB_CMD` path wedged the
    CMDQ on unit 1 (`cmd error -5`, sdhci ADMA dump, later `/data` hang).
- **AuthBoot / whitelists** → `authboot-survey.md` (+ this doc)
  - Command types: 0 none, 1 device-password only, 2-10 password + RTAS.
    `flash/erase/download` and `oem set-product-mode` are type 1; factory mode
    is type 6 (RTAS). Unlock/lock commands are registered but absent from the
    whitelist → always denied.
  - Partition permission ignores everything except five `phyboot*`/`boot0hwi`
    names; secure boot still authenticates boot/aboot/tz with ECDSA P-521.
  - **The device-unlock bit does not affect boot verification in this build**
    ("Device is unlocked! Skipping verification..." has no xref). There is no
    LK read path for the device-info record either.
- **TA / milestone gate** → `ta-milestone-2026-12-09.md`
  - `lksecapp` is not loadable from HLOS and LK never starts it (the LK loads
    "keymaster"; the "lksecapp" string is a mislabel).
  - The keymaster "fuse" is a per-boot TZ RAM bit (bit 1 of a 32-bit mask),
    set by `boot_linux` → `target_uninit` → keymaster 0x204 just before the
    kernel handoff. In fastboot (before `boot_linux`) the bit is 0.
  - In that pre-milestone window, LK's `write_device_info` → keymaster 0x203
    can write the 4 KiB device-info record (partition 0, sector 0) from the
    in-RAM template (`+0x10 = 1`). But nothing reads that record and AuthBoot
    ignores it, so this is **not** an unlock.
- **Area 2 route** → `area2-risk-2026-12-09.md`
  - The AAK171 stage selects the HWI area from `EXT_CSD[179]`
    `BOOT_PARTITION_ENABLE`, but its static SBL type-GUID table has a zero
    entry for area 2. `boot_enable=2` reads the Area-2 HWI and then fails to
    load the SBL. A simple Area-2 HWI write is dead; a crafted clone is a full
    boot-area re-engineering exercise with a real brick risk.

## Dead ends (ranked by how definitively they are closed)

| path | status | why |
|------|--------|-----|
| HWI `bbss_insecure=true` | **closed (hardware)** | permanent eMMC boot-Area-1 WP; writes silently discarded |
| Factory mode (RPMB 2012) | closed | only writer is `oem set-factory-mode`, AuthBoot type 6 / RTAS; RPMB keyed |
| Debug token (hlos_unsigned) | closed | token must be OEM-signed; ECDSA P-521 |
| Device-unlock bit (+0x10) | dead | verification does not consult it; no LK read path |
| Fastboot flash boot/aboot/tz | dead | secure boot authenticates the images |
| lksecapp RPMB commands | dead | app not loadable; LK never starts it; same milestone gate |
| HLOS keymaster 0x202/0x203 | dead | milestone bit set after `boot_linux` → −15 (confirmed on device) |
| keymaster 0x10e / 0x1003/0x1004 | not an unlock | write partitions 2/1 (key metadata), not device-info; destructive |
| 2017 LK meta-image overflow | not usable | OOB **read** only, and the ABT975 LK fixed it |
| Area-2 simple HWI write | dead | zero GUID in the SBL table → no SBL → no boot |

## Remaining frontiers (all host-only to start, none guaranteed)

1. **LK ABT975 memory-write primitive** — audit the DWC3 USB control path and
   the download/sparse/meta parsers for an OOB write; a RAM patch of the
   AuthBoot whitelist or of the verify path would be a real bypass.
2. **Crafted Area 2 clone** — full boot-area re-engineering (GPT with a
   zero-type-GUID entry pointing at a valid signed SBL + patched HWI at 8151).
   High brick risk; EDL entry is unproven. See `area2-risk-2026-12-09.md`.
3. **TZ memory corruption** — the only way to clear the per-boot milestone
   bit from HLOS. No primitive exists in the notes.

## Tooling inventory (host-side, in repo)

- Readers: `keyone-re-artifacts/mmc/mmc_fast2` (plain and `prime`/rpmb-fd
  paths), probes `mmc_probe3` (preserved-bits switch + HWI read),
  `mmc_probe4` (no-op CMD24 with R1 diagnostics), `mmc_probe2` (R1/EXT_CSD
  dump).
- Writer: `mmc_wr4` (preserved-bits switch, pre-image guard, readback,
  rollback only with verified access=1; tmpfs-only I/O).
- Host drivers: `keyone-re/tools/post_root2.sh`, `post_root_wr.sh`,
  `night2.sh`, `kone.py`, `kgsl_auto.sh`, `wait_mem.sh`.
- HWI: `keyone-re/tools/hwi_tool.py`, `keyone-re-artifacts/mmc/hwi_patch.py`.
- Dumps: unit 1 `keyone-re-artifacts/mmc/out/` (HWI + stage ELF at LBA 34),
  unit 2 `keyone-re-artifacts/mmc/out2/mmc2_bootlun_*.bin` (185/185 sectors).
- Reboot counter: `keyone-re-artifacts/mmc/reboot_log.txt`,
  `reboot_count.txt` (host logger watching `boot_id`).

## TZ / TA 0day hunt — summary (2026-12-10)

Surfaces audited host-only (Claude CLI, Haiku with minimal technical prompts;
Sonnet/Opus flag `[cyber]`):

- keymaster TA: dispatch map; blob `size−0x120` underflow (OOB **read**);
  IMPORT_KEY unchecked K (OOB read, on-device TA kill); external RSA DER
  provider = cmnlib32 0x62dc, bounds-checked; operation pipeline heap-overflow
  lead (request-controlled bit length) **closed** by the `O+0x48==1` gate
  (only parser-A objects pass it, and they have no attacker L setter).
- HMAC provider / tz kmod: huge `len` allocates nothing; reads only.
- TZ SSD: XML metadata parser, writes signature-gated; pre-auth OOB read/DoS.
- QSEE IPC / shared-buffer: arginfo nibble counts capped at 12; validator
  bounds all NS lengths/counts; no write. Only read-side bitmap defects
  (F1 partly-restricted range passes without realm check, F2 32-bit length
  truncation, F3 wrapping start+len).

**Result: no HLOS→TZ write primitive found.** Remaining unexhausted: the SMC
vector (not located by xref), handler bodies behind `blr`, other TAs
(SOTER/BIDE/FPC/IFAA), crypto-engine internals. Recommend pausing the 0day
track; reopen only with a concrete new lead or new firmware/TA images.
All findings, addresses and reproducible steps are in the notes listed in the
docs index above.

## Safety rules learned the hard way

- Never issue a raw CMD18 without CMD23/CMD12 (sdhci-msm has no ACMD12 quirk).
- Never use `MMC_IOC_RPMB_CMD` on this hardware: it poisons the CMDQ on the
  RH64AB unit and wedges `/data`; reads use the RPMB node only to disable CQ.
- Raw CMD6 to PART_CONFIG must preserve the upper bits:
  `(PART_CONFIG & ~7) | access`. Clearing BOOT_PARTITION_ENABLE is ignored or
  rejected (ILLEGAL_COMMAND).
- Keep all tool I/O in `/dev` (tmpfs) while the card is switched; write `/data`
  only after access==0 is verified.
- A wedged CMDQ with a live GhostLock root shell can be reset with
  `echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger`.
  A card left in a wrong access state needs a physical power cycle.
- The old unattended rig (keeper/supervisor/post_wrap) must stay stopped:
  `STOP` in `/home/dev/.claude/jobs/149abd58/tmp`; it hijacked any newly
  connected device and ran the old CMD18 reader.
