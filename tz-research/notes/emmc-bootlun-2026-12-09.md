# eMMC boot LUN — read/write findings (2026-12-09)

Hardware: KEYone BBB100-2, eMMC **RX1BMB** (unit 2; unit 1 was RH64AB),
`BOOT_SIZE_MULT[226] = 32` → boot area = 32 × 128 KiB = **4 MiB = 8192 sectors**.
`PART_CONFIG[179] = 0x0B` at read time (boot_enable bit 0x08 + PARTITION_ACCESS
3). Linux/sdhci-msm, kernel 3.18.71.

## Boot units ("LUNs") and naming

| JEDEC area | PARTITION_ACCESS | Linux name | content |
|---|---|---|---|
| User area | 0 | `mmcblk0` + p1..p56 | OS/data |
| Boot Area 1 | 1 | `mmcblk0boot0` (no node: `MMC_CAP2_BOOTPART_NOACC`) | AAK171 stage at LBA 34; HWI at LBA 8151 |
| Boot Area 2 | 2 | `mmcblk0boot1` (no node) | backup chain (AAK171 2017) |
| RPMB | 3 | `mmcblk0rpmb` | keyed records |

The HWI text (kernel key=value, FNV-1a `kv`) lives at **Area 1 LBA 8151**
(4 KiB, sectors 8151-8158), read by the AAK171 first stage, not by the LK.

## The read path that works (verified, 185/185 sectors)

1. Open `/dev/block/mmcblk0` and `/dev/block/mmcblk0rpmb` as root.
2. **Prime**: one `CMD8` (SEND_EXT_CSD, flags 0x35) on the rpmb fd. The
   ioctl's entry `mmc_blk_part_switch(md->part_type=3)` calls
   `mmc_blk_cmdq_switch(card, md, false)` and switches the card to RPMB. That
   disables CMDQ — **boot-LUN CMD17 reads only work in that state** on this
   host. This is the whole reason plain-only attempts returned −110 on every
   sector.
3. Raw `CMD6` to boot1 **on the rpmb fd**, value
   `(PART_CONFIG & ~7) | 1`. Because the driver cache is 3, the ioctl's
   part_switch is a no-op and the command goes straight to the card.
4. Verify with `CMD8` on the rpmb fd: `EXT_CSD[179] & 7 == 1`.
5. `CMD17` (READ_SINGLE_BLOCK, flags 0x35, blksz 512, blocks 1) per sector on
   the rpmb fd. Never CMD18.
6. Restore: raw `CMD6` value `(PART_CONFIG & ~7) | 0` on the rpmb fd, verify
   `access==0`, then one `CMD8` on the **user** fd to resync the driver cache
   (tracked switch 3→0; the cache does not follow raw CMD6s).

## The PART_CONFIG switch rule (critical)

- The card holds `BOOT_PARTITION_ENABLE` (bit 3 / bits 3-5) in EXT_CSD[179]
  persistently; `PARTITION_ACCESS` (bits 0-2) is volatile.
- Writing a PART_CONFIG value that **clears the boot_enable bits** (0x00/0x01)
  from RPMB access is ignored (silent no-switch → reads still hit the old
  area) or rejected with `ILLEGAL_COMMAND` (R1 bit 22, seen as `r0=0x00400900`).
- Always preserve the upper bits: `value = (EXT_CSD[179] & ~7) | access`.
  Observed working values: boot1 with `0x0B` → `0x09`; user → `0x08`.
- The kernel's tracked switch through the user fd also preserves the upper
  bits and is the reliable way to restore user access. Use it for the final
  sync; do not rely on a raw user-fd switch for boot LUN access (it hangs this
  eMMC in some states — that was the first attempt's failure mode).

## Permanent write protection (the hard wall)

EXT_CSD read from unit 2:

- `BOOT_WP[173] = 0x04` = `EXT_CSD_BOOT_WP_B_PERM_WP_EN` (bit 2).
- `BOOT_WP_STATUS[174] = 0x02`: JEDEC JESD84-B51 §7.4.73 bits `[1:0]` =
  `B_AREA_1_WP = 0b10` = **Boot Area 1 permanently write-protected**.
  Bits `[3:2]` (`B_AREA_2_WP`) = `0b00` → Area 2 not protected.

What a write does:

- `CMD24` to LBA 8151 (access=1, switch verified, pre-image read equal to the
  original HWI) returns `rc=0`, `r0=0x00000900` (CURRENT_STATE=TRAN,
  READY_FOR_DATA), `WP_VIOLATION=0`, `ILLEGAL=0`.
- Every readback for 10 iterations returns the **original** HWI text; neither
  the patched bytes nor any corruption appear.
- The no-op write test (same bytes back) behaves identically clean — the card
  accepts the command and discards the programming.

Interpretation: permanent boot-area write protection is enforced silently by
the card controller. It is a one-time/OEM setting (B_PERM_WP_EN is
irreversible; B_PERM_WP_DIS could only have been set before it). It applies to
writes from any host, including fastboot and EDL/firehose — this is not the
LK's `bbss_wp_type` software check, which is separate.

## The failed write attempts (for the record)

- `mmc_wr3` (raw switch value 0x01): pre-read matched the original, CMD24
  accepted, readbacks mismatched both original and patched, restore failed.
  Cause: the 0x01/0x00 switch clears boot_enable and is ignored/rejected.
- `mmc_wr4` (preserved switch value 0x09): pre-read original, CMD24 clean R1,
  10/10 readbacks **original**, rollback no-op, restore via user fd.
  Confirms the silent WP.
- The HWI was never modified on either unit; `fastboot getvar security`
  remains `enabled`.

## CMDQ poison lesson (unit 1)

`MMC_IOC_RPMB_CMD` on the RH64AB unit produced `mmc_blk_ioctl_cmd: cmd error
-5` plus an sdhci ADMA error dump and left CMDQ disabled; minutes later all
f2fs `/data` I/O hung (load 20+, thousands of D-state threads). The read that
succeeded happened after that failure, via the plain path (CQ disabled).

Never use the RPMB ioctl for data transfer on this platform. Use the RPMB node
only to trigger the entry part_switch (CQ disable) before plain CMD17.

## Recovery

- Wedged CMDQ with a live GhostLock root shell:
  `echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger` (through
  `tools/kone.py`). The controller resets on reboot; `/data` recovers.
- A card left in a wrong PARTITION_ACCESS state may need a physical power
  cycle; warm reboots do not reliably clear it.
- After a sysrq-b the phone may fall back to fastboot ("Could not do normal
  boot. Reverting to fastboot mode."); `fastboot reboot` recovers.

## Tooling (all in `keyone-re-artifacts/mmc/`, built with
`aarch64-linux-musl-cc -static -no-pie -nostdlib -ffreestanding`)

| tool | purpose |
|---|---|
| `mmc_fast2` | reader; plan `prime` (rpmb-fd path) or `plain`; writes output to `/dev` |
| `mmc_probe3` | preserved-bits switch + HWI read + R1 print |
| `mmc_probe4` | no-op CMD24 with full R1 decode (`wp_violation`, `illegal`, `state`) |
| `mmc_probe2` | R1/EXT_CSD (BOOT_WP, WP_STATUS, PART_CONFIG, PART_SWITCH_TIME) dump |
| `mmc_wr4` | writer with preserved switch, pre-image guard, readback, guarded rollback |
| `hwi_patch.py` | add `bbss_insecure=true`, re-sign FNV `kv`, emit patched 4 KiB + 512 B sector |

Host drivers: `tools/post_root2.sh`, `tools/post_root_wr.sh`, `tools/night2.sh`
(all tmpfs-only while the window is open). Dumps: `out/` (unit 1), `out2/`
(unit 2, `mmc2_bootlun_*`). Reboot counter: `reboot_log.txt` /
`reboot_count.txt` (host logger on `boot_id`).

## Key numbers

- HWI: Area 1 **LBA 8151**, byte offset **4,173,312**, 4 KiB window.
- HWI text: 313 B original (`chksum 0xbdb49a49`), 334 B patched
  (`chksum 0x4a69b618`), FNV-1a `kv` (seed 0x811c9dc5, prime 0x01000193,
  key bytes then value bytes, `chksum` line skipped).
- AAK171 stage ELF: Area 1 LBA 34, 88,552 B; entry 0x0807d000.
- Boot area: 8192 sectors; GPT at LBA 1-33 (never dumped).
