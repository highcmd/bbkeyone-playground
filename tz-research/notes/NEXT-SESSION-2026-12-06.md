# NEXT SESSION — KEYone unlock, HWI read done, patch ready (2026-12-07 ~00:15)

Goal: `bbss_insecure=true` in the boot-LUN HWI, then boot TWRP
(`keyone-re-artifacts/twrp_mfi.img`).

## BIG RESULT: the boot LUN was read successfully

`mmc_fast2` (plain CMD17 path) read all 185 sectors on the first ROOT window
(try 1, phase 8) with a verified restore to user access. Dump is in
`keyone-re-artifacts/mmc/out/` (`bootlun_0.bin`, `bootlun_34.bin` 90 KiB,
`bootlun_8151.bin` 4 KiB, `mmc2.okmap` all-good).

Recovered HWI text (sector 8151, 313 B, FNV-1a `kv` verified):

    product = bbb100
    variant = emea
    pcb_rev = 9
    pop_rev = 1
    bsis_type = bsis_lite
    pcb_name = PCB-61876-001-1
    pop_name = POP-63134-001-1
    chksum = 0xbdb49a49

Patched image (built by `keyone-re-artifacts/mmc/hwi_patch.py`, self-check
MATCH): adds `bbss_insecure = true` after `pop_name`, 334 B, new
**`chksum = 0x4a69b618`**. Files: `out/hwi_patched.bin` (4096 B),
`out/hwi_patched_sector.bin` / `out/wr_new.bin` (512 B),
`out/wr_orig.bin` (original 512 B).

## CRITICAL lesson: never use MMC_IOC_RPMB_CMD on this device

The RPMB batch path produced `mmc_blk_ioctl_cmd: cmd error -5` plus an
sdhci ADMA error dump (cmdq debug RAM) and left the CMDQ disabled: the
regular `mmc_blk_part_switch` (block.c:1062) calls
`mmc_blk_cmdq_switch(false)` for non-user partitions and nothing re-enables
CQ (the re-enable at block.c:3720 is the CMDQ-aware switch). Minutes later
all f2fs `/data` I/O hung (load 20+). Plain CMD17 reads had already
completed and the restore had been verified before the wedge.

Recovery used: GhostLock root shell still alive → `echo 1 >
/proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger` (controller reset).
**After that sysrq-b the phone stopped enumerating on USB** (no 0fca on
lsusb, bus 7 root hub only). If it is still absent in the morning, a
physical power-button long-press is needed; nothing was written to the boot
LUN, so the phone's boot content is unchanged.

Other confirmed root causes (kernel/abY299):
- Raw CMD18 never sets `mrq.stop` and sdhci-msm lacks the ACMD12 quirk →
  card left in multi-block data state → next command/CMD6 gets -110.
- Raw CMD6 does not update `card->part_curr`; during access=1 all user-area
  I/O (including the tool's own `/data` log writes) goes to the boot LUN.
  Hence logs/output live in `/dev` (tmpfs) until access==0 is verified.
- CMD6 arg `(3<<24)|(179<<16)|(val<<8)|1`; data flags `R1|ADTC=0x35`;
  CMD6/CMD12 `R1B=0x1D`. Access 1 = JEDEC boot1 = Linux `mmcblk0boot0`.

## Overnight tooling (armed)

- `keyone-re-artifacts/mmc/mmc_wr2.c` + built `mmc_wr2`: plain CMD24 write of
  sector 8151. Guards: pre-read must equal `wr_orig.bin` (proves the switch
  really took and we are on the boot LUN); access re-verified via CMD8 just
  before the write; readback must equal `wr_new.bin`; on mismatch it writes
  the original back (rollback); access restored and verified before any
  `/data` output; if the pre-read already equals `wr_new.bin` it reports
  success without writing (idempotent).
- `keyone-re/tools/post_root_wr.sh`: runs the writer in a GhostLock window,
  polls `/dev/mmc_wr2.done`, falls back to the `/data` marker, pulls
  `hwi_readback.bin`, compares it with `wr_new.bin`.
- `keyone-re/tools/post_root2.sh`: hardened reader driver (plain by default,
  `/dev` marker + `/data` fallback).
- `keyone-re/tools/night2.sh`: loop = stage → win ROOT (`kgsl_auto.sh`) →
  write → after OK win another window and re-read to confirm persistence.
  Stops at cutoff 08:00, or immediately on RESTORE FAILED / ROLLBACK FAILED.
  Never boots TWRP; leaves the phone in Android for the morning.

Current state: `night2.sh` is running in the background. If the phone never
re-enumerates, it will log `device unrecoverable` and stop.

## Morning checklist

1. If the phone is off/hung: long-press Power ~20 s, boot it, check
   `adb devices`.
2. `cat /tmp/night2.log`, `/tmp/post_root_wr.log`, `out/wr2.log`,
   `out/mmc_wr2.done`. Success = `out/mmc_wr2.done` = `OK` and
   `out/hwi_readback.bin` identical to `out/wr_new.bin`; verify phase also
   re-reads sector 8151 (`out/verify/bootlun_8151.bin`, first 512 B).
3. If not yet written, run `tools/night2.sh` again (or single cycle:
   `tools/post_root_wr.sh` with `kgsl_auto.sh` running).
4. After a verified write: `fastboot boot keyone-re-artifacts/twrp_mfi.img`.
   If the write is wrong, restore `wr_orig.bin` via the same writer
   (swap the input files) — the original is preserved.

## Facts not to re-derive

- HWI checksum: FNV-1a, seed 0x811c9dc5, h = h*0x01000193 ^ byte over the
  stripped key then stripped value bytes, file order, comments and `chksum`
  skipped (`hwi_tool.py check` confirms `kv`). Only
  `bbss_insecure=="true"` sets insecure (LK 0x8f657080).
- The HWI text lives only in the boot LUN, sector 8151 (verified: sectors
  8152+ are zero).
- Fastboot cannot reach BBSS (RTAS-gated + permanent WP). Only KGSL/mmcblk0
  and EDL qualify.
- KGSL: `tools/kgsl_auto.sh` (wait_mem gate 45000 100), then
  `adb forward tcp:4444 tcp:4444` + `tools/kone.py --port 4444`; the root
  shell has full caps (`CapEff=ffffffffffffffff`).
- Do not start `/data/local/tmp/mmc_one` or `blog_dump.sh` pre-window (they
  do `/data` I/O during the switched window). Both were removed from the
  device.
- The old fb_cycle/supervisor/keeper rig must stay stopped.

## 2026-12-07 — the device died (hardware)

After the RPMB-induced CMDQ wedge, `sysrq-b` was issued through the still-live
root shell to reset the controller. The phone never re-enumerated on USB
afterwards. Diagnosis since then:

- Battery is full: 4.2 V measured at a board test point **without** the
  charger (battery path conducts; pack is not discharged).
- Charger: 5 V, steady **0.11 A**; disconnecting the battery drops it to
  0.09 A and it returns immediately — the ~0.02 A difference is battery
  top-off, so the PMIC/charger block is alive.
- Keys do nothing (no current change), no LED, no vibration, no logo, no
  USB at all, no Qualcomm EDL (05c6:9008) on any port.
- Power button worked before the phone was opened; test points have no
  labels; the board was on paper the whole time.

Conclusion: the charger/PMIC front-end works, the SoC never starts. This is a
board-level power fault (PMIC/SoC BGA or a rail), plausible after the old rig
rebooted the phone every 10 minutes for ~3 weeks (thermal cycling). A
disturbed power-key flex or a knocked component from the battery disconnect
was not electrically ruled out.

**No write to the boot LUN was ever performed** — the phone's HWI is
untouched. Everything extracted (HWI text, `bbss` range, patched sector with
`bbss_insecure=true`, chksum `0x4a69b618`) is preserved in
`keyone-re-artifacts/mmc/out/`, and the tooling (`mmc_fast2`, `mmc_wr2`,
`post_root2.sh`, `post_root_wr.sh`, `night2.sh`) is ready for a repaired
board or another KEYone. The HWI patch is per-unit: on a new device, read its
own sector 8151, add `bbss_insecure = true`, re-sign with the `kv` FNV
convention, write with CMD24 (plain path only — never the RPMB ioctl).

## Boot menu `MODE: FACTORY (-1)` — it is NOT an unlock indicator

Static LK analysis (2017/ABT975/ABG366 images, all three):

- The graphical boot menu title is drawn by `fboot_ui_init`
  (2017 0x8f63e3e4, ABT975 0x8f641114) as `%s (%d)`:
  `MODE: PRODUCT`, `MODE: EXPIRED FACTORY`, or default `MODE: FACTORY`
  with `%d = get_bootmode_count()`.
- `%d` is the **boot-count** from the RPMB tag `BOOT_MODE_CTR`, not the
  mode enum. `current_count` is initialised to -1 and
  `update_bootmode_count` leaves it -1 when the RPMB record is absent,
  unreadable or erased (0xffffffff). So `MODE: FACTORY (-1)` simply means
  "unprovisioned/blank boot-count + default factory branch".
- It does **not** read `bbss_insecure`, fuses or the unlock state.
  Patching the HWI will not change this line.
- `fastboot oem info` (`factorymode_fastboot_print`) prints
  `Device Mode:` / `Bootmode : <FACTORY_MODE|PRODUCT_MODE|EX_FACTORY_MODE|UNINIT_MODE>`
  and `Boots Remaining: %d`; a `get_bootmode()==-1` shows `UNINIT_MODE`
  (different from the menu's default branch).

What `bbss_insecure=true` actually drives (ABT975 addresses):

- `bbry_target_hwi_init` 0x8f657058 parses `bsi_get_data("bbss_insecure")`,
  `strcmp == "true"` -> writes 1 to the metadata flag at **0x8f798fb4**.
- `bbry_is_secure` 0x8f6577e4 returns `1 - flag`; `is_dev_insecure` is a
  separate constant-0 stub and does not reflect it.
- `fuse_verify` 0x8f64db60: when insecure prints
  `Insecure bootchain detected. Skipping fuse verification check`
  (0x8f6e3cd4) — UART/LK log only.
- `verify_hlos_image` 0x8f656494: when insecure prints
  `Ignoring auth failure on insecure device` (0x8f6e3fdc) and returns
  success — this is the actual unsigned-image bypass.
- `target_init` 0x8f600de4 publishes `fastboot getvar security` =
  `enabled`/`disabled` from `bbry_is_secure` (0x8f600e54-0x8f600e7c).
- `bbry_update_cmdline` 0x8f63ad08 sets `androidboot.binfo.bbss_insecure=true`.

**Best success check for the patch: `fastboot getvar security` must return
`disabled`** (USB-visible, direct consumer of the HWI flag), plus the real
end-to-end test: booting the unsigned repacked TWRP image.

## 2026-12-09 — boot Area 1 is PERMANENTLY write-protected (hard wall)

Second unit (BBB100-2 ABT975, eMMC RX1BMB, serial 1164199050). Full read of
the boot LUN worked (185/185 sectors) after finding the correct switch
sequence; the HWI text is identical to the first unit (chksum 0xbdb49a49),
so the same patch applies (new chksum 0x4a69b618).

Write attempts: CMD24 to sector 8151 returns a clean R1 (TRAN/READY,
`WP_VIOLATION=0`) but the data is silently discarded — readback always the
original. EXT_CSD explains it:

- `BOOT_WP[173] = 0x04` = `B_PERM_WP_EN`.
- `BOOT_WP_STATUS[174] = 0x02`: JEDEC bits [1:0] = `B_AREA_1_WP = 0b10` =
  **Boot Area 1 permanently write-protected** (JESD84-B51 §7.4.73).
  Bits [3:2] (`B_AREA_2_WP`) = 0b00: **Boot Area 2 is not protected**.
- Permanent WP is one-time/OEM; CMD6/EDL/firehose cannot clear it. The HWI
  in Area 1 (the area LK boots from and reads) cannot be modified.

Also learned (important for any future eMMC work on this device):
- A raw CMD6 that clears the `BOOT_PARTITION_ENABLE` bits (value 0x01 or
  0x00) is ignored or rejected with ILLEGAL_COMMAND (R1 bit 22) when issued
  from some access states. The working raw switch preserves the upper bits:
  `value = (PART_CONFIG & ~7) | access` (observed `PART_CONFIG = 0x0B`,
  so boot1 = 0x09). The driver's tracked switch through the user fd also
  preserves them and is the reliable way to restore user access.
- The manual RPMB-fd path works for reads: prime (CMD8 on the rpmb node ->
  entry part_switch to RPMB disables CMDQ), then raw CMD6 with preserved
  bits, then CMD17/CMD24 on the rpmb fd. Tools: `mmc_fast2` (rpmb path),
  `mmc_probe3`, `mmc_probe4` (R1 diagnostics), `mmc_wr4`.
- The old unattended rig (keeper/supervisor/post_wrap from job 149abd58)
  respawned on Dec 7 and hijacked any newly connected device (it ran the
  old CMD18 `mmc_fast` and wedged /data). It is now killed for good:
  `STOP` recreated in the job tmp dir, all loops killed.

Open route (under static analysis by a subagent): write the patched HWI to
**Boot Area 2 @ sector 8151** (not write-protected) and boot the backup
chain AAK171 via POWER+VOLUME_UP, whose LK (2017) has the same insecure
path. Need: (a) confirm the LK reads the HWI from the area it booted from,
(b) confirm sector 8151 of Area 2 is free (not part of the backup chain
images), (c) no-op write test with R1/readback before any real write.

### Verdict (static analysis, 2026-12-09): Area-2 route is NO-GO

- The HWI is **not read by the LK at all**. The AAK171 first-stage ELF in
  boot LUN1 (LBA 34; `bootlun_34.bin`, entry 0x0807d000) reads it:
  `read_hwi` 0x800510e -> 0x8005ef4 finds a GPT partition by type GUID
  `7a05b304-c225-4305-95eb-60685f9be70d` and reads 4096 B from its start
  LBA (8151). It passes the text via SMEM entry 135; the LK's
  `bbry_target_hwi_init` (2017 0x8f654438 / ABT975 0x8f657058) reads that.
- The area is chosen from EXT_CSD[179] `BOOT_PARTITION_ENABLE` by the
  stage (detector 0x8012fc6; CMD6 arg `0x03B30000 | ((access |
  boot_enable<<3)<<8)`, matching the preserved-bits rule). POWER+VOLUME_UP
  plays no part in area selection (it is handled later, inside the same
  stage, after the HWI read); the first stage runs on every boot
  (`blog-2026-12-05.bin`: "Version: AAK171", "Boot partition: 1").
- The AAK171 HWI parser is the same FNV-1a `kv` (seed 0x811c9dc5, prime
  0x01000193, hasher 0x8006eee, chksum line skipped) and the 2017 LK
  insecure path is the same (`verify_hlos_image` 0x8f653874 ->
  `bbry_is_secure` 0x8f6538bc; insecure logs "Ignoring auth failure on
  insecure device" 0x8f6e0cfc and returns success).
- **Blocker:** the stage's SBL loader 0x80072f2 indexes a static
  per-device SBL type-GUID table (VA 0x08013900). Entry [2] is **16 zero
  bytes**, so with `boot_enable=2` the stage selects Area 2, reads its
  HWI, then `find_partition` matches the first unused GPT entry (LBA 0)
  and fails ("Failed to find the SBL partition" 0x800754c; "SBL
  authentication failed!" 0x80075bc). POWER+VOLUME_UP cannot recover
  (the XBL that handles it is never reached). EDL is the only fallback
  and its entry is unproven.
- No Area 2 dump exists; `tools/edl_recovery/read_boot2_full.xml` is only
  a plan. The GPT (LBA 1-33) was never dumped either (the reader only
  captured 0, 34-209, 8151-8158).
- A crafted Area-2 clone (GPT with a zero-type-GUID entry pointing at a
  valid signed SBL, plus the patched HWI at 8151) could work under both
  PBL behaviours, but it is a full boot-area re-engineering exercise,
  not a one-sector edit, with a real brick risk (no proven EDL entry).

Recommendation: the HWI unlock is blocked by the permanent boot-Area-1 WP
on this hardware; do not set `boot_enable=2` without a complete, verified
Area-2 clone. If the crafted route is ever attempted, the minimal safe
first step is a full plain-CMD17 (never CMD18/RPMB) read of LBA 0-8191 of
both areas, GPT parsing, and a no-op write test to a spare Area-2 sector
without touching `boot_enable`.

## Docs index (2026-12-09)

- `haret-softboot-design-2026-12-10.md` — HARET-style soft boot (no kexec on
  this 3.18 arm64 kernel): Image/DTB placement, MMU-off trampoline, build path,
  warm-jump driver risks, T0-T5 test plan (Claude/Haiku sections 2-4).
- `haret-stage0-2026-12-10.md` — Stage 0 **verified on device**: unsigned
  module loaded and `st0: EL1 code running` printed. Full recipe: append the
  `~Module signature appended~\n` marker so the text-patched `mod_verify_sig`
  is reached; strip the setlocalversion `+` with `LOCALVERSION=`; supply the
  kernel's real CRCs via `Module.symvers` (module_layout/printk/etc.).
  Plus Stage-1 device diagnostics (SCTLR/TCR/MAIR/TTBR: WXN=0, T0SZ=25,
  MAIR attr4=Normal WB, order-10/9 contiguous allocations only), a verified
  TTBR0 identity-map VA==PA EL1 execution test, the no-map pstore_mem panic
  (#3) root cause, and the st2 MMU-off trampoline design (mode 0 safe return,
  mode 1 jump to 0x40080000 + PSCI reset).

- `unlock-status-2026-12-09.md` — executive status: what is closed, what
  remains, tooling and safety rules.
- `emmc-bootlun-2026-12-09.md` — eMMC/boot-LUN deep dive: working read path,
  PART_CONFIG switch rule, permanent Area-1 WP proof, CMDQ poison, recovery,
  tooling and key numbers.
- `ta-milestone-2026-12-09.md` — lksecapp/keymaster audit: command maps,
  per-boot TZ milestone bit, pre-milestone fastboot window, why the
  device-info write is not an unlock.
- `area2-risk-2026-12-09.md` — crafted Area 2: mechanism, SBL GUID blocker,
  risk analysis, minimal safe experiments, recommendation.
- `lk-fastboot-write-audit-2026-12-09.md` — LK ABT975 fastboot write-primitive
  audit: type-0/1 surface is RAM-safe; the only corruption is a pre-auth
  bbauthtool descriptor sum-wrap DoS; DWC3 class/vendor and the SVC parser
  remain un-exhausted.
- `lk-dwc3-svc-audit-2026-12-09.md` — follow-up: DWC3/UDC closed clean;
  bbauthtool canary-gated DoS (two variants); **live pre-auth TZ SSD surface**
  (`flash:ssd` → encrypt_scm/protect_keystore) — the highest-value lead.
- `tz-ssd-audit-2026-12-09.md` — TZ SSD verdict: XML metadata parser, writes
  signature-gated; only a pre-auth OOB read/heap-DoS (`S-(d>>2)`); protect
  is bounded/no persistent I/O; latent class-0 pointer-as-length needs an
  OEM-signed image. The fastboot-reachable surface is now closed.
- `keymaster-0day-audit-2026-12-09.md` — keymaster TA audit: dispatch map;
  verified read-only faults (blob `size-0x120` underflow, IMPORT unchecked K);
  no TZ write primitive; the external RSA DER provider is the top un-audited
  parser; record 2012 is outside the TA's bounded RPMB API.
- `function-0x18640-notes.md`, `keymaster-finish-dataflow-2026-12-09.md` —
  Claude/Haiku dataflow of the FINISH/UPDATE accumulation object (S at
  +0x3c, cap at +0x40, C at +0x44, B = key size/8).
- `keymaster-heap-overflow-lead-2026-12-09.md` — **first real lead**: UPDATE
  adds the full n to C (cap−C underflow) and FINISH memsets B bytes at S
  without reading the capacity → potential TZ heap overflow if B > cap
  (e.g. RSA-4096). Open: key-size acceptance and the handle-table mismatch.
- `keymaster-0x20-buffer-2026-12-09.md` — Claude/Haiku: 0x9460 is the AES
  ECB/CBC PKCS#7 update buffer and is safe; the 0x18640 bit-length object is
  a different type; key-size table: AES 128/192/256, EC 224/256/384/521,
  RSA not enumerated (low-2-bit check only). 0x200 overflow needs B > 512.
- `keymaster-accum-path-2026-12-09.md` — Claude/Haiku: UPDATE→0x184c4 is
  generic (no alg/purpose test; gate = handle + obj+0x48==1); RSA has **no
  enforced maximum** (low-2-bit gate, backend `3*(KS/8)+0x18` unbounded;
  4096/8192/65536 pass). Decisive open item: the bit-length setter
  [arg+0x18]+4 (hunt in progress). 0x200 overflow needs L > 4096.
- `keymaster-bitlength-setter-2026-12-09.md` — Claude/Haiku: L is **not** the
  key size. Two setters: **Path A 0xb2ac = LE32(request)<<3 (attacker-
  controlled, max B 0x1FFFFFFF)** via RSA-group table 0x326f0 entry 0xb2ad;
  Path B 0x18318 = ctx+0x208<<3 (normally 0). Reachability of Path A is the
  last open item.
- `keymaster-bitlength-reachability-2026-12-09.md` — Claude/Haiku: real table
  0x326f8; RSA slot 1 (0xb2ad) only via parser B 0xf948 (BEGIN 0x56ac); the
  parser-B handle lacks `O+0x48=1`, so append/core are not reached from it
  as traced. Bridge check: the other writer at 0x7974/0x7008.
- `keymaster-gate-o48-2026-12-09.md` — Claude/Haiku: 0x7974 writes 0, not 1;
  the only byte-1 writer is 0x5572 (parser-A path). Parser-B handles never
  pass the gate → the UPDATE/FINISH heap-overflow lead is **closed**.
  Next thread: the HMAC provider behind the verified C1 underflow.
- `keymaster-hmac-provider-2026-12-09.md` — Claude/Haiku: C1 huge-`len` path
  allocates nothing sized by `len` (fixed 0x20 tag + 8-byte ctx); no write
  shown. The provider sits behind runtime-filled registry 0x2e500 (zero in
  the file); next: the tz_dev kmod registry/handlers (0x866056e0 / 0x865894b0).
- `tz-kmod-hmac-2026-12-09.md` — Claude/Haiku: kmod provider
  {invoke 0x865894b0, ctx} @ 0x866056e0, HMAC constructor 0x8655274c, handler
  0x86552868; update {src,len} copies ≤64 B and hands the bulk to the crypto
  engine by pointer → huge len = reads, not writes. No TZ write primitive.
- `tz-qsee-ipc-2026-12-09.md` — Claude/Haiku: QSEE IPC/shared-buffer audit:
  callback 0x86584c04 → dispatcher 0x86582aec; arginfo nibble counts capped at
  12; validator 0x86588388; **no write primitive** (all NS lengths/counts
  bounded). Read-side bitmap defects only: F1 partly-restricted range passes
  without realm check (0x86546f44), F2 32-bit length truncation, F3 wrapping
  start+len. SMC vector not located. This closes the 0day surface sweep.
- Existing: `authboot-survey.md` (whitelists/AuthBoot), `HANDOFF.md`,
  `backup-bootchain-2026-12-05.md`, `keymaster-legacy.md`.
