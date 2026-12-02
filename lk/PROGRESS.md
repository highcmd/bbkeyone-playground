# LK research — lean state (read this file, not the 35 KB audit)

## Token rules for this track
1. The reference is `tz-research/notes/lk-fastboot-audit.md` (do NOT load it
   whole; grep section headings/addresses only).
2. Heavy data goes to `lk/out/*.txt` via scripts. Read <=60 lines per step.
3. One hypothesis per turn: script -> small read -> append <=15 lines here.
4. Static first. Fastboot/device runs are rare and pre-scripted (device must
   leave adb/root; do not combine with BIDE work).
5. Append every new address/offset here so it is never re-derived.

## Image / tooling
- Image: `firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn`
  ELF32 ARM, entry 0x8f600000; LOAD file 0xa000 -> VA 0x8f600000,
  filesz 0x1a9b00, memsz 0x1e8320. VA->file: `0xa000 + (VA-0x8f600000)`.
- **Fastboot/AuthBoot code is ARM, not Thumb.** Use `--arm`; the Thumb default
  produces garbage there (wasted a step once).
- Disasm: `lk/tools/lk.sh START END [--arm]`.
- Scan: `python3 -I lk/tools/lk_find.py {literals LO HI|ref ADDR|strings N}`
- Full-code ARM disasm (gitignored, ~40 MB): `lk/out/all_arm.txt`;
  regenerate with `lk/tools/lk.sh 0x8f600000 0x8f7a9b00 --arm`.
  Reuse it for MOVW/MOVT global-layout scans instead of re-disassembling.

## Established (from the audit; do not redo)
- ABT975/2019 build; 2017 integer-overflow fastboot image-parser bugs are
  PATCHED (sparse/meta/mmc_img). Remaining there: OOB reads, weak NUL write.
- C1: DWC pad TRB counted into bytes_queued -> `usb30_usb_read` underflows and
  queues 16 MiB reads from advancing addresses; DMA write from
  `0xA0100000+roundup(len,512)` upward. DoS + out-of-scratch write, NOT direct
  code exec on this memory map (LK below 0x8FD00000; wrap via 0x0-0x80000000).
- AuthBoot whitelist 38 entries; download/flash/erase are type 1 (device
  password handshake only) => effectively unauthenticated on this unit.
- Key VAs: fastboot_handler 0x8f6316c4; cmd_download 0x8f6319d0;
  cmd_flash 0x8f6304ac; cmd_getvar 0x8f631cb8; authboot_check_command_permission
  0x8f63a800; sock_client_recv_handler 0x8f63a9dc; heap_init? (open);
  download_base 0x8f7c9cec; download_size 0x8f7c9c9c; download_max 0x8f7c9ce0.

## Open leads (ranked)
1. ~~`resp_msg` 4-byte-short hypothesis~~ **CLOSED 2026-12-02**: BSS globals
   around it are 0x8f7cb6a8, 0x8f7cb6ac (resp_msg), then **0x8f7cb8bc** =
   resp_msg+0x210. Exact fit, `len <= 0x210` is safe; no socket overflow.
2. ~~heap vs C1~~ **confirmed**: memory-map tables at 0x8f6d1704 and
   0x8f73e254 carry scratch 0xA0100000 (and 0x8FD00000 as a map entry);
   LK heap/code sit far below the DMA start. C1 stays DoS/out-of-scratch
   unless the 3.2 GiB wrap through 0x0-0x80000000 is survivable.
3. MMIO 0x0-0x80000000 / high-DDR behavior (only if we want to pursue C1;
   needs a sacrificial fastboot target and precise timing; high cost).
4. Post-auth RTAS/ASN.1 parsers (out of pre-auth scope).
5. **Next static target:** the type-1-reachable flash path
   (`cmd_flash` 0x8f6304ac -> mmc/sparse/meta parsers) and C4's missing
   command/argument boundary guard + uninitialised heap tail. The audit
   calls the 2017 parser bugs fixed; look for *new* arithmetic/state bugs
   (64-bit splits, descriptor counts, erase ranges).

## Log
- 2026-12-02: workspace created; ARM mode established. Lead 1 closed
  (exact fit). Lead 2 confirmed (scratch separate).
- 2026-12-02: `download:` size limit is an **unsigned** compare
  (`cmp download_max,size; bcs` at 0x8f631b24) — 0xFFFFFFFF is rejected;
  download_size is zeroed first (0x8f7c9c9c). No signed bypass.
- 2026-12-02: `cmd_flash` prologue (0x8f6304ac) uses a 0xc4 frame and the
  bounded copy helper 0x8f67da00; no unbounded partition-name copy seen.
- 2026-12-02: **GPT path closed as not-the-goal.** `parse_gpt_header`
  computes `count*entry_size` (0x8f606de0, 32-bit mul) and uses it for a
  buffer size (min 0x4000); the flash helper 0x8f62d700 does 64-bit
  `adds/adc subs/sbc` and passes a partition-derived block to
  `mmc_write` 0x8f610710. Even a host-replaced GPT (type-1 flash) yields
  only eMMC block writes; it cannot touch LK RAM, and boot/AVB state is
  not in the GPT. Requires a reboot to re-parse, too.
- **Only remaining route to LK RAM: C1 wrap.** Math: DMA starts at
  0xA0100000 and advances by 16 MiB reads. To reach LK at 0x8f600000:
  0xFFFFFFFF-0xA0100000 = 0x5FEFFFFF (1,610,612,735 B), then 0x8F600000
  (2,405,580,800 B) => 4,016,193,535 B = **3.74 GiB**. At USB2 HS
  (~40 MiB/s) ~96 s; at USB3 SS (~400 MiB/s) ~10 s.
  The stream must pass the 0x0-0x80000000 MMIO hole (2 GiB) with host
  data: IOMMU may abort (safe), or the DWC may write peripheral/PMIC
  registers (hardware risk). After the wrap the stream overwrites LK
  code from 0x8f600000 upward; the C1 loop is wedged, so regaining
  execution needs the overwritten control flow or a reset (RAM loss).
- Harness status: `fastboot`/`adb` present; **no pyusb/libusb Python
  binding** installed. A C1 harness needs a libusb ctypes client (or pip
  pyusb if network exists). Not built yet.
- **Risk boundary:** the full-wrap run is the only step with possible
  hardware damage (MMIO writes). Prepared, not fired; needs an explicit
  go for that specific dynamic test. A "safe" C1-only probe just hangs
  the device and confirms a known bug, so it is not worth the cycle.
- 2026-12-02 USB-control start: descriptor name/type tables at
  **0x8f6d2c00** (strings at 0x8f6d2de0..2e6c; GET_DESCRIPTOR 0x8f6d2e14,
  SET_DESCRIPTOR 0x8f6d2e24) and the mirrored 16-entry table at
  **0x8f6d85c0**. 0x7FFF sites: 0x8f680ec4 (arg r2 to 0x8f680994) and
  0x8f681e34 (stored to [r4+0x1fc]) — not yet proven to be the descriptor
  size check; the "Size exceeds ... (0x7FFF)" string 0x8f6d5610 has no
  literal/MOVW ref found. Next: locate the setup dispatcher that indexes
  the table and the SET_DESCRIPTOR path; look for wLength-driven
  alloc/copy.
