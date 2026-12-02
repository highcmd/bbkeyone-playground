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
- Next: **GPT path**. `parse_gpt_header` mul wrap at 0x8f606de0
  (count*entry_size, read), GPT strings at 0x8f6d238c+, "GPT: FAILED to
  write the partition entry array" at 0x8f6d255c, partition_parser.c at
  0x8f6d2608. Hypothesis: a host-flashed GPT (type-1 `flash:`) with
  attacker partition start/size drives later flash/erase block addresses
  => pre-auth GPT-driven eMMC write (not necessarily unlock, but a real
  LK write primitive). Dump 0x8f606c00-0x8f607200 next, then find the
  write path and whether the flashed GPT is re-parsed.
