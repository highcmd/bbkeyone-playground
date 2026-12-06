# NEXT SESSION — KEYone unlock, start here (2026-12-06 23:25)

Goal: read the boot LUN (`bbss` 34..206 + `hwi` 8151), patch `bbss_insecure=true`,
write it back, boot TWRP (`keyone-re-artifacts/twrp_mfi.img`).

## Where we are

- **KGSL root works** and gives a root shell + permissive + pathtrust off.
  Recipe: run `tools/kgsl_auto.sh` (it must run `wait_mem.sh 45000 100`
  before each scan — without the gate the forge always dies). On success:
  `adb forward tcp:4444 tcp:4444` + `tools/kone.py --port 4444`.
  Known good physical windows: 0x7ec60000, 0x81e9de00, phase 8
  (0x90000000-0xB0000000) and phase 9 gave hits on 2026-12-05/06.
- **Switch to boot1 works** through `/dev/block/mmcblk0` (NOT the rpmb
  node: opening rpmb forces PARTITION_ACCESS=3 and breaks everything):
  `cfg=0x08` -> `CMD6 boot1 R1B rc=0` -> sometimes needs `switch try 1`
  -> `access=1` verified via CMD8.
- **The wall:** after `access=1`, `CMD18` (8 blocks, sector 34) returns
  **-110** every time (only one or two reads ever succeeded, e.g. sector 0
  at 11:24/19:23). The restore `CMD6 user` also often times out; a failed
  restore leaves the card in access=1 and the user FS hangs until a
  physical power cycle (do not write /data in that state).
- Fastboot cannot reach BBSS (static audit, commit 516c8ab): both
  `write_phyboot` callers are RTAS-gated and the `bbss_wp_type=permanent`
  refusal precedes any eMMC access. Only KGSL/mmcblk0 and EDL qualify.
- EDL: manual D+ short must land in a ~63 ms window (~1.47-1.53 s after
  XBL start). The hand button sweep did not hit; relay/MOSFET automation
  is the remaining EDL path (relay module measured 4.9 V but never
  energised from a 3.3 V GPIO; needs a 5 V driver/transistor).

## Next experiments (in order)

1. MMCF fix attempt: change the data read from 8 blocks to **1 block
   (512 B)** and add a `CMD12`/stop after each read; test on a fresh
   window. If 1 block reads, walk the range 512 B at a time.
2. If reads keep timing out: try reopening the fd *after* the successful
   switch, then issue CMD8 (confirm access) and the data read on the new
   fd; also try a 100-300 ms delay between CMD8 and CMD18.
3. If mmcblk0 keeps failing: check whether the kernel's own FS I/O is
   colliding (the phone must be idle; consider `stop`ping heavy
   services? risky) and whether a `PARTITION_ACCESS` switch survives a
   `mmc_blk_issue` — the msm driver may need the queue quiesced.
4. Keep the restore-first + retry + guard `access==1` logic in
   `mmc_fast.c`; never allow a read when access != 1.

## Tooling after a ROOT (all prepared, in the job tmp and repo)

- `tools/post_root.sh` (in repo): waits for a fresh "ROOT on try" line,
  refreshes `adb forward` each attempt, kills duplicate readers, pushes
  `mmc_fast`, sets `target_sector=next_sec` + `target_chunks=1` +
  `target_chunks2=0`, starts the reader, fetches the chunk through the
  ROOT SHELL (base64, retried every 5 s up to 40 s), advances next_sec
  (34..202 step 8, then 8151).
- `tools/keeper.sh` (repo): restarts kgsl_auto/post_root, pulls chunks.
- `tools/fb_cycle.sh` (repo): 10-minute bootloader round-trip.
- `tools/mmc_fast` source is in `keyone-re-artifacts/mmc/mmc_fast.c`
  (built binary pushed by post_root from
  `/home/dev/deeps/keyone-re-artifacts/mmc/mmc_fast`).
- `tools/hwi_tool.py`: FNV-1a `kv` convention (confirmed from the LK
  parser) — use `check` then `set ... bbss_insecure=true`.

## Facts not to re-derive

- HWI checksum: FNV-1a, seed 0x811c9dc5, h = h*0x01000193 ^ byte over the
  key bytes then the value bytes, no separators/EOL, `chksum` line
  skipped; text <= 0x1000 B, NUL-terminated (LK parser 0x8f63d068).
- Only `bbss_insecure=="true"` sets insecure (LK 0x8f657080 -> 0x8f798fb4);
  `bsis_type` is not a lever.
- The HWI text lives only in the boot LUN (devinfo/config/perm checked).
- The old "hwi@8151 empty" read was pre-CMD6-fix and invalid.
- A capable-only GhostLock window is useless; PathTrust blocks /data exec
  once the capable hook is empty (start helpers pre-window).

## Update 23:31 — probe added

`mmc_fast.c` (built, 9176 B) now issues a **single-block (512 B) CMD18**
probe at `target_sector` right after the verified switch and before the
8-block chunk reads, printing `fast: probe512 sec=34 rc=...`. Post_root
pushes this binary at the next ROOT. Interpret:
- probe rc=0 but 8-block rc=-110 -> transfer-size problem: switch the
  chunk read to 8 x 512 B single-block reads.
- probe also -110 -> the card/driver rejects reads after the switch in
  this state; try reopen-after-switch + CMD8 + delay, or verify the
  kernel user-FS queue is idle.
