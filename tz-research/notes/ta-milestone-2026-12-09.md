# TA / milestone gate audit (2026-12-09)

Goal: is there a TA-level path from HLOS to read/write the RPMB-backed
device-info record (the bootloader's `write_device_info` target, keymaster
cmd 0x203) or to bypass the fuse/milestone gate? Result: **no**. The only live
write path is the bootloader's own pre-milestone window in fastboot, and the
record it writes is never read by the LK and does not affect AuthBoot.

Images (host dumps): `tz-research/artifacts/device/tzresearch/lksecapp.img`,
`keymaster.img`, `cmnlib*.img`; extracted dev ELFs in
`tz-research/artifacts/extracted/`. Verified: `lksecapp_dev.elf` is the
payload of `lksecapp.img` (byte-identical LOAD text and RW data), not a
separate debug build; same for keymaster. No debug-only commands.

Classes: lksecapp/keymaster/cmnlib = ELF32 ARM; cmnlib64 = AArch64;
tz_dev.elf = AArch64 EXEC; aboot (ABT975) = ELF32 ARM at 0x8f600000.

## lksecapp — dead

- Name it is not startable from HLOS (`QSEECom_start_app("lksecapp")` →
  ENOENT even as root, prior device test), and the LK never starts it: the
  LK's start-app name is **"keymaster"**; the adjacent failure string
  "lksecapp" is a copy-paste mislabel.
- Dispatch: handler 0x17f8, `tbb [pc,r2]` at 0x1920, table
  `02 39 55 65` → cmds 0..3:
  - 0 READ_LK_DEVICE_STATE (0x1928): 8 sectors at sector 0 of partition
    selector 0xf000.
  - 1 LK_END_MILESTONE (0x1996): F6(1).
  - 2 GET_VERSION (0x19ce).
  - 3 WRITE_LK_DEVICE_STATE (0x19ee): 8 sectors at sector 0 of 0xf000.
  - >3 → unsupported (0x18fe).
- Request/response 12 B: `{u32 cmd; u32 addr; u32 len}`; status at rsp+8.
  `addr==0` → −2; `len<0x1000` → −12; transfer is always 8 sectors; write
  first without a prior read → −14 ("Partition not opened for writing!").
- Gate for **all** commands: syscall **0xFFFFFFF7 (F7)** reads milestone bit 1;
  failure → −11; bit set → −9 ("LK End milestone already called!!!").
  Cmd 1 calls **F6** to set bit 1. Init (0x17d0) and shutdown only log; they
  do not set F6.
- Its storage target is the separate "lk%d" (0xf000) partition — not the
  keymaster device-info partition and not boot-mode record 2012.

## keymaster — device-state commands

Addresses are VAs in keymaster_dev.elf (text VA = file offset − 0x3000).

| cmd | name | handler | notes |
|---|---|---|---|
| 0x202 | READ_KM_DEVICE_STATE | 0x12658 | gate 0x156dc (F7 bit1); read partition 0, sector 0, <=0x1000 B |
| 0x203 | WRITE_KM_DEVICE_STATE | 0x12838 | same gate; write partition 0, sector 0 |
| 0x204 | MILESTONE_CALL | 0x15684 | **not** gated; calls F6(1) (the setter); success from HLOS |
| 0x206 | SECURE_WRITE_PROTECT | 0x12c80 | gated; storage write-protect config, no data write |
| 0x201 | SET_ROT | 0x12a18 | gated; no device-state data access |
| 0x10e | DELETE_ALL_KEYS | 0x5d30 | only 0x77c-gated (RPMB bring-up), not fuse-gated; writes partition 2 with 0x3000 zeros (key-ID metadata) — destructive, wrong partition |
| 0x1003/0x1004 | gatekeeper user deletes | 0x123c8/0x12448 | write partition 1; wrong partition |

Writer 0x15570 validates `part<3`, 512-B-aligned len, offset+len/512 <=
partition sectors, then syscall 0x1ee0c; reader 0x1545c uses 0x1edd4.
Device-info struct (228 B) sits at offset 0 of partition 0 sector 0:
`+0x10` unlock, `+0x14` tampered, `+0x18` unlock_critical, `+0x60/+0xa0`
name strings.

No sibling of 0x202/0x203 touches partition 0. The gate is checked **before**
the pointer/length checks (a bad addr still returns −15).

## The gate is a per-boot TZ RAM bit, not an eFuse

- TZ service-5 op2 reads bit 1 of a zero-initialized 32-bit mask at
  `0x8661c03c`; op3 ORs the bit. There is no clear op and no other
  initializer; a fresh TZ image reload leaves it 0.
- `target_uninit` (ABT975 0x8f600828) sends keymaster cmd **0x204** via
  `send_milestone_call_to_tz` 0x8f60a780. Its caller 0x8f62c280 logs
  "Updating device tree: start/done" and "booting linux @ ...", i.e. it is
  **`boot_linux`** — the call happens immediately before the kernel handoff.
  **The fastboot path never runs `boot_linux`.**
- Consequence: in a cold-booted fastboot, bit 1 is 0, so the LK's own
  keymaster 0x202/0x203 calls are not gated. After Android boots, bit 1 is 1,
  which is exactly why HLOS 0x203 returns −15.

## The only live write path (fastboot pre-milestone)

`cmd_flash_meta_img` (type-1 reachable; QCOM meta magic 0xCE1AD63C) parses the
meta container, flashes the referenced partitions (partition permission allows
all non-`phyboot*` names), and then calls `write_device_info(&device)`
**unconditionally**. On secure boot that is `write_device_info_rpmb(buf,4096)`
→ keymaster 0x203 → partition 0, sector 0, with the LK's in-RAM template:
`+0x10 = 1` and `+0xa0 = "-<version from image+8>"`.

Test image can use deliberately nonexistent partition names so no MMC write
happens and the parser still reaches `write_device_info`:
`python3 -I tools/meta_image.py null -o /tmp/meta_null.img --entries 2 --version META-TEST`
then `fastboot flash __no_meta_test /tmp/meta_null.img` (cold fastboot).

Expected: if bit 1 is 0 → OKAY and the 4 KiB record is rewritten; if bit 1 is
1 → keymaster −15, `write_device_info` `_panic` (ABT975 ASSERT
app/aboot/aboot.c:2636), reboot. Risks: panic/reboot loop (power-cycle
recovery), RPMB write-counter advance, descriptor OOB read on truncated
images (~155 B), and — critically — **writing `+0x10=1` does not change boot
authentication**: the LK never reads the device-info record, and AuthBoot
verification is independent of it.

## Conclusion

- No HLOS-reachable TA command can read or write the device-info record or
  skip the milestone gate.
- The pre-milestone fastboot window allows the write, but the written unlock
  bit is not consulted by verification; it is not an unlock.
- lksecapp is unloadable and never started; its storage target is unrelated.
- The only true way to reopen the gate from HLOS would be a TZ-side write to
  clear bit 1 at `0x8661c03c` — no such primitive exists in the notes.

## Verified vs hypothesis

Verified statically: all command maps, request layouts, gate addresses and
syscalls, partition/sector targets, lksecapp init does not set F6, LK
start-app name is "keymaster", `target_uninit` is called only from
`boot_linux`, boot-mode record 2012 is LK-only.

Prior on-device facts (not re-tested): HLOS 0x201/0x202/0x203/0x206 → −15;
0x200/0x204/0x205 → success; `start_app("lksecapp")` → ENOENT.

Hypotheses: TZ bit 1 is 0 in a fresh cold fastboot (strong, from the TZ BSS
and the `boot_linux`-only call graph); the meta write therefore succeeds and
persists; the written unlock byte has no effect on AuthBoot; lksecapp
WRITE-first returns −14.
