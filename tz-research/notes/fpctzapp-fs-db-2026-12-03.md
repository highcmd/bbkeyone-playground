# fpctzapp fs group (0x2), DB format, and the wrapped-DB blocker (2026-12-03)

Offline static analysis (no device, no TA execution). Continues
`fpctzapp-dispatcher-2026-12-03.md`; corrects two earlier claims.
Working image/scripts were under /tmp only.

## Group 0x2 map — `fpc_ta_fs_handler` @ 0x6694

Module struct at b03 0x76fdc: `{init=0, exit=0, handler=0x6695,
group=2, chain=0x6b1d}`. No tbb/tbh table; two-way compare on `sub`:

- `(2,0xd)` = `fpc_ta_store_db_to_file` (body 0x672c)
- `(2,0xc)` = `fpc_ta_load_db_from_file` (body 0x679e)
- anything else -> "unknown command" -1.

Request layout (same ION packet as the other groups):

```
+0x00 u32 group = 2
+0x04 u32 sub   = 0xd store | 0xc load
+0x08 u32 status out (in-band)
+0x0c u32 path_len (must include the NUL, > 0)
+0x10     NUL-terminated path string (NUL inside path_len)
```

Validation: `path_len + 0x10 <= sbuf[0]`, `path_len != 0`, NUL inside
the path range. Failure -> handler returns -1 via QSEECom rsp;
otherwise in-band status at +8.

## What store/load do

- Store: serialize the current in-RAM DB (`0x48bc`/`0x4910`), malloc,
  `0x4a90`, then `fpc_fs_write` 0x6488 -> `fpc_wrap_crypto` 0x5e60 ->
  `gpFileIO_Write_File`. It writes the current DB, never reads the
  destination. Status 0 success; -1 no DB/args; -3 malloc; -6
  length/write failure.
- Load: `0x4844(ctx)` destroys the current DB, `fpc_fs_get_filesize`,
  malloc, `fpc_fs_read` 0x6378 (raw read + `fpc_unwrap_crypto` 0x5f94),
  then `0x4448` parses the DB envelope and installs it.
  **On any load failure the session DB stays NULL** until the TA session
  is reopened (fresh bio init recreates an empty DB); do not use
  `(0xb,7)` as recovery.

## DB format (inner plaintext)

All integers big-endian; version 4 written, 2/3/4 accepted:

```
u32 0xABAD1DEA
u8  version
u64 db_id
u32 list_present (0|1)
u32 0xBEEFF00D
if list_present:
    u32 list_tag (0xFFFFFFFF matches the default ctx+4)
    u32 0xBADC0FFE
    u8[0x20] field_a
    u8[0x20] field_b (v4)
    for i in 0..4:
        u32 type (0|1)
        if 1: u8[0x20] id; u64 field; u32 len; u8[len] data
u32 0xB105F00D
```

Records are capped at 5 (stride 0x38 in RAM). The parser loops exactly
5 type entries; no checksum inside the inner DB. A minimal v4 non-empty
DB is ~0xA5 bytes with one type=1 record.

## The wrapped envelope (the blocker)

`fpc_fs_write` does not write the inner DB directly; `fpc_wrap_crypto`
builds:

```
u32 size (LE) | u8[0x20] cipher context | u8[0x10] integrity tag |
u8[size] protected payload
```

`fpc_unwrap_crypto` verifies the tag and decrypts. The keys come from
the runtime service table (0x5f80bc, initialized by 0x79fc) and
`crypto_Generate_Keys` 0x90d8 with GP labels
"GP Persistent Object Cipher/Hmac Label/Context"; they are generated at
TA init and are not in the image. They are expected to be TEE/device-
bound (deterministic across sessions for a given device). Therefore:

- Dump/reload of the TA-written (empty) DB is feasible and is a clean
  load-success oracle.
- Crafting a non-empty DB offline is NOT feasible without the device's
  TEE key: a plaintext or re-wrapped crafted DB fails the integrity tag.
- `fpc_fs_write_clear_text`/`read_clear_text` (0x6860/0x68c8) exist but
  no direct call xrefs were found; likely dead/pointer-reached.

## What would change the verdict

1. The GP keys turn out to be a fixed/derivable software constant.
2. A validly wrapped non-empty DB already exists on the device
   (factory/backup/stale `.bak`; search read-only).
3. A TA memory-corruption/write primitive is found (then store becomes
   a wrap/sign oracle).
4. The debug image-inject path (HAL `fpc_tee_debug_inject_image`) is
   reachable and feeds the bio parsers without enrollment — follow-up
   analysis running.

## Corrections to earlier notes

- `fpctzapp-dispatcher-2026-12-03.md` §5 case 8: the count is the
  number of occupied record slots, capped at 5; the copy is count*4
  <= 20 bytes at buf+0x10. With the bio size gate >= 0x28 this is NOT
  an OOB write. The `sbuf[0]` trust issue remains relevant to other
  handlers.
- `ta-survey-fingerprint.md` §2.1 VA mapping: true VA equals the b02
  file offset; the compact-image offset is VA + 0x3000.

## Safety blacklist (exact)

- Group 0x2: `(2,0xd)` store = persistent file write (scratch path
  only, backup first); `(2,0xc)` load = replaces the session DB and
  leaves it NULL on failure. Never target the active-group `user.db`
  or its `.bak`.
- Bio 0xb: 0 begin_enrol, 1 enrol, 2 end_enrol, 3 identify, 4
  qualify_image, 5 update_template, 7 load_empty_db, 9 delete_template,
  10 set_active_fingerprint_set. Safe read-only: 6 (negative oracle),
  8, 11.
- Groups 0x5/0xa sensor, 0x8 navigation, 0x6 engineering.
- Legacy plain send_cmd IDs 1/0x45/0x205/0x400/0xb56: untrusted.

## Minimal backup-first device experiment (when a session is next run)

0. Baseline read-only: (0xc,0), (0xb,11), (0xb,8) with pkt+0xc=5,
   (0xb,6), (0x9,4).
1. Dump: mkdir /data/local/tmp/fpdbprobe; (2,0xd) with a scratch
   `/data/local/tmp/fpdbprobe/empty_<ts>.wrapped`; expect a
   0x34+inner_size file; pull it.
2. Round-trip: reopen the TA; (2,0xc) the dump; expect status 0 and a
   db id change; (0xb,8) count 0.
3. Tamper: flip payload/tag bytes; (2,0xc) must fail the integrity
   check; reopen after.
4. Plaintext: write the 25-byte minimal empty DB unwrapped and
   (2,0xc) it; expect failure. If it succeeds, the wrapper is not
   enforced -> green light for a crafted non-empty DB.
5. Conditional non-empty test only if step 4 succeeds or a valid
   wrapped non-empty DB is found.

Observe QSEECom rsp, pkt+8, pkt+0xc, pkt+0x10, and TA liveness after
each step. Stop on TA death or any unexpected path write.
