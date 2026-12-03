# fpctzapp dispatcher and command map (2026-12-03)

Offline static analysis. The compact image was built under /tmp from
`fpctzapp.mdt` + `b00..b06` (recipe in `ta-survey-fingerprint.md`
§2.1); the repo and the device were not touched. TA code was not
executed. This note is the M0/M1 deliverable for the TA fuzzing
project (`ta-fuzz-plan-2026-12-03.md`).

## 1. Image/VA mapping (confirmed)

`img[0:6940]=mdt`; overlay each `bNN` at its phdr `p_offset`.
Size 0x7da80. Segments:

| seg | VA | file off | size | perms |
|---|---|---|---|---|
| b02 code | 0x0 | 0x3000 | 0x3e1a1 | R+X |
| b03 data | 0x3f000 | 0x411b0 | 0x38014 (memsz huge) | RW |
| b04 | 0x5f8000 | 0x79f00 | 0x100 | RW |
| b05 | 0x5f9000 | 0x7af00 | 0x58 | RW |
| b06 | 0x5fa000 | 0x7bf00 | 0x1b80 | R |

In b02, VA == b02 file offset. Strings: router_init 0x36607,
route_command 0x36632, common handler 0x3668d, bio handler 0x3670d,
"unknown command %i" 0x36751, "No command? Buffer:%p, Size:%x" 0x3672d.

The earlier xref sweep failed because the code loads **delta**
addresses (`ldr rX,[pc,#imm]` then `add rX,pc`, base = addr(add)+4),
not absolute addresses.

## 2. Entry chain and request ABI

- ELF `e_entry = 0`: an ARM stub gates on `(r0,r1)==(2,1)`, calls
  0x79fc (runtime init of a b03 descriptor at 0x3f2d0), returns via
  0x34e00. Loader/init entry, not the router.
- Modified-cmd path: 0xaed8 (QSEECom send_modified_cmd service
  callback; needs r3==1 and descriptor word+4 == 0x24) -> 0xaebc ->
  0x5d0c(req, req_len, rsp, rsp_len).
- 0x5d0c parses the QSEECom send buffer as `{u32 size @+0; u32 buf
  @+4}`: req_len > 7, rsp_len > 3, translates the buffer address via
  0x5c68, then calls `fpc_ta_route_command(buf, size)` at 0x5dac.
  On nonzero return the status is written to the QSEECom rsp.
- ION packet: +0 group command, +4 sub-command, +8 in-band status,
  +0xc count/len, +0x10 payload.
- **Trust bug / fuzzing lever:** the TA takes `sbuf[0]` (declared ION
  length) as the buffer size and does not cross-check it against the
  real ION allocation. Vary `sbuf[0]` independently of the allocation
  to test OOB behavior.

## 3. Router and group table

`fpc_ta_route_command` @ 0x3624 (Thumb ptr 0x3625):
- requires init flag `*(u8*)0x3fb90 != 0` (set by router_init @0x35a0),
  else -11 "ta not initialized";
- requires size > 7 and buffer != 0, else -1 "invalid input";
- `cmd = *(u32*)buffer`; matches `[descriptor+0xc]` across 9 entries
  of the pointer array; tail-calls `[descriptor+8]`; no match -> -10
  "Invalid command".
- Table: literal at 0x36b4 (0x7246e) + pc -> module table at b03
  0x75ab8, 9 x u32 struct pointers; struct {+0 init, +4 exit,
  +8 handler, +0xc group id, +0x10 chain}; relocated by b06 RELATIVE
  entries at 0x75ab0..0x75c78.

Group ID -> handler (link-time VA; add Thumb bit to call):

| ID | struct | handler | name |
|---|---|---|---|
| 0x2 | 0x75b0c? | 0x6694 | fpc_ta_fs_handler |
| 0x3 | 0x76fec | 0x6b68 | fpc_ta_hw_auth_handler |
| 0x5 | 0x75b1c | 0x6fb8 | fpc_ta_sensortest_handler |
| 0x6 | 0x76ffc | 0x70f4 | fpc_ta_engineering_handler |
| 0x8 | 0x75b2c | 0x71c4 | fpc_ta_navigation_handler |
| 0x9 | 0x75b0c | 0x57a0 | fpc_kpi_command_handler |
| 0xa | 0x75afc | 0x4110 | fpc_ta_sensor_command_handler |
| 0xb | 0x75aec | 0x3828 | fpc_ta_bio_command_handler |
| 0xc | 0x75adc | 0x36d4 | fpc_ta_common_command_handler |

## 4. Common group (0xc) @ 0x36d4

Requires size >= 0x10. word1 = *(u32*)(buf+4). word1 == 0 -> return 0
(no-op); word1 != 0 -> logs "this should never happen!" and returns 0.
Only safe command: (0xc, 0).

## 5. Bio group (0xb) @ 0x3828

Requires size > 0x27 (>= 0x28). sub = *(u32*)(buf+4); sub > 0xb ->
"unknown command" -1. Dispatch tbh at 0x387a/table 0x387e. Handlers
write status to buf+8, count/len to buf+0xc, data at buf+0x10, and
return 0 (in-band errors) — unknown returns -1 via the QSEECom rsp.

| sub | case | handler/effect | risk |
|---|---|---|---|
| 0 | 0x3896 | begin_enrol | state-changing |
| 1 | 0x3926 | enrol | blocking/state |
| 2 | 0x3970 | end_enrol (writes template DB) | destructive-risky |
| 3 | 0x39f0 | identify | capture/state |
| 4 | 0x3ab2 | qualify_image | parser/sensor |
| 5 | 0x3aee | update_template (gated on state==2) | state-changing |
| 6 | 0x3912 | unknown | safe negative oracle |
| 7 | 0x3bb6 | load_empty_db | **DESTRUCTIVE** |
| 8 | 0x3be2 | get_template_ids | read-only; **potential OOB copy** |
| 9 | 0x3c76 | delete_template | **DESTRUCTIVE** |
| 10 | 0x3cc0 | set_active_fingerprint_set | state-changing |
| 11 | 0x3ce0 | get_template_db_id (writes u64 to buf+0x10) | read-only |

Case 8 detail (corrected 2026-12-03 by the fs/DB analysis): the count
is the number of occupied record slots, capped at 5; the copy is
`count*4 <= 20` bytes at buf+0x10. With the bio size gate >= 0x28 this
is NOT an OOB write. See `fpctzapp-fs-db-2026-12-03.md`.

## 6. Other groups (labels and safe subsets)

- 0x9 kpi @0x57a0: size >= 0x10, sub <= 4; (9,4) print_build_info
  (0x5828) is read-only (status +8, len +0xc, string +0x10).
- 0x6 engineering @0x70f4: size >= 0x10, sub 1..5; (6,3) get_sensor_info
  (0x716e) reads +0xc/+0xd.
- 0x3 hw_auth @0x6b68: sub-dispatch; strings get_enrol_challenge,
  get_auth_result, authorize_enrol, unwrap_key; (3,2)/(3,4) return 0.
- 0xa sensor, 0x5 sensortest, 0x8 navigation: sub-dispatchers present;
  hardware state; not decoded.
- 0x2 fs @0x6694: DB store/load to files (persistent).

## 7. Fuzzer request template

```
// handle for app name "fpctzappfingerprint" (b03 VA 0x3fbbc)
d = alloc_ion(ION_LEN);              // e.g. 0x1000, page-aligned
pkt = d->base; memset(pkt, 0, ION_LEN);
pkt[0x00] = group;                   // e.g. 0xc
pkt[0x04] = sub;                     // e.g. 0
pkt[0x08] = 0;                       // status out
pkt[0x0c] = 0;                       // count/len in-out
// payload at pkt[0x10..]

sbuf = handle_shared_buffer;
memset(sbuf, 0, 0x80);
sbuf[0x00] = d->size;                // TA-visible length (word 0)
sbuf[0x04] = 0;                      // kernel writes the phys addr
ifd[0].fd = d->fd; ifd[0].cmd_buf_offset = 4;
QSEECom_send_modified_cmd(handle, sbuf, 0x40, sbuf+0x40, 0x40, ifd);
// qsee_status = *(u32*)(sbuf+0x40); inband = pkt[8]; len = pkt[0xc]
```

Length gates on sbuf[0]: router >= 8, common/kpi/engineering >= 0x10,
bio >= 0x28. Safe probes should set sbuf[0] to the real allocation;
bounds fuzzing varies sbuf[0] (and bio pkt[0xc]) instead.

## 8. Safe first-probe set

| group,sub | expected |
|---|---|
| (0xc,0) | rsp 0, in-band unchanged, no side effects |
| (0x9,4) | rsp 0, +8=0, build string at +0x10 |
| (0x6,3) | rsp 0, +8=0, sensor bytes at +0xc/+0xd |
| (0xb,11) | rsp 0, +8=0, u64 db id at +0x10 |
| (0xb,8) | rsp 0, +8=0, count at +0xc, ids at +0x10 |
| (0xb,6) | rsp -1 (safe negative oracle) |
| invalid group | rsp -10 (safe negative oracle) |

## 9. Blacklist (no blind sweep)

- Bio: (0xb,7) load_empty_db, (0xb,9) delete_template, (0xb,10)
  set_active_fingerprint_set, (0xb,0/1/2) begin/enrol/end_enrol,
  (0xb,3/4/5) identify/qualify/update_template.
- Group 0x2 (fs): (2,0xd) store / (2,0xc) load — persistent file I/O;
  never target the active user.db. Mapped in
  `fpctzapp-fs-db-2026-12-03.md`.
- Groups 0x5/0xa: sensortest/sensor, hardware state.
- Group 0x8: navigation start/stop may block.
- Legacy plain send_cmd IDs 1/0x45/0x205/0x400/0xb56: separate path,
  unrecovered — treat as untrusted.

## 10. Unrecovered / next static work

- The plain `QSEECom_send_cmd` legacy entry for IDs 1/0x45/0x205/0x400/
  0xb56 (not in the router table). Method: exhaustive ldr->add xrefs
  of `fpc_ta_hw_auth_init` (0x3785b) and `bio_get_auth_result` (0x37ee6)
  strings, walk up to the registered QSEE callback; parse b03/b04 for a
  second {id,handler} table.
- Full sub-maps for groups 0x2/0x3/0x5/0x8/0x9/0xa.
- Per-case length arithmetic inside the bio handlers beyond 0x28.
- Exact consumer of the runtime descriptor at b03 0x3f2d0.
- Discrepancy: the earlier HAL pair table said get_template_db_id =
  (0xb,0); the code shows (0xb,11). Trust the code map.

## 11. First device session plan

1. Boot Android, obtain root in the disposable window, SELinux
   permissive, /dev/qseecom + /dev/ion available.
2. Open `fpctzappfingerprint`, run the safe probe set; record qsee rsp,
   in-band status, lengths, and TA liveness.
3. Bounds campaign: safe handlers with sbuf[0] varied (8/0x28/0x1000/
   0xffffffff) vs the real allocation; watch for TA restart or
   divergence.
4. If a template DB exists (or after owner enrollment), test (0xb,8)
   with forged pkt[0xc] and declared lengths.
5. Triage: clean status, TA death (DoS), or memory corruption; only a
   write primitive advances the RPMB 2012 plan (approval-gated).
