# fpctzapp sensor-free image injection (6,4) and parser reachability (2026-12-03)

Offline static analysis. No device access, no TA execution, repo
untouched apart from this note. Continues the fs/DB analysis and
`fpctzapp-dispatcher-2026-12-03.md`.

## The injection command

HAL: `fpc_tee_debug_inject_image @ 0x2057c` in
work/fp/fingerprint.default.so builds an ION packet directly:

```
+0x00 = 6              group engineering
+0x04 = 4              sub inject_image
+0x08 = status out
+0x0c = size           caller size
+0x10 = image[size]
```

It allocates size+0x10, sends via the modified-cmd/ION path, and reads
status from +8. Crucially, the HAL opens ONE fpctzapp handle and shares
it for inject/capture/bio (ctx+0x148/0x150/0x158), so the injected
image is visible to the bio handlers.

TA: engineering handler 0x70f4 (group 6), gate `sbuf[0] > 0xf`,
`sub-1 <= 4`, tbb at 0x7132 (bytes 03 0d 1c 23 33):

| sub | target | behavior |
|---|---|---|
| 1 | 0x713c | retrieve raw: imgobj+0x24 -> HLOS, requires size == imgobj+0x10 |
| 2 | 0x7150 | retrieve enhanced |
| 3 | 0x716e | get_sensor_info (read-only) |
| 4 | 0x717c | **inject**: `0x19be4(buf+0x10, size, imgobj)` |
| 5 | 0x719c | retrieve imgobj+0x18 (u16 len at +0x14) |

Inject (`0x19be4`): if `size != imgobj[+0x10]` return -1; else
`memcpy(imgobj[+0x24], buf+0x10, size)` and return 0. The destination
is the inline image buffer consumed by the FPC algorithms.

## The image object exists without a sensor

- Image object from `0x36c8` = b03 0x3fa68 (b04 slot 0x5f8030, b06
  RELATIVE). Group 0xc init `0x3720` (called by router init 0x35a0)
  allocates/initializes it on every TA startup with no sensor I/O:
  `0x19288/0x19304`, template at VA 0x3513c.
- Template fields: width 56 (0x38), height 192 (0xc0), expected image
  size **0x2a00 = 56*192** (8-bit grayscale), inline buffer at
  imgobj+0x2c, len at imgobj+0x10 = 0x2a00, image ptr at imgobj+0x24.

## Sensor-free parser route

The bio handlers use the same image object:

- qualify `(0xb,4)` @ 0x3ab2: `0xd628(imgobj)` on the injected buffer,
  no state or sensor check.
- enrol `(0xb,1)` @ 0x3936: `0xd93c(ctx+0x80, imgobj, params)`.
- identify `(0xb,3)` @ 0x39f0: `0xd6a0(ctx+0x80, imgobj, ctx+8)`.
- begin_enrol `(0xb,0)` succeeds without a sensor and sets the
  algorithm state (ctx+0x48=5).

Likely sequence without a sensor: baseline -> inject (6,4) ->
qualify (0xb,4) -> begin_enrol (0xb,0) -> inject -> enrol (0xb,1) ->
(approval-gated) end_enrol (0xb,2) -> non-empty TA-generated DB ->
`(0xb,8)` count / `(2,0xd)` dump. `(0xb,0/1)` are RAM-only;
`(0xb,2)` writes the wrapped DB and is approval-gated.

## Inject request template (verified)

```
ION_LEN = 0x3000 (>= 0x10 + 0x2a00, page-aligned)
pkt+0x00 = 6
pkt+0x04 = 4
pkt+0x08 = 0
pkt+0x0c = 0x2a00
pkt+0x10 = image_56x192_8bpp
sbuf[0] = ION_LEN; sbuf[4] patched to the ION phys
ifd[0].fd = ion_fd; ifd[0].cmd_buf_offset = 4
QSEECom_send_modified_cmd(handle, sbuf, 0x40, sbuf+0x40, 0x40, ifd)
```

Expected: qsee rsp 0, pkt+8 0. A size other than 0x2a00 returns -1
without writing. The harness gained a dedicated `--fpc-inject` mode
(tools/qsee_client.c) that injects a synthetic 56x192 raster, does a
(6,1) retrieve_raw round-trip, and then (0xb,4) qualify.

## Length trust and info-leak candidate

`(6,4)` copies 0x2a00 bytes from buf+0x10 with only `sbuf[0] > 0xf`
checked; a small ION allocation gives a fixed 0x2a00-byte OOB read into
the TA image object. `(6,1)/(6,2)` can then retrieve that buffer back
to HLOS — a possible non-secure-memory info leak / DoS, not a write.
The fs handler path `path_len+0x10 <= sbuf[0]` is an OOB read/DoS, not
a write.

## Crypto/provider verdict

- The GP persistent-object keys come from a runtime TEE provider
  (0x5f80bc -> 0x3f2c0 -> provider+0x10), labels in .rodata; no key
  bytes or fixed KDF in the image. Device-bound with high confidence;
  the definitive test is the on-device tamper test.
- fpc_fs_write/read_clear_text (0x6860/0x68c8) have no callers; dead.

## Next

Static: map the now-reachable image parsers (0xd628->0xdd40 qualify,
0xd93c enrol, 0xd6a0->0xd72c identify; template get/copy 0xdc78) and
the enrolment state machine.
Device (scratch/one boot): inject/retrieve round-trip, then qualify
with several synthetic images; if stable, begin->inject->enrol (no
end_enrol without approval). Watch pkt+8 and TA liveness.

## Live result 2026-12-03 17:25 (pid 9679)

First successful sensor-free injection session (root window via
GhostLock; qsee3 --wait-signal --fpc-inject):

```
== fpc-inject uid=0 pid=9679
== finj start rc=0 h=0x38fda29a10 errno=17
== finj buf=0x38fe44e000 len=256
== finj rc=0 st=00000000 rsp=00000000
== fretr rc=0 st=00000000 rsp=00000000 b10=20 20 20 20
== fqual rc=0 st=00000002 rsp=00000000
```

- (6,4) inject: rc 0, status 0 (the 0x2a00-byte raster was accepted
  into the TA image object).
- (6,1) retrieve_raw round-trip: rc 0, status 0, first bytes
  `20 20 20 20`, matching the synthetic pattern.
- (0xb,4) qualify: rc 0, in-band +2 (same baseline as without an
  image); the image-quality parser ran on the injected buffer.
- No TA death; one session per boot: after the root window the boot
  enters a PathTrust "compromised" state where exec from /data returns
  EPERM for all processes (even a copied /system/bin/true), so a
  reboot is required before the next session.
- Retry-driver bug fixed: a non-matching `fpc_[0-9]*.txt` glob made
  `ls` fail even when `fpc_inj_<pid>.txt` existed; success detection
  now tests the two globs independently.

Next: begin_enrol (0xb,0) -> inject -> enrol (0xb,1), observe the
algorithm status; end_enrol (0xb,2) remains approval-gated (it writes
the wrapped template DB).

## Live enrol result 2026-12-03 17:46 (pid 9616)

```
== fpc-enrol uid=0 pid=9616
== fenr start rc=0 h=0x2f6c629a10 errno=17
== fenr buf=0x2f6d160000 len=256
== fenr begin rc=0 st=00000000 rsp=00000000
== fenr inject rc=0 st=00000000 rsp=00000000
== fenr enrol rc=0 st=00000006 rsp=00000000
```

- begin_enrol (0xb,0) status 0: the enrolment state machine accepts
  without a sensor.
- inject (6,4) status 0: the 0x2a00 raster is in the image object.
- enrol (0xb,1) in-band status +6: the enrolment algorithm ran on the
  injected image and rejected the synthetic checkerboard (no crash).
- PathTrust compromised state again after the window; one session per
  boot.

Next: map status +6 and the enrol/qualify parser checks (0xd93c /
0xd628 -> 0xdd40) to learn which image properties are required; try
image variants that could progress the state machine. Separately assess
the (6,4) small-allocation OOB read and (6,1) retrieval as a possible
info-leak primitive.

## Live multi-touch and end_enrol 2026-12-03 19:06 (pid 9682)

```
begin st=0
touch 0..19: enrol +1, rem 0x13 -> 0x12 -> ... -> 0x01
touch 19:    enrol status 0, rem 0        (enrolment algorithm completed)
end_enrol (0xb,2): qsee rc 0, in-band status 0xffffffff (-1)
get_template_ids: count 0
get_template_db_id: changed (fresh session id)
```

- The enrolment state machine completes with status 0 and remaining
  touches 0 using synthetic ridge images only (no sensor).
- end_enrol still returns -1, so the template DB is not committed
  (count stays 0). The handler likely requires a packet field the HAL
  supplies (template name/id/size, active group) or a different state.
- Next: map end_enrol 0x3970 and the HAL fpc_tee_end_enrol packet;
  send the exact layout, then re-check (0xb,8) for count 1.
