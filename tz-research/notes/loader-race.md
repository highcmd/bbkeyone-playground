# QSEE_Dynamic loader race — dynamic confirmation plan and confirmed kernel facts

Status: dynamic probe running (2026-11-23). Supersedes the static-only plan in
`tz-survey.md` section 10.4.

## Confirmed from the vendor kernel source (`kernel/abY299`)

The Android side of the legacy userspace TA loader does **not copy** the TA
image. It hands TZ the physical address of the caller's ION buffer:

* `QSEECom_start_app(handle, path, name, size)` (4-arg) sets `w7=1` and calls
  `__QSEECom_get_handle`. On `QSEECom_app_load_query` == "not loaded"
  (`-5`) it runs the userspace loader at `libQSEEComAPI.so:0x1ab0`.
* Loader `0x1ab0`: `/dev/ion` ION_IOC_ALLOC (`0xC0204900`, heap mask
  `0x08000000`, flags 0 → **uncached**), ION_IOC_MAP (`0xC0084902`),
  `mmap()` the image buffer writable in the client process, `read()` the
  `.mdt`/`.bNN` files into that mapping, then
  `ioctl(QSEECOM_IOCTL_LOAD_APP_REQ=0xC0549707, struct qseecom_load_img_req)`.
  `QSEECom_load_external_elf` uses `0xC054970D` and the same buffer scheme.
* `drivers/misc/qseecom.c:qseecom_load_app`: `ion_import_dma_buf(fd)` →
  `ion_phys()` → `msm_ion_do_cache_op(CLEAN_INV)` → SCM
  `QSEOS_APP_START_COMMAND` with `desc.args = {mdt_len, img_len, phy_addr}`
  (`TZ_OS_APP_START_ID` = owner 50, svc APP_MGR, fn 1). No image copy.
  `qseecom_load_external_elf` is identical (`QSEOS_LOAD_EXTERNAL_ELF_COMMAND`).
* Because the ION allocation omits `ION_FLAG_CACHED`, the client's mapping is
  uncached: userspace stores reach DDR and are visible to TZ without a flush.
  Writers running during the ioctl race TZ's verify/copy of the same pages.
* On `QSEOS_RESULT_INCOMPLETE` the kernel wakes a **registered listener**
  (`__qseecom_process_incomplete_cmd`, `qseecom.c:1690`). Listeners are
  created only by `QSEECOM_IOCTL_REGISTER_LISTENER_REQ` (userspace daemon,
  buffer registered to TZ as a `BUF_RW` SCM parameter). If the APP_START
  loader uses such a listener buffer instead of `phy_addr`, the verified
  bytes belong to that daemon's buffer, not the client's; the hammer result
  distinguishes the two cases.

## TZ side (from tz-survey.md §10)

Loader `0x865a0f08`: selects a registered 0x3000 buffer (`0x86580500`),
writes `{0x202, 0x2000}` request header, cache-maintains and signals NS
(`0x86580664`), re-reads `{0x202,0,total_len}`, verifies SSD tag
(`0x865f39e5`) and `QSEE_Dynamic` (`0x865f3a49`) **in place**, then memcpys
the same buffer (`0x8659de04` → `0x8658a810`) to `0x866f8000+off` in 0x2000
chunks. Verify→copy double-fetch window.

## Harness

* `tools/libloadrace.c` → `tools/libloadrace.so` (aarch64, NDK r21e):
  LD_PRELOAD shim interposing `ioctl`/`mmap`. Records the ION map fd
  (`ION_IOC_MAP`), the corresponding writable `MAP_SHARED` mmap (the image
  buffer), and on `0xC0549707`/`0xC054970D` starts 3 writer threads that
  hammer `[0,0x800)` of the image (message header + SSD header/digest table)
  for the duration of the ioctl, logging to `/data/local/tmp/race.log`.
* Launch: `LD_PRELOAD=/data/local/tmp/libloadrace.so
  LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/qsee3
  --wait-signal --ta-wait 0 --path <dir> --name <app> --start-size 65536`
  armed after stage 1, then `ghostlock-capA` provides root+capable bypass.

## Decision tree

1. Client log shows `start try rc=...` without `LOAD_REQ` in race.log:
   app was already loaded; retry with a TA that is not resident
   (`/firmware/image`, e.g. `isdbtmm`) or add an app_load_query scan.
2. `LOAD_REQ` present, load rc=0 **despite** the hammer corrupting the
   header: TZ verified bytes that are not this buffer (listener buffer
   path); pivot to identifying/filling the listener buffer.
3. `LOAD_REQ` present and rc≠0 / TZ auth log when hammering, but rc=0 with
   hammer disabled: TZ reads this exact buffer → race surface confirmed.
   Then switch from blind corruption to a timed swap of the SSD
   header/digest table after verification and before the memcpy.

## Experiment log

* 2026-11-23 15:07 — Legacy userspace loader confirmed reachable: with
  `--path /data/local/tmp --name lksecapp` and only the merged `.mdt` present,
  `QSEECom_start_app` returned -1/ENOENT four times after parsing the ELF
  header and failing to open the split `.b00` segment file. The app was not
  resident at that moment (query returned "not loaded"), so the 4-arg
  `start_app` definitely enters loader `libQSEEComAPI.so:0x1ab0`.
* Writer affinity: `--wait-signal` pins the client main thread (and thus
  pthread children) to CPU 7. Writers must call `sched_setaffinity` to CPUs
  0-6 or they cannot run while the ioctl thread spins in the SMC call.
* Image layout (stock signed TAs): `.mdt` = ELF32/64 header + phdrs padded to
  0x1000; auth/hash segment at image+0x1000 (filesz 0x1a08); first PT_LOAD
  code segment at image+0x3000, `e_entry = 0` (TA `_start` at image+0x3000).
  Segments follow at their p_offset. The kernel gives TZ `{mdt_len, img_len,
  phy_addr}`; TZ's APP_START handler (`0x86581694`) dereferences the
  physical address directly (checks ELF class at +4) and calls
  `0x8658f140`, which parses phdrs and memcpys each PT_LOAD segment
  (`0x8658a810` at `0x8658fa98`) from the same NS buffer.

## Buffer layout correction (2026-11-23 16:10)

The legacy loader does **not** lay segments out at the raw `.mdt` phdr
`p_offset` values. It concatenates files compactly:
`[full .mdt][.b00][.b01][.b02]...`, and the reported `img_len` equals the sum
of the file sizes. For `isdbtmm`: mdt `0x1b1c` + b00 `0x114` + b01 `0x1a08`
+ b02 `0x12555` + ... = `0x1e0c1` = observed `img_len`. Consequently:
* raw phdr offsets `0x1000/0x3000/...` are not buffer offsets;
* `image+0x3000` lies inside b01 (hash/auth segment) and reads as 0xFF
  padding, which explains why toggling it did not disturb verification;
* the executable b02 segment starts at compact offset
  `0x1b1c + 0x114 + 0x1a08 = 0x3638` for isdbtmm (raw phdr `p_offset 0x3000`,
  `e_entry 0`).
The shim's `RACE_DUMP` now logs the ELF header, every phdr **as present in
the buffer**, and the bytes at 0x1b10/0x1c30/0x3000/0x3638; this decides
whether the lib rewrites `p_offset` to compact values or TZ interprets the
compact order itself.

Writer timing: the SCM call can return before freshly created writer threads
are scheduled (first hammer test recorded 0 iterations and is void). The shim
now sleeps 1.5 ms after `pthread_create` and before the load ioctl, and logs
`dur_us` plus per-thread write counts.

## Experiment protocol

1. Reachability/control (hammer mode, plan `01`): load `isdbtmm` normally
   (expect rc=0), then load `securemm` while blind-hammering `[0,0x800)` of
   the image during the ioctl. If the hammered load fails while the control
   succeeds, TZ consumes the NS bytes we can write.
2. Double-fetch (toggle mode): snapshot the image at ioctl entry, toggle
   `[0x3000,0x3010)` between the valid bytes and `0x00000000` (UDF). If TZ
   verifies the valid bytes and the later memcpy reads the patched bytes,
   the TA's `_start` executes UDF and the app faults. Collection reads
   `/sys/kernel/debug/tzdbg/qsee_log`, `tzdbg/log`, dmesg and logcat.
3. Control/retry in one boot: `SEQ=app+,app` with plan `01` loads and
   unloads the app first (clean control), then reloads it under toggle for
   up to `--tries N` attempts.

## Safety

Transient root only; no fuse/RPMB writes; signed vendor TAs only
(`/firmware/image` copies, or the extracted signed images); a failed load
returns an error and does not reset; reboot restores state.

## Exploit reliability log (GhostLock stage 1 + stage 2)

| boot start | stage | result |
|---|---|---|
| 15:02 | selinux+capA | win (gate timed out at o3p 56k, no hog) |
| 15:21 | selinux+rootsh | crash/reboot shortly after stage1 |
| 15:30 | selinux+capA | win with 256 MB hog (o3p 112k) |
| 15:51 | selinux+capA | crash at overlay_done/tgkill |
| 16:04 | selinux+capA | win with 256 MB hog (o3p 89k); two clients ran |
| 16:13 | selinux | crash at uptime ~1 min, before clients |
| 16:22 | selinux+capA | crash immediately after requeue |

`[M] requeue ret=-35` also appears on successful runs; the failure is in the
overlay/tgkill window. Rough win rate ~3/7. Runs must wait for the system to
settle (uptime >= 150 s) before stage1, and a crashed stage leaves the phone
rebooting with the USB gadget sometimes wedged (host adb stale-server first,
then replug).

One successful root window should be spent on several pre-armed clients
(serialized by per-client go markers), since exec from /data is blocked after
the capable stage.

## Segment consumption confirmed (2026-11-23 16:49)

Buffer dump at LOAD_REQ (isdbtmm, `mdt_len=0x1b1c`, `img_len=0x1e0c1`):
ELF32 header at 0; **phdrs are the raw file values** (ph1 off=0x1000,
ph2 off=0x3000, ph3 off=0x15560, ph4 0x1df00, ph5 0x1ef00, ph6 0x1ff00),
while the data is compact:
* `+0x1b10` = 0xffff... (mdt tail padding)
* `+0x1c30` = 0x0000000300000004 (b01 auth/hash segment start)
* `+0x3000` = 0xffff... (inside b01, padding)
* `+0x3638` = `02 00 50 e3 02 00 00 1a` = ARM `cmp r0,#2 ; bne ...` —
  the executable b02 segment, entry `e_entry = 0`.
The raw `p_offset` values therefore are **not** buffer offsets; TZ's
APP_START handler interprets the compact layout itself and still loads the
control image (rc=0, app_id 0x50005/0x60005, ioctl duration 20-63 ms).

Hammer test at compact `0x3638` (0x100 bytes) with 3 writer threads active
(88k-1.07M stores logged per attempt): the same control load succeeds, but
all six hammered reloads return rc=-1 with `errno=EINVAL` (kernel
`qseecom_load_app` SCM path) and the writer counts confirm the threads ran
during the SCM. Conclusion: TZ consumes the executable segment bytes from
the userspace ION buffer **during the load ioctl**; the userspace mapping is
the data TZ parses/hashes/copies.

Next: toggle `[0x3638,0x3640)` between the valid bytes and `0x14000000`
(ARM `b .`). Verifier-valid + copy-patched should hang or fault the TA at
APP_START; verifier-patched attempts fail with the same EINVAL and retry.

## First toggle result (2026-11-23 16:56)

Toggle at `[0x3638,0x3640)` with patch `0x14000000` (`b .`), 3 writer threads
(78k/126k/72k iterations), valid bytes `0x1a000002e3500002`:
control load rc=0 (28 ms); first toggled attempt **rc=0** (53 ms, app id
0x70005). No hang/fault on this attempt: the verifier phase sampled valid
and the client stopped after the one success (the seq token keeps the app
loaded). dmesg captured the driver's
"App (isdbtmm) does'nt exist, loading apps for first time" and
"App with id ... now loaded" lines, no error.

The one-shot-per-token behaviour prevents sampling the race. Next: a long
comma sequence of `isdbtmm+` tokens (load→unload→reload) with the toggle on
every load and explicit `dc cvac` clean-to-PoC after each write, so both the
verifier and the copy sample the current phase repeatedly. A hang with no
`LOAD_REQ rc=` line after a successful verification phase would prove the
verify-valid → copy-patched double fetch; a mix of clean successes and
EINVAL failures with no hang indicates the copy-then-verify order instead.

## Closure: no verify→copy divergence (2026-11-23 17:00)

Long toggle sequence: 16 `isdbtmm+` tokens, toggle on every load, patch
`0x14000000` (`b .`) at `[0x3638,0x3640)`, writers with explicit `dc cvac`
clean-to-PoC, 27 toggle loads total.

* 10 clean loads (rc=0, fresh app ids, all unloaded with rc=0),
* 17 verification failures (rc=-1, `errno=EINVAL`),
* **0** verify-valid/copy-patched events (no SCM hang, no TA fault, no
  reset, no hang on unload).

A true verify-then-copy double fetch with a random sampling phase would give
roughly 25% divergence (verify valid, copy patched) per attempt; 27 attempts
make "missed it by chance" ~(0.75)^27 < 0.1%. Conclusion: TZ's APP_START
path samples the image once for verification and for the copy — consistent
with copy-to-TZ-then-verify or a shared sampled buffer — so userspace writes
during the SCM can only cause clean authentication failures, not smuggle
bytes past verification. The QSEE_Dynamic/userspace-loader double-fetch lead
is closed as not exploitable from the HLOS ION buffer. (The separate
`0x865a0f08` keystore-service loader path was not reached by this
userspace APP_START experiment.)

Residual TZ leads: keymaster/lksecapp command-surface parsing
(memory-safety fuzzing via QSEECom as root), attestation/test-chain
impersonation (needs a valid debug-chain key), PBL/Sahara (signed loader
required), RTAS (RIMNET credentials required).
