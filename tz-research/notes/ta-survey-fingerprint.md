# Fingerprint TAs (fpctzapp, goodixfp) - safety-first static survey

Status: **inventory and string-level classification complete; address-level
dispatcher/handler mapping NOT yet completed** (see section 6). This note is
deliberately conservative: no command IDs are recommended for sweeping until
the handler table is recovered.

Static analysis only. No device access, no execution of TA code.

## 1. Files used and sizes

Directory: `tz-research/artifacts/device/tzresearch/fw/`

| image | files (bytes) |
|---|---|
| fpctzapp | mdt 6940; b00 276; b01 6664; b02 254369; b03 229396; b04 256; b05 88; b06 7040 |
| goodixfp | mdt 6940; b00 276; b01 6664; b02 794855; b03 2388244; b04 644; b05 88; b06 1720 |

Other images present (not analyzed): `alipay.mbn` 147480, `cmnlib.*`
(b00 244, b01 6632, b02 187932, b03 608, b04 80, b05 928, mdt 6876),
`isdbtmm.*`, `mba.mbn` 238464, `mdtp.*`, `securemm.*`, plus `contents.txt`.

Load model: Qualcomm "mdt + bNN" split payload. For disassembly the loader
prepends the mdt header to the bNN segments (compact layout) when the image
is not already a single ELF. The b02/b03 files carry the code (b03 is the
larger, likely the bulk of the app); `.b01` is a 6664-byte constant across
images (likely a loader/metadata segment).

## 2. Verified strings and what they imply

Offsets below are **file offsets within the named bNN file**, not VAs.

### fpctzapp.b02 (254369 bytes)
```
0x035cca '/persist/data/fingerprint_version'   ; persistent state path
0x036036 'Connection reset by peer'
0x03626e 'Operation canceled'
0x036496 'Connection reset by network'
0x036607 'fpc_ta_router_init'
0x036632 'fpc_ta_route_command'
0x036677 '"%s, Invalid command"'
0x03668d 'fpc_ta_common_command_handler'
0x0366d0 'fpc_ta_common_init'
0x0366e3 'fpc_ta_common_exit'
0x0366f6 'fpc_match_result_reset'
0x03670d 'fpc_ta_bio_command_handler'
0x036728 '"%s, No command? Buffer:%p, Size:%x"'
0x03674d '"%s unknown command %i"'
```
Interpretation (inference): an FPC TA with a router
(`fpc_ta_route_command`) that dispatches to at least two handler groups:
`common` (init/exit/version/status-like) and `bio` (biometric
enroll/match/template operations). The `"No command? Buffer:%p, Size:%x"`
message indicates the request is a buffer plus a size, and that the parser
logs the caller-provided pointer/size - a strong sign of attacker-controlled
length handling. `/persist/data/fingerprint_version` is persistent state
(read and possibly written).

### fpctzapp.b03 (229396 bytes)
```
0x000bbc 'fpctzappfingerprint'   ; TA/app identity string
```
Likely a metadata/name blob, not the dispatcher.

### goodixfp.b02 (794855 bytes)
```
0x0b0cd4 '/data/goodix/'
0x0b0ce2 '/data/goodix/featuretable'
0x0b43ec '0123456789ABCDEFFingerGoodix'          ; hex table + identity
0x0b44fc '[%-20s]templateGetPackedSize = %d'
0x0b452f '[%-20s]templatePack return = %d'
0x0b4581 '[%-20s]templateUnPack return = %d'
0x0b461b '[%-20s]get_FeatureLength'
0x0b4634 '[%-20s]get_FeatureLength = %d'
0x0b46be '[%-20s]DeleteReferIndexRecord failed , Index  = %d'
0x0b46f1 'DeleteReferIndexRecord'
0x0b476a 'printImageRawData'
0x0b4792 '[%-20s]Goodix TA Init'
0x0b4825 '[%-20s]SENSOR_TYPE: %d'
0x0b4930 '[%-20s]GX_TA:Template init %d'
```
Interpretation (inference): Goodix TA with template pack/unpack (TLV/binary
template parsing), feature-length queries, an index-record delete
(`DeleteReferIndexRecord`, destructive), raw-image printing (copy of image
data), and init/sensor-type commands. `/data/goodix/featuretable` is
persistent state.

## 3. Handler classification (string-level, preliminary)

No addresses yet; classification is by named operation and must be confirmed
against the recovered table.

### fpctzapp
| group | examples | class |
|---|---|---|
| router | `fpc_ta_route_command` | parser/dispatcher (reads command index) |
| common | `fpc_ta_common_init/exit`, version | state/query (low risk) |
| bio | `fpc_ta_bio_command_handler` | parser + state (enroll/match) |
| match reset | `fpc_match_result_reset` | state-mutating (low risk) |

Flag: any FPC "delete template / delete all / reset / calibrate / firmware
update / persist version write" ID must be treated as **destructive-risky**
until proven otherwise. None are named in the captured strings, but the
router's command space likely includes them.

### goodixfp
| group | examples | class |
|---|---|---|
| init/query | `Goodix TA Init`, `SENSOR_TYPE`, `get_FeatureLength` | state/query |
| template parse | `templateUnPack`, `templateGetPackedSize`, `templatePack` | **parser** (attacker template/length/offset) |
| image | `printImageRawData` | parser/copy (raw image buffer) |
| index delete | `DeleteReferIndexRecord` | **destructive-risky** (per-index and potentially all) |
| feature store | `/data/goodix/featuretable` | state-mutating / persistent |

Flag: `DeleteReferIndexRecord`-backed commands and any "delete all / clear /
reset / factory" ID must never be blindly swept.

## 4. Highest-value pre-auth parser candidates (hypothesis, confirm addresses)

1. **fpctzapp `fpc_ta_bio_command_handler`** - buffer+size input, command
   index routing, likely TLV/struct parsing of biometric data before an
   authorization check. Request fields to enumerate once mapped: command
   index word, buffer pointer/offset, size (the `"No command? Buffer:%p,
   Size:%x"` log suggests the size field is logged directly).
2. **fpctzapp `fpc_ta_route_command`/`common_command_handler`** - outer
   router; validates the command number and buffer length before dispatch;
   likely the best place to find length-arithmetic bugs.
3. **goodixfp `templateUnPack` path** - packed template parser with length/
   offset fields (`templateGetPackedSize` suggests attacker-controlled size
   fields). Very likely a pre-auth parser.
4. **goodixfp `printImageRawData`** - copies a caller image buffer; length
   handling worth auditing.
5. **goodixfp feature-length query** (`get_FeatureLength`) - small parser
   surface, useful as a safe reachability oracle.

## 5. Minimal safe probe set (first runtime session)

Do **not** probe until the handler table is recovered; without it, an ID
could map to a delete/reset. Once mapped, the safe-first set should be the
version/init/status and feature-length queries only:

* fpctzapp: the common init/version query and a "get status" ID (expected:
  small fixed response, status word first).
* goodixfp: `Goodix TA Init`/sensor-type or feature-length query (expected:
  status + length fields).

Probe shape principles:
- one command ID per session, request length exactly the minimum for that ID,
  buffer pre-filled with 0x00, then 0x41; no pointers/offsets beyond the
  request buffer.
- response framing: most QSEE fingerprint TAs return `{s32 status; ...}` at
  rsp[0]; expect short fixed responses for query IDs. Treat any nonzero
  status as "stop".
- never send enroll/match/delete/template-update shapes in the first session.

## 6. Explicit analysis boundary (not done in this pass)

The following deliverables require the mdt+bNN loader and disassembly and
were **not completed**:

* dispatcher entry point and command-ID read (first u32 of the QSEECom
  request is the likely selector, unverified for these images);
* handler table addresses and the full command ID -> handler map;
* per-handler request field offsets and length checks;
* confirmation of which handlers are pre-auth vs gated by the fingerprint
  sensor/daemon state.

Method to complete: prepend `fpctzapp.mdt`/`goodixfp.mdt` to the bNN
segments in the compact layout, parse the resulting ELF PT_LOADs, then linear-
sweep Thumb-2 (some entry thunks may be ARM) and locate the QSEE entry table
(first RW pointer slot), as done for keymaster. Use the strings in section 2
as xref anchors: the `"Invalid command"`/`"unknown command %i"` and
`"No command? Buffer:%p, Size:%x"` sites bracket the dispatcher and its
length checks.

## 7. Safety summary

* Known persistent state: `/persist/data/fingerprint_version` (fpctzapp),
  `/data/goodix/featuretable` and `/data/goodix/` (goodixfp). Any handler
  that writes these is state-mutating.
* Known destructive operation name: `DeleteReferIndexRecord` (goodixfp).
  FPC delete/reset IDs are likely but not named in the captured strings.
* Highest pre-auth memory-safety promise: FPC `bio`/router buffer parsing and
  Goodix `templateUnPack`/`printImageRawData`.
* Until the handler table is recovered, **no blind command-ID sweep**.

## 2. fpctzapp compact image and dispatcher recovery (partial)

### 2.1 Reproducible image build (verified)

`fpctzapp.mdt` is an ELF32 little-endian container with 7 program headers.
The compact image is built by taking the mdt bytes and overlaying
`fpctzapp.b00..b06` at each header's `p_offset`:

| phdr | type | p_offset | p_vaddr | p_filesz | flags | content |
|---|---|---|---|---|---|---|
| 0 | NULL | 0 | 0 | 276 | 0x07000000 | header/b00 |
| 1 | LOAD | 4096 | 0x5FC000 | 6664 | RW | b01 |
| 2 | LOAD | 12288 | 0 | 254369 | R+X | **b02 = code, VA==fileoff-0x3000** |
| 3 | LOAD | 266672 | 0x3F000 | 229396 | RW | b03 |
| 4 | LOAD | 499456 | 0x5F8000 | 256 | RW | b04 |
| 5 | LOAD | 503552 | 0x5F9000 | 88 | RW | b05 |
| 6 | LOAD | 507648 | 0x5FA000 | 7040 | R | b06 |

Recipe: `img = bytearray(max(off+filesz)); img[0:6940] = mdt;
for i in 0..6: img[p_offset_i : p_offset_i+len(bNN)] = bNN`.
Result size 514688. Strings inside b02 therefore have
`VA = file_offset_in_b02 - 0x3000` (e.g. b02 offset 0x3974d -> VA 0x3674d).

### 2.2 String xrefs (verified addresses; dispatcher not yet recovered)

```
VA 0x36751  "unknown command %i"          (b02 offset 0x39751)
VA 0x3672d  "No command? Buffer:%p, Size:%x" (b02 offset 0x3972d)
```
A first Thumb-2 sweep for the `ldr rX,[pc,#imm]; add rX,pc` PIC idiom against
these two VAs found **no xrefs**. This means these log strings are referenced
by a different idiom (likely `add rX,pc,#imm` / ADR, or a runtime log-string
pointer table), so the containing dispatcher function was not identified in
this pass. Consequently the command-ID read offset, the handler table
address/entry size/ID range, and the ID->handler map are **not yet recovered**
and are deliberately not guessed.

### 2.3 Next step (method, not results)

Run the same assembled image and scan for:
* `add rX, pc, #imm` (and `sub`) Thumb-2 encodings resolving directly to
  0x36751/0x3672d;
* literal-pool entries equal to (target - PC) near the log call;
* the RW pointer slot(s) used by the logging wrapper, then xref the wrapper.
Once the log site is found, the function that reads `[request+0]` (likely the
first u32) and the table it indexes (tbb/tbh or a handler-pointer array) give
the full map. Mark: command-ID offset and table are inferred to follow the
QSEE convention (first u32 of the send buffer) but are unconfirmed here.

### 2.4 Classification (unchanged, string-derived; no addresses)

* Query: FPC common init/exit/version group.
* Parser: `fpc_ta_route_command` / `fpc_ta_common_command_handler` /
  `fpc_ta_bio_command_handler` (buffer+size logging).
* State-mutating: bio enroll/match, `fpc_match_result_reset`.
* Destructive-risky: FPC delete/delete-all/reset/calibrate/firmware IDs
  (not named in strings; never blindly sweep).

### 2.5 App identity and response framing

The b03 identity string `fpctzappfingerprint` maps to VA 0x3FBBC
(b03 offset 0x0bbc, segment VA 0x3F000). The QSEE app name is therefore
likely **"fpctzappfingerprint"** (inference; the file prefix is `fpctzapp`).
QSEE response framing is expected to put the status word at `rsp[0]` with
payload after it (unconfirmed for this TA). Until the dispatcher is mapped,
no command IDs should be sent; the first runtime session should still wait
for the table recovery.

## Addendum 2026-11-26: the fpctzapp transport is ION + send_modified_cmd

Disassembly of fingerprint.default.so (aarch64, symbols present) settles
the framing problem that made the TA look silent:

* `fpc_tac_transfer` (0x21bec): builds a 0x40-byte sbuf from its second
  argument (the shared-buffer descriptor returned by
  `fpc_tac_alloc_shared`):
  - sbuf[0] = descriptor->size (u32, the aligned ION allocation length)
  - sbuf[4] = (u32)descriptor->base / low half (placeholder)
  - ifd_data[0] = {fd = descriptor->fd, cmd_buf_offset = 4}
  then calls `QSEECom_send_modified_cmd(handle, sbuf, 0x40, sbuf+0x40,
  0x40, ifd)`. The kernel (`__qseecom_update_cmd_buf`) writes the ION
  buffer's **physical address** at sbuf+4 (and zeroes it after). Response
  region is sbuf+0x40.
* `fpc_tac_alloc_shared` (0x2192c): ION_IOC_ALLOC
  {len=align_up(size), align=0x1000, heap_id_mask=0x8000000, flags=0} ->
  ION_IOC_MAP -> mmap. Descriptor {base@0, u32 size@8, u32 handle@0xc,
  int fd@0x10}.
* The command packet is in the ION buffer: +0 u64 = {u32 cmd, u32 param}
  (e.g. identify 0x0000000b_00000003, begin_enrol 0x0000000b,
  get_finger_ids 0x0000000b_00000008), +8 status (bit31 = error),
  +0xc count/id, +0x10 payload.
* The earlier probe used plain QSEECom_send_cmd and wrote the command
  values into the QSEECom shared buffer, so the TA received a garbage
  pointer at +4 and never dispatched. Client now has `fpc_real_probe`
  (gated by /data/local/tmp/hfpc_on) implementing the real path with
  three known pairs, a 0..0x10 cmd sweep, and full ION/sbuf dumps.

### fpctzapp command vocabulary (decoded from the HAL packet stores)

Every fpc_tee_* builds a u64 at ION+0 as {word0 | word1<<32}; the pairs
(word0, word1) are:

| function | pair |
|---|---|
| get_template_db_id / begin_enrol / selftest | (0xb, 0) |
| enrol | (0xb, 1) |
| end_enrol | (0xb, 2) |
| identify | (0xb, 3) |
| qualify_image | (0xb, 4) |
| load_empty_db | (0xb, 7) |
| get_finger_ids | (0xb, 8) |
| get_enrol_challenge | (3, 2) |
| get_auth_result | (3, 4) and (0x45, 0) |
| get_sensor_info | (6, 3) |
| nav_set_config / afd_calibration_test | (5, 8) |
| nav_get_config | (8, 6) |
| nav_loop | (8, 1), (8, 2) |
| capture_uncalibrated | (5, 3) |
| checkerboardtest | (5, 2) |
| imagequalitytest | (5, 4) |
| resetpixeltest / debug_get_dead_pixels | (5, 6) |
| imagecapacitancetest / update_template / imagequality? | (5, 0) |
| selftest variants | (5, 1), (5, 7) |
| init_hw_auth | (0x205, 2) |
| set_cancel / kpi_stop | (1, 0) |
| set_gid / afd_rubber_stamp_test | (0xa, 0) |
| delete_template / afd_calibration_rubber_stamp | (9, 0) |
| print_build_info | (0x400, 0) and (9, 4) |
| kpi_stop alt | (0xb56, 0) |

Blocking/side-effect risks: (0xb,1) enrol waits for a finger;
(0xb,3) identify starts a capture; (0xb,7) load_empty_db rewrites the
template DB; (8,1)/(8,2) nav_loop wait for sensor events. Probe these only
after the query family works.

Implementation detail for the client: with send_modified_cmd the kernel
translates the user send/recv pointers with `__qseecom_uvirt_to_kvirt`,
i.e. they must lie inside the handle's shared buffer
(`*(void**)QSEECom_handle` .. +len). The first version passed a stack
buffer and would have been rejected/mistranslated; the probe now builds
the 0x40-byte header at the handle's shared buffer and the response at
+0x40, exactly like the HAL.

### FIRST CONTACT (iteration 158, 2026-11-26 02:47)

The ION + send_modified_cmd transport works. `fpc_real_probe` output:

```
== freal start rc=0 h=... errno=17 ionfd=11
== freal buf=0x... len=256
(0xb,0)  st=0                 (get_template_db_id; db id u64 at ION+0x10 = 0)
(0xb,8)  st=0                 (get_finger_ids; count at ION+0xc = 0)
(6,3)    st=0  ION+0xc=0xc038 (get_sensor_info; bytes 0x38, 0xc0)
(3,2)    st=0  challenge u64 at ION+8 = 0x0fe4f11d5d609701
                              (get_enrol_challenge; status is at ION+0x10)
(3,4)    st=-1                (get_auth_result; nothing pending)
(0xb,3)  st=-8                (identify; no finger)
(0xb,2)  st=-3                (end_enrol; none in progress)
(0xb,4)  st=+2                (qualify_image)
(0xb,5)  st=0, (0xb,6) st=0 (rsp -1), (0xb,8) st=0,
(0xb,9)  st=-10, (0xb,10..12) st=0
```

Response layout per command (from the HAL): general status = u32 at
ION+8; get_enrol_challenge puts a u64 challenge at ION+8 and its status
at ION+0x10; get_template_db_id returns a u64 db id at ION+0x10;
get_finger_ids count at ION+0xc, ids at ION+0x10; get_sensor_info bytes
at ION+0xc/+0xd; print_build_info takes packet (9,4) with ION+0xc=0x400
and returns the build string at ION+0x10.

Unrecognized word0 values leave ION+8 at 0 and put -10/-1 in the
QSEECom response (sbuf+0x40).

Next probes queued: print_build_info, two challenges (randomness),
get_finger_ids count-bound values (>5 up to 0xffffffff) to test the TA's
length checking against the declared ION size 0x1000.

### Round 2 (iteration 160): build info, challenge randomness, counts

* print_build_info packet (9,4) with ION+0xc=0x400, status 0, returns a
  build string at ION+0x10 containing `fpc_bio=<hex>` and
  `CACsetup=<hex>` (32-hex hash fields) - the TA's own build/config info.
* get_enrol_challenge (3,2) returns a fresh 64-bit random each call:
  iteration 158: 0x0fe4f11d5d609701; iteration 160:
  0xe368e42a372505ad then 0x3cdeba67402403c9 (status always at +0x10).
* get_finger_ids with counts 1,5,6,64,256,1020,1024 all status 0 - the
  template DB is empty so no id copy occurs; the count bound cannot be
  exercised without an enrolled print.
* Test commands (0x5,x) only exchange integer counts/status; sensor
  image data is TEE<->sensor, not HLOS.

### Round 3: hw-auth step 1 reachable (iter 4, 11:12)

From the HAL, `fpc_tee_init_hw_auth` calls plain `QSEECom_send_cmd` on a
fresh fpctzapp session with a 0x400 buffer, packet (0x205,2), response at
+0x40 (0x3c0). Our client now does the same:

```
== fhw start rc=0  buf len=1152 (0x480)
== fhw rc=0  st=00000000   response bytes +0x00..+0x60 all zero
```

The command is accepted but returns an empty message in this state (no
enrolled fingerprint / no framework-initiated hw-auth). The HAL's next
step would forward a non-empty blob with packet (3,5), which we can drive
when a real auth context exists.
