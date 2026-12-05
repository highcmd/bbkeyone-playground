# Alipay/IFAA TA — triage (2026-12-04)

`alipay` is loadable from a root client (QSEECom start_app rc=0).
Image `alipay.mbn` (ELF32 ARM, no sections):
- code PT_LOAD: file 0x3000, VA 0, size 0x16F0E (= b02-equivalent);
- data PT_LOAD: file 0x19F10, VA 0x17000, size 0x7664;
- small RW/R segments at VA 0x2F000+.

Code is mixed ARM/Thumb; use llvm-objdump with `--triple=thumbv7`
(ARM for a few stubs). String refs are the PIC idiom
`ldr rX,[pc,#imm]; add rX,pc` (literal = offset from the add PC).

## Dispatcher

`IFAA_TaInvokeCmd` = **0x98c** (Thumb), frame 0x54. Parses the request
at r0 (r9):

- u32 LE command at offset 0 (bytes 0..3, little-endian);
- accepted commands are **3..9** (`subs r3,cmd,#3; cmp #6; bhi reject`),
  dispatch `tbb [pc,r3]` at 0xa0e, table bytes at 0xa12:
  cmd3→0xa1a, cmd4→0xa9a, cmd5→0xad6, cmd6→0xb0e, cmd7→0xb8c,
  cmd8→0xbae, cmd9→0xbe2.
- cmd3 branch: logs `"enter IFAA_TaInvokeCmd"`, then reads a u32 LE
  **sub-command at offset 4**, rejects >7, logs `"no ali payload len=%d"`,
  and continues into the per-subcommand handlers.
- cmd4 logs `"Not support cmd=%d"` (default/reject path).
- cmd6 branch logs `"init key ret=%d"`; cmd9 logs
  `"qsee_get_secure_state ret=%d"`.
- Log/format strings live at 0x14940..0x14b40; IFAA function-name
  strings (IFAA_GetProtocolVersion, IFAA_CheckCert,
  IFAA_AuthenticatorVerifyDigest, ...) start at 0x15a71. A table of
  32-bit code offsets/pointers sits at 0x80c0..0x80dc, followed by a
  logging helper at 0x80e0 (logs `[IFAA][%s][%s][%d]` + function name).

## Next

1. Resolve the cmd3 sub-command dispatch (0..7) and map each to the
   IFAA function strings/handlers. Expect GetDeviceId,
   GetProtocolVersion, CheckCert, AuthenticatorVerifyDigest, HmacSha1,
   file get/put/delete.
2. Pick a safe liveness oracle (GetProtocolVersion / GetDeviceId) and
   verify it returns data without touching keys/files.
3. Then length/offset-field fuzz on VerifyDigest/CheckCert/Hmac
   (biggest parsers) with the oracle gating every step.
4. Do not send command 4 sweeps blindly; the per-cmd length field and
   the "no ali payload len" check gate the deep parsers.

Harness: qsee_client currently lacks an alipay transport mode; add
`--ifaa` with (cmd,subcmd,payload) and a plain QSEECom send (alipay
uses the normal send_cmd ABI; start_app buffer 0x1000 worked).

## First contact (2026-12-04 01:36, pid 9751, root window)

`--ifaa` start_app("alipay",0x1000) ok, then plain
`QSEECom_send_cmd(h, {u32 cmd, u32 sub, zeros}, 0x20, rb, 0x1000)`:

```
cmd=3 sub=0 rc=0 alarm=0  all rb words 0
cmd=9 sub=0 rc=0 alarm=0  all rb words 0
cmd=5 sub=0 rc=0 alarm=0  all rb words 0
```

No crash, no alarm. The zero words are expected at rb[0..0x1f]: the cmd3
branch writes a status `-1` at `rsp + req_len` (`str r3,[r4,r5]` with
r5 = request length) — at 0x20, outside the words logged. The enhanced
probe (commit 23618c0) dumps rb[0..0x5f] and sweeps cmd 3..9 with
sub 0..7 (cmd3/5), then cmd6/7/8/9 sub 0, req_len 0x40.

Wanted: the per-command status word at rb+req_len and any nonzero
payload, to confirm the request layout before touching the parsers.

## Sweep result: cmd8 is a working oracle (2026-12-04 01:45, pid 9878)

Request = `{u32 cmd, u32 sub, zeros}`, req_len 0x40, rsp 0x1000.
The shared buffer is both request and response; the TA writes a return
code at `rsp + req_len` (0x40) and response data at `rsp+0`.

| cmd | sub | rc | status @0x40 | response |
|---|---|---|---|---|
| 3 | 0..7 | 0 | ffffffff (-1) | zeros |
| 5 | 0..7 | 0 | fffffffe (-2) | zeros |
| 6 | 0 | 0 | fffffffe (-2) | zeros |
| 7 | 0 | 0 | ffffffff (-1) | zeros |
| 8 | 0 | 0 | 00000000 | `{0, 12, 0x58, 0, 0x33f6be4c}` |
| 9 | 0 | 0 | 00000000 | zeros |

cmd8 branch (0xbae) calls 0x197c; on success 0xc98 builds:
`rsp+4=0x0c (len)`, bytes at rsp+5..7=0, `rsp+8=u32@0x16ffe (0x58)`,
`rsp+12=u32@0x17000 (0)`, `rsp+16=0xcc0() (0x33f6be4c, fresh per call)`.
`0x16ffe` is the boundary of the code/data segments — a version/info
struct `{version=0x58, field=0}`. This is the safe liveness oracle.

The other commands return -1/-2 with a zero payload: their request
layout needs more fields (likely an input length/pointer or a
protocol header at offset 8), which the static branch code at
0xbf6/0xc78/0xcc8 parses next.

## CORRECTION: offset 4 is the total request length (2026-12-04 02:04)

The parser at 0xd64 reads `u32@+4` as `total_len`, computes
`payload_len = total_len - 8`, and calls the TLV deserializer with
`payload = req+8`. The earlier "sub ≤ 7" checks were a minimum-length
check (`total_len > 7`), which is why `{cmd,0}` returned -1/-2.
Request layout:
```
+0  u32 cmd
+4  u32 total_len (>= 8)
+8  TLV payload, total_len-8 bytes
```
The corrected `--ifaa` probe sends cmd 3..9 with total_len 8 and 12
(4-byte zero payload) and dumps rb[0..0x5f]; status is at rb+req_len
(0x40 with req_len=0x40). cmd8 remains the known-good oracle.

## Corrected sweep (2026-12-04 02:49, pid 9829)

`{u32 cmd, u32 total_len, payload}` with total_len 8 and 12:

| cmd | len=8 | len=12 |
|---|---|---|
| 3 | `@4=0x0ffc`, `@0x40=0x7a000003` | `@4=8`, `@0x40/0x44=0x7a000004` |
| 4 | @0x40=ffffffff | same |
| 5 | `@4=0x3c`, then `@0x44="WMCL"`, `@0x48=0x58`, `@0x50..` 16 random bytes (fresh per call) | same |
| 6 | @0x40=fffffffe | same |
| 7 | @0x40=ffffffff | same |
| 8 | `@4=0x0c`, `@8=0x58`, `@0x10=nonce` (oracle) | same |
| 9 | all zero (status 0) | same |

Interpretation:
- cmd5 returns a challenge/nonce-like structure: magic `WMCL`, version
  0x58, 16 fresh random bytes (two calls differ). Likely the
  "get challenge/auth data" query.
- cmd8 is the version/info oracle (12-byte response, version 0x58,
  fresh 32-bit nonce).
- cmd3 returns a size/capability word (0x0ffc = 4092) and a marker
  `0x7a000003/4`; the marker changes with the declared length.
- cmd6/cmd7 still return -2/-1 even with total_len 8/12: they require a
  valid TLV payload (the schema-driven deserializer at 0x7bc, schema
  maker 0x4448, tags 0..3; schema tables in .data).
- cmd9 is a silent status query.

Next: decode the three schema descriptors used by 0x7bc/0x4448 (the
stack descriptor at 0xd64 references schema pointers and tags) to
synthesize a minimal valid TLV for cmd6/cmd7, then fuzz the parsers.

## Oracle-guided payload fuzz: 240/240 survive (2026-12-04 10:15, pid 9470)

`--ifaa-fuzz`: cmds 3..7 cycling, total_len in {8,9,12,16,0x20,0x40,
0x80,0x100}, four payload patterns (zeros, 0xff, tag/len guess,
LCG-random); a cmd8 oracle after every trial (480 TA ops in one
window). Result: **no crash, no alarm, no oracle failure**; the root
window survived the whole run.

Deterministic observations:
- cmd3: status marker `0x7a000003` (len 8) / `0x7a000004` (len 16);
  response word @4 = rsp_len-4 (0x3fc with rsp_len 0x400).
- cmd5: @4 response length grows with the input total (12->0x3c,
  64->0x6c); body magic `WMCL` + version 0x58 + 16 fresh random bytes.
- cmd4/cmd6/cmd7 remain -1/-2 for every malformed payload.
- cmd9: success, empty.

Interpretation: the outer length gate and the serializer reject all
random payloads; the deep parsers need a valid schema encoding. The
deserializer (0x7bc) reads four fields with tags 0,2,1,3; fields 2 and
3 are 4-byte integers, fields 0/1 are structured. Next: determine the
wire encoding (tag byte/word + length) and send a minimal valid
structure, then fuzz within the schema.

## Payload wire format decoded (2026-12-04)

The real payload parser is **0x722c** (called by cmd3/5/6/7 via the
0xbf6 path with `(req+8, total_len-8)`). The length helper **0x950C**
is a plain little-endian u32 reader (ldrb x4 + orr). Layout:

```
payload+0          u32 unknown (skipped by this parser)
payload+4          u32 L1
payload+8          buf1[L1]
payload+8+L1       u32 L2
payload+12+L1      buf2[L2]
payload+12+L1+L2   u32 TYPE          (1..8 dispatch via tbh; >15/63/
                                       127/255 have special paths)
payload+16+L1+L2   type-specific data
```

So a minimal structured payload is 16 bytes: `{0, 0, 0, TYPE}` with
request total_len = 24. With zeros the parser always fell into the
type-0 default, which is why the 240-trial random fuzz never reached
the handlers. The TYPE 1..8 dispatch is the IFAA operation selector
(two buffers + type: likely handle/challenge + operation).

Next: implement `--ifaa-tlv` sending cmd 3/5/6/7 with
`{0,0,0,T}` for T=1..8 (and a few L1/L2 variants), sbuf_len 0x100,
status at rb+0x100, cmd8 oracle after each. This should open the real
IFAA parsers.

Addendum: in the 0xbf6 cmd3/5/6/7 path the parser is called as
`0x722c(payload=req+8, len=total_len-8, ctx_ptr, &out_status)`; the
returned out_status is written little-endian into the response.
payload+0 is not validated by this path (the type handler may use it).

## TYPE dispatch targets (tbh @0x7312, table @0x7316)

```
T=1 -> 0x7326      T=2 -> 0x740c      T=3/5/6/7 -> 0x755c (default)
T=4 -> 0x7636      T=8 -> 0x7698
```

Handlers parse the two length-prefixed buffers further via helpers
around 0x95xx (the same u32 reader plus allocation/copy routines) and
log through the string table. They expect additional structured data
inside buf1/buf2 (the probe sends L1=L2=0, so they hit their early
length checks). Example: T2 at 0x740c reads another u32 length at the
current pointer (`bl 0x...8420`), checks `r9 >= len+4`, stores the
buffer pointer at [sp+40]/[sp+44] and calls 0x...8872 to parse it.

Next: once the running probe confirms T1..T8 statuses, extend the
payload with a small non-empty buf1 (e.g., an 8-byte all-zero buffer)
to reach the inner length checks, then fuzz the inner parsers.

## Inner buffer parser (T2 path, 0x96E8)

0x96E8 receives a `{ptr, len}` pair, allocates a ~1464-byte parse
context and calls the runtime serializer with a schema literal; it
then queries the parsed tree by property ID (`movw r1,#32771` =
0x8003 through bl 0x...5208) and processes [obj+4]. So the inner
buf1/buf2 payloads are again **runtime-serializer property trees**
(property IDs like 0x8003), not a format recoverable from the TA image.

Consequence: reaching the IFAA deep parsers requires valid serialized
property trees produced by that runtime serializer; the TA image only
contains the schema literals and the property IDs used. Dynamic
inference would need many oracle-guided guesses, and the payoff is
still a TA code-exec, not directly RPMB.

## Structured probe result: cmd3/T=1 transport failure (2026-12-04 17:33)

Session `--ifaa-tlv` (pid 9807) with request
`{cmd=3, total_len=24, skip=0, L1=0, L2=0, TYPE=T}`, sbuf_len 0x100,
rsp 0x1000. The very first send:

```
== ifaatlv cmd=3 T=1 rc=-1 alarm=0 st=00000000 w= all zero
```

QSEECom_send_cmd returned -1 (transport-level), the probe stopped
(rc<0). Earlier zero-payload requests on the same transport with
total_len 8/12 returned rc=0, so this is specific to the structured
payload / T=1 path. Interpretation(s): the T=1 handler faulted and the
TEE returned an error (candidate TA DoS/crash), or the request shape
hit a kernel/QSEECom rejection. The probe exited before the cmd8
oracle, so TA liveness after the failure is unknown.

Next session (classifier): same request, then (a) fresh start_app +
cmd8 oracle in the same window; (b) repeat with sbuf_len 0x40/0x18;
(c) T=2..8; (d) minimal T=1 variants. Determine whether the TA is dead
(crash primitive) and which field triggers it.

## Crash classifier result (2026-12-04 17:43, pid 9662)

```
start alipay rc=0
send T1/100  rc=-1     oracle-after rc=-1
send T1/40   rc=0 w4=0x38   oracle rc=-1
send T1/18   rc=0 w4=0x38   oracle rc=-1
send T2/100  rc=-1     oracle rc=-1
send T3/100  rc=-1     ...
send T4/100  rc=-1
send T8/100  rc=-1
send ctrl total=8 sl=0x100 rc=-1
```

Key observations:
- Every send with sbuf_len 0x100 after the first T1/100 returns -1,
  including the cmd8 oracle that had worked in the 240-trial fuzz
  (which used sl=0x100). Sends with sl 0x40/0x18 still return rc=0
  with a 0x38 response word.
- So the first structured T=1 request with a 0x100-long buffer appears
  to break the client/TA state; the failure is length-dependent and
  persists for 0x100 sends. This is a candidate TA fault (or a kernel
  QSEECom length/state rejection), not yet a proven memory bug.
- Cannot distinguish TA death vs per-handle state from this run.

Refined classifier (next session):
1. start; cmd8 oracle with sl=0x100 first (control),
2. T1 with sl=0x40, oracle 0x100 (does T1/40 alone break it?),
3. T1 with sl=0x100, oracle 0x100,
4. fresh start_app + oracle (per-client vs global),
5. same T=1 at sl=0x40 again, and a total=8 control at sl=0x40.

Clarification: the 240-trial fuzz did use sbuf_len=0x100 for every
trial (`sl = total < 0x100 ? 0x100 : total` in the source) and all
returned rc=0. Therefore the classifier's `T1/0x100 -> -1` is not a
plain length rejection by QSEECom; it is content-driven (TYPE=1 with
the 0x100 request). The 0xbf6 path derives the parser's context
pointer as `r5 + r4 + 4` (r5 = cmd_len), so the 0x40 vs 0x100
difference changes that pointer - consistent with a TA fault caused by
a length-derived pointer, possibly an OOB write. The refined
classifier's baseline cmd8/0x100 will confirm that 0x100 works before
any structured request.

## Parser output object at rsp+cmd_len+4 (epilogue 0x7584)

The parser epilogue treats r5 (= rsp_ptr + cmd_len + 4, built at 0xbf6)
as an output object:

```
r2 = [sp+60]              ; current output length
r0 = [r4]                 ; capacity (caller's rsp_len-derived field)
r3 = r2 + 8
if (r3 > r0) -> log "buffer" error
[r4]  = r3                ; grow the length
append_u32(r5, r10)       ; r10 = 0x7A000004/0x7A000005 status tag
append_len(r5+4, r2)
copy/free at r5+8 ...
```

This matches the 0x7a00000X markers seen in cmd3 responses and confirms
that the response object is placed *after the request* at
rsp+cmd_len+4. The capacity check uses [r4], not the absolute shared
buffer end, so an unusual cmd_len/capacity combination may write past
the intended region - the likely cause of the T1/0x100 transport
failure (candidate TA fault). The refined classifier (running) will
show whether cmd8/0x100 works at baseline and whether a fresh handle
recovers.

## IMPORTANT correction: the T1/0x100 rc=-1 is likely a harness artifact

Kernel `qseecom.c` `__validate_send_cmd_inputs` rejects a send when
`cmd_req_len + resp_len > client.sb_length` (EINVAL; qseecom.c:2796/3004),
and `sb_length` is the start_app size (0x1000). Our classifier used
`rb[0x1000]` as the response buffer: for sl=0x100 the sum is 0x1100 >
sb_length -> -EINVAL, while the 240-trial fuzz used `rb[0x400]`
(sum 0x500) and passed. The observed boundary (T1/0x40 with rb 0x1000
-> rc=0; T1/0x100 -> -1) fits a sb_length around 0x1040-0x10FF, i.e.
the kernel length check, NOT a TA fault.

So the "length-derived pointer OOB / TA crash" hypothesis is probably
an artifact of the oversized response buffer. The parser-output
analysis (object at rsp+cmd_len+4) is still valid, but no fault has
been demonstrated.

Fix for the next classifier run: use rb <= 0x400 (as the fuzz did),
and log the handle's sb_length word ([h+8]) at start. Then re-test
T=1 at sl=0x40 and sl=0x100 with valid sums.

## Fixed classifier run (2026-12-04 18:20, pid 9640) - artifact confirmed

Handle `sb_len = 4224 (0x1080)`, exactly explains the earlier boundary:
sl=0x40 + rb=0x1000 = 0x1040 passes; sl=0x100 + 0x1000 = 0x1100 is
rejected by the kernel length check.

With rb=0x400 (valid sums):

```
baseline cmd8/0x100           rc=0 good=1 (w4=0x0c w8=0x58)
T1/0x40  (total 24)           rc=0 w4=0x38   oracle good
T1/0x100 (total 24)           rc=0 w4=0x38   oracle good
fresh handle                  rc=0 good=1
T1/sl14  (total 24 > sl)      rc=0 w4=0x08   oracle good
T1/sl10  (total 24 > sl)      rc=0 w4=0x08   oracle good
ctrl total=8                  rc=0 st=0x7a000003 w4=0x3fc
```

Conclusions:
- No TA fault: the earlier -1 was purely the kernel's
  cmd_req_len+resp_len check. The structured payload `{0,0,0,T}` is
  accepted and the parser runs (w4=0x38).
- When sbuf_len < declared total_len the TA reads the TYPE field
  beyond the copied bytes and takes the other path (w4=0x08) - a
  behavioural length-trust observation, no crash.
- The parser writes its output object at rsp+cmd_len+4, which our
  logging did not dump (only rb+0/4/8). Next probe: dump
  rb+cmd_len+4..+0x40 for T=1..8 and both lengths to read the 0x7A
  status/tag and payload.

## Status tag observations

The parser epilogue appends `r10` as the first word of the output
object: 0x7A000004 on the normal path and 0x7A000005 on the
capacity-error path (r10 built as `movw #4/#5; movt #0x7A00` at
0x757c/0x75b6). The dispatcher's own control marker was
0x7A000003 (rb+sl with total=8). So the 0x7A0000XX tags are
TA-internal status/marker words (low byte 3/4/5), written either at
rb+sl (dispatcher) or at rb+sl+4 (parser output object). The
--ifaa-resp dump will show which tag/payload each TYPE produces.

## BREAKTHROUGH: response objects dumped (2026-12-04 18:33, pid 9946)

With rb=0x400 and the output object read at rb+sl+4:

```
T=0  obj = 7a000004
T=1  obj = 00000000 00000030 00020001 00040003
           93ce342c 833bf21d 5af4038c 647f2abf
           a3cca237 7e1306d3 ff099ed5 f61df125
T=2  obj = 7a000003
T=3  obj = 7a000004
T=4  obj = 7a000003
T=5  obj = 7a000004
T=6  obj = 7a000004
T=7  obj = 7a000004
T=8  obj = 7a000003
```

- T=1 is the only type producing a data object: a 0x30-byte structure
  with header words 0x00000000, 0x00000030 (length), 0x00020001,
  0x00040003 and **32 bytes of data**. The 32 bytes are identical for
  sl=0x40 and sl=0x100 in this session -> deterministic, not a fresh
  nonce (could be a hash/key id derived from the (empty) inputs and
  TA state).
- The 0x00020001/0x00040003 words look like serializer type/length
  tags for the inner runtime serializer.
- The object placement (rb+sl+4) and the 0x7A status tags match the
  static epilogue analysis.

Next: send T=1 with non-empty buf1 (L1=8, bytes 'A') and nonzero
skip/L2 to see whether the 32-byte value depends on the inputs (a
MAC/hash oracle), and whether malformed lengths near the bounds change
the response. This is the first reachable IFAA data path with an
input-dependent output.

## T=1 input-independence (2026-12-04 18:46, pid 9784)

```
base      L1=0    -> obj 00000000 00000030 00020001 00040003 + 32B 93ce342c...f61df125
A8        L1=8 'A'-> identical 32 bytes
B8        L1=8 'B'-> identical
buf2A8    L2=8 'A'-> identical
skip      0x11223344 -> identical
C100  L1=0x100 -> object shifted: zeros then 0x30 at ~sl+48
D2f0  L1=0x2f0 -> zeros in the 12-word window
E2f4  L1=0x2f4 -> zeros in the 12-word window
```

- The 32-byte value is independent of buf1/buf2/skip and identical
  across sessions and reboots (same value in pid 9946 and pid 9784) ->
  it is a fixed TA/device value (likely GetDeviceId or a key/hash
  identifier), not a MAC of the input.
- For large L1 the output object is placed later than rb+sl+4 (the
  0x30 length word appears near sl+48 in the C100 case), i.e. the
  output position depends on the declared/actual input length. A wider
  dump (24-32 words) at several offsets is needed to locate it.
- No crash; oracle alive after every case.

Next: dump a wide window (rb+sl-0x20 .. rb+sl+0x100) for C100/D2f0 to
locate the object and read its tag/payload; also try cmd5/6/7 with
T=1 (the same parser may route to other IFAA operations).

The 32-byte T=1 value (93ce342c...f61df125) is not present in the
alipay TA image (neither order), so it is computed at runtime from
device/TEE state (fuses/keys) - consistent with a device identifier
(GetDeviceId-style) rather than a static test key. It is stable across
reboots and returned to any HLOS client that can start the TA (our root
client), i.e. an unauthenticated device-bound value exposure; not yet
shown to be exploitable.

The response header words 0x00020001/0x00040003 come from a static
data blob at VA ~0x18114 (file 0x1b024): a u16 sequence
0,1,2,3,4,... interpreted as little-endian u32 pairs (1,2) and (3,4),
i.e. a version/type descriptor template. The 32-byte payload itself is
runtime-derived (not in the image), consistent with a device-bound
identifier produced by a TEE service call inside the T1 handler.

## Wide-window results: object offset grows with cmd_len (OOB candidate)

```
c3base   sl=0x40  total=0x18 -> obj header/0x30 at 0x48 (obj at sl+4)
c3C100   sl=0x118 total=0x118-> 0x30 at 0x148 (obj at sl+0x2c)
c3D2f0   sl=0x308 total=0x308-> 0x30 at 0x348 (obj at sl+0x3c)
c5base   cmd5 T=1 -> WMCL + 0x58 + 16-byte value (own response, ignores parser)
c6base   st=fffffffe (-2)
c7base   st=ffffffff (-1)
```

The parser writes its output object at an offset that grows with
cmd_len (rsp+cmd_len+4); the capacity check in the epilogue bounds
only the object *length* (rsp_len-4), not the placement. With
sb_len=0x1080 and the kernel rule cmd_len+resp_len<=sb_len, a large
cmd_len and a small resp_len place the object past the end of the
shared buffer:

cmd_len=0x1078, resp_len=8 -> object at base+0x107C..0x10AC
(up to ~0x2c bytes beyond the 0x1080 buffer end).

This is a candidate OOB write in TEE memory (object content: status,
length, static tags, 32-byte device value). Next probe: vary cmd_len
(0x400..0x1078) with rbuf_len=8 and watch for a TA fault/oracle loss.

Ambiguity for the boundary test: in all wide-window cases total_len ==
sbuf_len (C100: 0x118/0x118, D2f0: 0x308/0x308), so the observed
placement (~total+0x2c) does NOT distinguish whether the parser uses
the declared total_len (safe: object at 0x44 for a small total) or the
copied cmd_len/sbuf_len (OOB: object at base+0x107C). The running
--ifaa-bound probe (total=24, sl up to 0x1078, rsp_len=8) resolves it:
a TA fault/oracle loss at large sl means the placement follows sl and
is an OOB write; surviving all cases means it follows total_len.

## Boundary probe result (2026-12-04 19:46, pid 9722)

```
sl=0x40  rsp_len=8 -> rc=0 r0=0 r1=0x38
sl=0x400 rsp_len=8 -> rc=0 r0=0 r1=0x38
sl=0x800 rsp_len=8 -> rc=-1 (probe stopped; no oracle run)
```

Observations:
- With rsp_len=8 the copied response starts with {0, 0x38}, i.e. the
  TA/lib exposes a header at base+0 (or the lib copies from a different
  offset); 0x38 may be the response object length for this case.
- sl=0x800 fails at the transport/TA level despite
  cmd_len+resp_len=0x808 <= sb_len 0x1080, so it is NOT the kernel sum
  check. Candidates: a TA-internal cmd_len limit/capacity reject or a
  fault. The probe exited before the oracle, so liveness is unknown.
- The earlier placement model (object at base+total+0x2c) and this
  base+0 header observation need reconciliation.

Next classifier (--ifaa-bound2): continue after rc<0, run the cmd8
oracle after every send, sweep sl = 0x400..0x1080 step 0x100 with
rsp_len 8 and 0x40, and log the first 0x40 response bytes at rsp_len
0x40 to locate the header/object for large sl.

## *** TA CRASH at cmd_len=0x800 (2026-12-04 20:11, pid 9599) ***

--ifaa-bound2, cmd3 T=1, total_len=24, rsp_len=8:

```
sl=0x400 rc=0 r={0,0x38,...}
sl=0x500 rc=0 r={0,0x38,...}
sl=0x600 rc=0 r={0,0x38,...}
sl=0x700 rc=0 r={0,0x38,...}
sl=0x800 rc=-1 r=zeros  -> cmd8 ORACLE FAILED (TA unresponsive)
```

- The probe continued after rc<0 by design; the oracle after the
  0x800 send returned good=0, i.e. the TA stopped answering.
- Boundary is the request length: 0x700 works, 0x800 kills the TA.
  kernel checks pass for both (cmd+resp <= 0x1080). There was no alarm
  (the send returned normally with -1); the TA simply died.
- This is a reproducible length-triggered TA crash (DoS at minimum;
  candidate memory-safety bug: the output object placement is
  rsp+cmd_len+4 and the capacity check only bounds the object length,
  so at cmd_len near 0x800 some internal buffer/limit is crossed).

Next classifier (--ifaa-crash2): on the same boot, after sl=0x800
crash try a fresh start_app + oracle (global TA death vs instance);
narrow sl = 0x7f0/0x7f8/0x7fc/0x800/0x804/0x808; vary rsp_len
(8/0x40/0x400) to see the interaction; record whether other TAs
(blackber/keymaster) remain alive.

## 0x800 is a TA-internal limit constant

Static search around the dispatcher (0x900-0xc60) finds the immediate
2048 (0x800):
- cmd5 branch 0xada: `mov.w r10,#2048` (limit stored at [sp+44]);
- cmd6 branch 0xb0e: same;
- 0xc52: `cmp.w r2,#2048; ble ...` (length check).

So 0x800 is the TA's max-message/buffer size. The cmd3 path used by our
crash probe does not show an explicit 0x800 compare there, but the
crash exactly at cmd_len=0x800 matches an off-by-one/header-overflow
pattern: a request of exactly 0x800 bytes (possibly plus an internal
header) crossing a 0x800-byte buffer/limit. This is the leading
memory-safety hypothesis for the crash; the running --ifaa-crash2
classifier will show whether the TA reloads and whether rsp_len
changes the trigger.

## Crash classification 2 (2026-12-04 20:20, pid 9638)

```
start alipay rc=0
case0 sl=0x800 rl=8 -> rc=-1, oracle FAIL -> CRASH=1
case1..7: start_app rc=0 each, but every pre-oracle FAILs
keymaster start=0 rc=0 w0=0 (TEE alive)
```

- The 0x800 crash is persistent for the boot: after it, fresh
  start_app of alipay returns rc=0 but the TA never answers commands
  again (broken instance/reload state). Other TAs (keymaster) and the
  TEE itself remain healthy.
- So it is a robust per-boot TA DoS, not a TEE-wide crash. The
  boundary is between 0x700 (survives) and 0x800 (dies).
- The classifier design poisoned later cases (case0 crashed first);
  future runs must test ascending and stop at the first crash.

Next: --ifaa-bisect (ascending sl 0x700..0x800, rl=8, same handle,
stop on oracle failure) to find the exact threshold; then a separate
boot with rl=0x40/0x400. If the threshold is an off-by-one at a 0x800
buffer, the crash is a strong memory-safety candidate.

Buffer sizing context (kernel qseecom.c): start_app sets
client.sb_length = the ioctl size and ion_alloc(size, 4096). Our lib
reports [h+8]=0x1080 for start_app(0x1000), i.e. the lib adds 0x80
(header allowance) to the requested size. ION rounds the allocation to
a page (likely 0x2000), while the logical sb_length stays 0x1080. So an
OOB write just past 0x1080 may remain inside the ION pages (no TEE
fault) - relevant when interpreting any 0x800-boundary crash that is
NOT simply the logical buffer end (0x800 is a TA-internal
MAX_MSG_SIZE, distinct from sb_length 0x1080).

## Fine threshold: crash between 0x7c0 and 0x7e0 (2026-12-04 21:47)

--ifaa-bisect (ascending, rsp_len=8), pid 9834:

```
sl=0x700 rc=0 alive=1
sl=0x780 rc=0 alive=1
sl=0x7c0 rc=0 alive=1
sl=0x7e0 rc=-1 alive=0  -> CRASH (previous ok)
```

The threshold lies in (0x7c0, 0x7e0]. Combined with the placement
model (output object at base+cmd_len+4, object length ~0x30-0x34), the
crash begins when cmd_len+0x34 exceeds 0x800, i.e. at cmd_len > 0x7cc
(0x7cc = 0x800-0x34). 0x800 is the TA-internal MAX_MSG_SIZE. This
strongly suggests an unchecked output write past a 2048-byte internal
buffer - a memory-safety boundary bug.

Next: fine bisect 0x7c0..0x7e0 (0x7c8/0x7ca/0x7cb/0x7cc/0x7cd/0x7ce/
0x7d0) to confirm the exact first failing length; then repeat with
rsp_len=0x40 (capacity 0x3c >= object) via /data/local/tmp/ifaa_rl to
see whether the same 0x7cc boundary applies.

Fine-bisect model detail: the T=1 output object is 0x30 bytes
(tag4+len4+tagpair8+32 data), but the wide window showed an extra
8-byte element after it (2b581bb1 eb05516f). If the write extent is
0x30, the first overflow is at cmd_len=0x7cd (0x7cc+4+0x30=0x800);
if it is 0x38, the first overflow is at 0x7c5 (0x7c4+4+0x38=0x800,
so 0x7c8 crashes). The fine list contains 0x7c8 and 0x7cc/0x7cd, so
the first crash position resolves the write extent.

## CONFIRMED: first crash at cmd_len=0x7c8 (2026-12-04 22:29, pid 9327)

```
sl=0x7c0 rl=8 rc=0 alive=1
sl=0x7c8 rl=8 rc=-1 alive=0  -> CRASH
```

Threshold model confirmed: the response object is 0x38 bytes and is
written at base+cmd_len+4 into a TA-internal **0x800-byte buffer**
without a bound check. 0x7c4+4+0x38 = 0x800 exactly; 0x7c5 is the
first overflowing byte, so 0x7c8 (first tested above 0x7c4) crashes.
The write extent is at least 0x38 (not 0x30 - the extra 8-byte element
counts).

This is a reproducible attacker-length-driven out-of-bounds write in a
TEE TA (DoS confirmed; potential memory-corruption primitive). The
kernel allows cmd_len up to ~0x1078 with a tiny rsp_len, i.e. the
object could be written up to ~0x2B8 bytes past the 0x800 buffer.

Next: repeat with rsp_len=0x40 via /data/local/tmp/ifaa_rl (capacity
0x3c >= object 0x38, so the normal path instead of the capacity-error
path) and test TYPE=2 to compare; then test lengths just above 0x7c4
(0x7c5/0x7c6) and whether the TA guard is a page/结构 fault vs a
controlled overflow.

Guard vs fault question: the 0x800 boundary may be a deliberate
serializer MAX_MSG_SIZE assert (TA killed by design) rather than a
hardware fault into adjacent memory. Distinguishing evidence: the TEE
log. In a root window, read `/sys/kernel/debug/tzdbg/qsee_log` after
the crash and look for an ASSERT/message-too-long line vs a
translation/abort fault. Plan: extend the crash probe to dump the tail
of that log (root) immediately after the crashing send, before the TA
is reaped.

TEE log path confirmed: drivers/firmware/qcom/tz_log.c registers the
debugfs stat name "qsee_log" (tzdbg.log file provider); the canonical
path is /sys/kernel/debug/tzdbg/qsee_log. The probe reads it immediately
after the crashing send and logs size + a printable tail; a
translation/abort entry vs an ASSERT/message-too-long line will tell
whether the 0x800 crossing is a defensive guard or a memory-safety
fault.

Note: tz_log.c uses an ION-backed diag buffer and debugfs stat files;
the qsee_log content is only useful if the TEE writes diag records on
this build. The probe logs the file size first, so a size 0 / ENOENT
result will itself be informative (log not enabled/fused).

TEE log route blocked: after the 0x7c8 crash, reading
/sys/kernel/debug/tzdbg/qsee_log hangs the reader in
_disp_log_stats -> tzdbgfs_read (msleep_interruptible loop waiting for
TZ diag state). The client stayed in S state until reboot. So the
guard-vs-fault distinction cannot be obtained from qsee_log after a TA
crash on this build. Alternative: confirm the exact boundary
(0x7c4 expected OK, 0x7c5 first overflowing byte) and infer from
behaviour; deeper memory observation is blocked by TEE memory
protection.

## Exact boundary corrected: threshold in (0x7c0, 0x7c4] (2026-12-04 23:36)

Run with rl=0x40 (the rm of the marker failed while adb was offline, so
the 0x40 marker persisted):

```
sl=0x7c0 rc=0 alive=1
sl=0x7c4 rc=-1 alive=0  -> CRASH
```

The earlier rl=8 run had 0x7c0 OK and the next tested value 0x7c8
crashing; that was list granularity, not an rsp_len dependence. So the
true first-failing cmd_len is in (0x7c0, 0x7c4]: consistent with the
output object extent being ~0x38-0x3c and the 0x800 TA buffer
(0x7c1..0x7c4 + 4 + extent cross 0x800). The crossing is
rsp_len-independent in this range.

This closes the boundary characterisation of the IFAA length-driven
OOB (DoS confirmed, TEE/keymaster healthy). Converting it to code
execution would need the guard-vs-fault answer (qsee_log hangs after
the crash) and a way to control the object content/placement beyond
the fixed response object - a major separate effort and still not an
RPMB path.

## Healthy tzlog result: qsee_log empty; log entry hangs (2026-12-05 00:47)

```
qsee_log size=0 alarm=1 errno=0        (read blocked, alarm fired; ring empty)
general  size=81 alarm=0               Version 0x80000, Magic 0x747a6461, CPUs 8
log      read hangs in _disp_log_stats (msleep_interruptible loop)
```

- The QSEE diag ring (qsee_log) is empty even in a healthy state on
  this build -> no TEE crash forensics via debugfs; guard-vs-fault
  cannot be resolved this way.
- The 'log' entry read hangs even healthy; future probes must avoid it
  (and treat qsee_log reads as alarm-terminated with size 0).
- The general entry only exposes the diag header.

Conclusion for the IFAA 0x800 fault: it remains a reproducible
length-driven TA DoS with boundary characterisation; the fault-vs-guard
nature stays unresolved (TEE memory/forensics unavailable from HLOS).

## Update 2026-12-05: string table + dispatch corrections (static)

Enumerated the IFAA string table (VA=file-0x3000, 0x14900..0x15c00):

- Log/formats: "cmd=%x, in_len=%d, rsp=%x, out_len=%d" (0x14974),
  "cmd = %d, cmdlen=%d, rsplen=%d" (0x1499c), "Not support cmd=%d",
  "no ali payload len=%d" (0x14a37), "Too long data len=%d" (0x14d27),
  "enter/exit IFAA_TaInvokeCmd" (0x14d4c/0x14d8c),
  "Invalid command ID: %d", "out_len is too short: %d, actual ...".
- Function names: IFAA_TaInvokeCmd 0x155bf, IFAA_GetFpLastIdentifiedResult
  0x157d1, IFAA_TaAddEntry 0x157f0, IFAA_TaGetEntry 0x15800,
  IFAA_Sha256 0x15833, IFAA_RsaSignDigest 0x1586b, IFAA_RsaVerifyDigest
  0x158b1, IFAA_RsaKeyGenerate 0x158f9, IFAA_HmacSha1 0x15985,
  IFAA_GetDeviceId 0x15a0c, IFAA_GetProtocolVersion 0x15a71,
  IFAA_CheckCert 0x15aaa, IFAA_AuthenticatorVerifyDigest 0x15b06,
  IFAA_WriteFile 0x15b8b. Plus biometric/QIS listener helpers
  (bio_set_auth_result, bio_get_auth_result, bio_wait_for_hlos_event,
  bio_serialize_hlos_event_data) and a TLV serializer with explicit
  boundary errors ("TLV length points outsize of buffer boundaries").

Dispatch corrections vs the earlier note:

- Main dispatch (0x98c): cmd = u32 LE at req+0; cmd in 3..9 via tbb
  [pc,r3] at 0xa0e (targets 0xa1a/0xa9a/0xad6/0xb0e/0xb8c/0xbae/0xbe2
  for cmd 3..9); other values -> "Invalid command ID".
- There is **no second tbb for sub-commands**. Each case reads the u32
  at req+4 and compares it against 7, then either rejects or feeds the
  sub-command to a handler:
  - cmd3: sub>7 -> 0xbf6; sub<=7 logs "no ali payload len=%d" and
    returns an error after zeroing rsp (the deep path at 0xbf6 parses
    length fields and calls 0x722c). So cmd3 requires the payload-length
    field; a bare {cmd=3,sub} request is expected to fail cleanly.
  - cmd5: sub>7 -> 0xc52; else log and 0xc78 (sub passed to handler).
  - cmd6: checks a global/flag byte and sub>7 -> 0xc6e; else 0xb58
    calls 0x1400 first (init-key style), then returns "init key ret".
  - cmd7: 0x368 check then handler; cmd8: 0x197c lookup; cmd9: sets a
    global (secure_state) and returns.
- The first-contact results (cmd3/sub0, cmd5/sub0, cmd9/sub0 all rc=0
  with zero response) are consistent with the length-gated paths above.

Next static work if resumed: resolve 0x722c (length/offset parser behind
cmd3 deep path) and the CheckCert/VerifyDigest/HmacSha1 parsers, mapping
each length/offset field; then a root-window dynamic pass with a liveness
oracle (GetProtocolVersion/GetDeviceId).

## Update 2026-12-05 (2): cmd3 deep parser 0x722c — length schema

Structure of 0x722c (Thumb; args: r0=buf, r1=len, r2=out?, r3=?):

- Validates buf/len/out pointers (0x7254..0x7268); logs and fails with an
  error string on NULL.
- Optional-field pass (0x726c..0x72aa): reads a u32 at buf+4 with helper
  0x950c (LE u32), computes `need = val + 4`; if `need <= len` it sets
  `r8 = val + 8`, `len -= need`, `ptr = buf + r8`; reads a second u32,
  `sl2 = val2 + 4`; if `len >= sl2` advances again. Note: `len` is only
  decremented in the `hs` branch, so a too-short buffer falls through to
  the length read with the pointer from the previous successful field —
  candidate audit point for offset/len confusion.
- Payload length read at the resulting pointer (0x72ae), logged as
  "align4 len =%d, tlen=%d"; data pointer = ptr+4.
- Length dispatch, in order:
    > 0xff -> 0x7396
    > 0x7f -> 0x7474
    > 0x3f -> 0x74b4
    > 0x0f -> 0x74f2
    else tbh [pc,r3,lsl#1] at 0x7312 (r3 = len-1, must be <= 7), table
    at 0x7316 (halfwords, target = 0x7314 + 2*entry):
      len=1 -> 0x7324
      len=2 -> 0x740a
      len=3,5,6,7 -> 0x755a (shared)
      len=4 -> 0x7634
      len=8 -> 0x7696
- Each class path then calls 0x9598 (payload parse/crypto helper) and
  logs via 0x1ea0 with the (file,line) format; errors return via the
  "align4 len"/"Too long data len" messages.

Next audit targets: 0x7324 (len 1 path), 0x740a, 0x7634, 0x7696, and the
shared 0x755a; check whether the length classes validate the *remaining*
length before 0x9598 copies/uses the payload (the pre-pass already hints
at offset arithmetic worth fuzzing with a root-window oracle).

## Update 2026-12-05 (3): cmd3 class handlers 0x7324/0x740a and helper 0x9598

- Helper **0x9598**: constructor for a 0x30-byte structure — alloc (0x956c)
  with size 0x30, stores pointer+size, calls 0x6c58(ptr,0x30,1), then
  0x7f60; returns 0x7a000003 on NULL-input and 0x7a000006 on alloc
  failure. Not a payload parser.
- 0x950c = LE u32 reader used by the length fields.
- len=1 class (0x7324): builds a small struct via 0x9598 and returns a
  status (0x7a00xxxx codes).
- len=2 class (0x740a): reads u32 `v` at r7, checks `remaining >= v+4`
  (0x741a..0x7430) before using pointer r7+4, then calls 0x96e8 with a
  {ptr,len} struct and logs. This path has a proper bounds check.
- The class handlers therefore build/validate structured objects and call
  crypto helpers; no unchecked memcpy spotted in these two. The remaining
  audit points are 0x7634 (len=4), 0x7696 (len=8), the shared 0x755a
  path, and the offset/len pre-pass at 0x726c..0x72aa (still the best
  candidate for an offset-confusion bug).
