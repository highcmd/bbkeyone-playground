# 2026-12-02 — keymaster vendored Gatekeeper 0x1001/0x1002 reachability

Device: own KEYone BBB100-2, fresh boot with KGSL root + PathTrust off, so
`/data` binaries run as uid 0. Tool: `tools/km_probe.c` (raw keymaster TA
sender, aarch64, vendor `libQSEEComAPI`). Image: `keymaster_dev.elf`
(handler offsets below are image VAs, code at file 0x3000 -> VA 0).

## Surface

The keymaster TA carries vendored gatekeeper commands (no nonce gate):

| cmd | handler | early requirement |
|---|---|---|
| 0x1001 GK_ENROLL | 0x11068 | cmd_len >= 0x20, rsp_len >= 12 |
| 0x1002 GK_VERIFY | 0x11d34 | cmd_len >= 0x20, rsp_len >= 12 |
| 0x1003 GK_DELETE_USER | 0x123c8 | cmd_len >= 8 |
| 0x1004 GK_DELETE_ALL | 0x12448 | cmd_len >= 4 |

0x1003/0x1004 were not sent (destructive to gatekeeper user state).

## Request layout (ENROLL, verified)

The handler validates a descriptor table of `{u32 offset, u32 length}`
pairs starting at +8:

- pair 1: +8 / +0xc
- pair 2: +0x10 / +0x14
- pair 3: +0x18 / +0x1c
- (further pairs continue)

Rules recovered from 0x110ca-0x113ca:

- cmd_len >= 0x20; the first offset must be >= 0x20 (`cmp @+8, #31`).
- each pair's offset must be >= the previous pair's end;
- every end must stay within cmd_len (`@end <= cmd_len`);
- pair fields must be nonzero where checked.

Observed field roles for ENROLL:

- `@+0xc` must equal **0x3a** (58) — the gatekeeper password-handle size.
  `@+8` is its offset.
- `@+0x10` is the offset of a 32-byte blob passed to a crypto/service call
  (`0x16888(type=4, ptr@+0x10, handle, 32)`), `@+0x14` its length.
- `@+0x18`/`@+0x1c` a third descriptor (challenge/next blob).
- `@+4` is a user id used later; `@+0x0` is the command id.
- rsp_len must exceed 0x45 for the output copy stage.

ENROLL calls `0x144a0(0x5a)` to obtain a service/key handle. It returned
non-NULL in our tests, so the handler continues to the crypto and
password-handle validation.

## VERIFY layout (verified)

0x11d34 requires **all** of `@+0x10`, `@+0x14`, `@+0x18`, `@+0x1c` to be
nonzero (missing values -> -21). A consistent layout that reaches the
service:

```
@+8=0x20, @+0xc=0x10            (descriptor 1)
@+0x10=0x20, @+0x14=0x3a        (password handle, 0x3a bytes)
@+0x18=0x60, @+0x1c=0x20        (challenge, 32 bytes)
cmd_len=0x100, rsp_len=0x100
```

## Response semantics

The handler writes `rsp[0] = result` where `result` is the gatekeeper
service's retry timeout when positive, otherwise the status code
(`0x1132a-0x11354`: `if ([sp+20] <= 0) result = status`). Observed:

- **0x7530** (30000 ms) and other descending positives (0x3720, 0x2f5, …)
  — gatekeeper **retry timeout / throttling**, decreasing in real time;
- **-21** (0xffffffeb, EINVAL) — length/missing-field rejection;
- **-29** (0xffffffe3) — descriptor offset/length bounds failure;
- **-30** (0xffffffe2, `KM_ERROR_INSUFFICIENT_BUFFER_SPACE`) — service or
  output-buffer rejection after the descriptor stage (also seen when the
  password-handle content/version is not valid).

Repeating identical requests did not reproduce identical statuses
(0x3720 -> 0x3714 -> ...), and a VERIFY with the correct layout returned
0x7530 (30 s). This is gatekeeper's stateful anti-bruteforce throttle, not
a parser result.

## Conclusion

The vendored gatekeeper handlers are reachable and their **descriptor
table** is fully mapped, but the deep parser is gated by:

1. a service/key handle (0x5a) and a crypto call over the 32-byte blob;
2. a valid gatekeeper **password handle** (0x3a bytes) and matching
   challenge — i.e. a real enrollment credential;
3. stateful retry throttling (30 s) that failed attempts feed.

Without a genuine enrolled credential (lock-screen PIN/pattern), blind
fuzzing only consumes the throttle and never reaches the deep parsing
logic. This surface is therefore not productive on this device without
first creating a real gatekeeper credential (which is a UI/framework
operation). No memory-safety signal was observed; all failures were clean
status returns.

## Tooling

- `tools/km_probe.c` — request file / case-file sender for the keymaster
  TA (`start_app("keymaster", 0xA000)`, `QSEECom_send_cmd`).
- Case file format: `u32 req_len, u32 rsp_len, request bytes` (padded to 4).
- Run as root on a boot with PathTrust off:
  `env LD_LIBRARY_PATH=/vendor/lib64:/system/lib64 /data/local/tmp/km_probe --cases ...`

Risks: ENROLL with crafted handles can touch gatekeeper user state and
feeds the retry throttle; do not run it in a loop on a device whose lock
credential matters. 0x1003/0x1004 delete users and were not sent.
