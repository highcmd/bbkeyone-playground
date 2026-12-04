# Keymaster TA (partition build) - command map (2026-12-04)

Source: `tz-research/artifacts/device/tzresearch/keymaster.img` (ELF32
ARM, 512 KiB partition image). Segments: code PT_LOAD file 0x3000, VA 0,
size 0x2D079; data VA 0x2E000; RW VA 0x6B000/0x6C000.
Code is Thumb-2 (ARM only in a few stubs).

NOTE: this is the TA the Android keymaster HAL talks to (the one that
returns -15 for 0x203 from HLOS). The earlier P2 analysis referred to
an aboot-embedded build (gate 0x15edc, handler 0x13128); addresses here
differ.

## Dispatcher

- At 0xa96: `cmp r0,#0x200`; low commands go to the legacy ranges
  (1..4 and 0x10001..0x10005 -> 0x19628).
- 0x101..0x113: `sub r1,r0,#0x101; cmp r1,#18; tbh [pc,r1,lsl#1]`
  at 0xaa4, halfword table at 0xaa8.
- 0x200..0x207: `sub r12,r0,#0x200; cmp r12,#7; tbb [pc,r12]`
  at 0xb52, byte table at 0xb56.
- Stubs tail-call the real handlers with (req, cmd_len, rsp, rsp_len).

## Handler map (stub -> tail-call target)

```
0x101 -> 0x2b3c   0x102 -> 0x2c5c   0x103 -> 0x2db0   0x104 -> 0x2f04
0x105 -> 0x3058   0x106 -> 0x3190   0x107 -> 0x11d34  0x108 -> 0x1810
0x109 -> 0x2118   0x10a -> 0xae8(log) 0x10b -> 0x12edc 0x10c -> 0x138f8
0x10d -> 0x5a78   0x10e -> 0x5d30   0x10f -> 0x4b9c   0x110 -> 0xae8(log)
0x111 -> 0x3fd8   0x112 -> 0x34c8   0x113 -> 0x32c8
0x200 -> 0xb5e    0x201 -> 0xbb6    0x202 -> 0xbc6    0x203 -> 0xbe2
0x204 -> 0xc00    0x205 -> 0xc10    0x206 -> 0xc2e    0x207 -> 0xc4c
```

## 0x203 (device-info/RPMB write), partition build

- Stub 0xbe2: calls gate **0x77c**; if it returns 0, tail-calls the
  handler **0x12838**.
- Handler 0x12838: requires cmd_len >= 12 and rsp_len >= 12
  (`it hs/cmphs`), reads u32@req+4 and u32@req+8, builds r9 from
  req+8..11, rejects when `r9 >> 12 != 0`, then proceeds (shared
  buffer register + write path).
- Gate 0x77c: reads a global byte at [r10], calls helper functions
  (0x7b2 -> 0x16444 etc.) and inspects [r6]. It is NOT the simple
  `movw 0x258/0x7000` canary seen elsewhere; needs a dedicated audit.

## Next

1. Audit gate 0x77c: does it perform the TZ sw-fuse syscall check
   (0xFFFFFFF7) or something weaker? Trace the helper calls.
2. Audit the 0x203 handler's buffer registration and RPMB write.
3. Then the un-audited command handlers: 0x101/0x102/0x103/0x104/
   0x105/0x106/0x107/0x10b/0x111/0x112/0x113.

## First-pass audit of un-audited handlers

- 0x101 SIGN @0x2b3c: prologue zeroes a 108-byte stack frame and stores
  a canary; requires cmd_len >= 4 and rsp_len > 11, else returns -20;
  parses via the shared tag/value routine (bl 0x72990/0x45898), writes
  a 4-byte status to rsp, returns the status.
- 0x102 VERIFY @0x2c5c: identical prologue; requires cmd_len >= 12 and
  rsp_len > 11; parses two u32 fields from req+4/+8 and calls the
  shared parser 0x45596; writes a 4-byte status; no unchecked copy of
  the attacker length in this pass.
- Both use the same generated validation pattern and the shared
  tag/value parser that the P2 audit already found bounds-checked.
  Conclusion so far: the partition build matches the aboot build's
  defensive behaviour for these commands; no new write primitive.

Next: 0x103/0x104 and the 0x203 gate semantics (syscall 0xFFFFFF87),
or pivot back to a GhostLock-driven dynamic probe (km 0x109/0x10c
underflow confirmation).

## 0x103 EXPORT / 0x104 GENERATE first pass

Both handlers (0x2db0, 0x2f04) are clones of the 0x102 VERIFY
boilerplate: same 108-byte frame + canary, same
`cmd_len >= 12 && rsp_len > 11` gate returning -20, same 4-byte status
write, and the shared tag/value parser call (inner call targets differ:
0x45596 for 0x103, 0x45356 for 0x104). No unchecked attacker-length
copy in the first pass.

Pattern so far: 0x101..0x104 are generated from one template with the
same defensive checks; the partition keymaster build is consistent
with the P2 verdict for the legacy commands. The remaining novel
surface is the 0x203 gate (syscall 0xFFFFFF87) and the 0x200..0x207
handlers.

## 0x200..0x207 stub map (partition build)

```
0x200 @0xb5e : bl gate 0x77c; cmd_len >= 0x14; inline response build
0x201 @0xbb6 : NO gate -> tail-call 0x12a18
0x202 @0xbc6 : bl gate 0x77c -> 0x12658
0x203 @0xbe2 : bl gate 0x77c -> 0x12838 (device-info/RPMB write)
0x204 @0xc00 : NO gate -> 0x15684 (milestone)
0x205 @0xc10 : bl gate 0x77c -> 0x1571c (auth-token key)
0x206 @0xc2e : bl gate 0x77c -> 0x12c80
0x207 @0xc4c : inline, requires cmd_len >= 24, parses fields
```

Gate 0x77c is shared by 0x200/0x202/0x203/0x205/0x206 and wraps the
syscall wrapper 0x20788 -> TZ syscall 0xFFFFFF87 (out byte, 0, 0),
then inspects the result and [req]. It is a per-session/fuse-style
precondition, not the simple -15 stub.

Discrepancy vs the aboot-embedded build: there 0x201/0x206 were both
gated by the fuse check; here 0x201 has NO gate and goes straight to
0x12a18. Dynamic question: does HLOS keymaster 0x201 return data on
this fused unit (where 0x203 returns -15)? If yes, it is an ungated
information/state oracle.

Next (GhostLock session): HLOS probe of keymaster 0x200..0x207 with
short buffers, cmd 0x201 first, comparing rc/status and response
bytes; then 0x204 (milestone) and the gated ones. Non-destructive.

## HLOS probe of 0x200..0x206 (2026-12-04 15:46, pid 9750)

Non-destructive run in a GhostLock window, request = {cmd, zeros},
send_cmd len 0x40, rsp 0x2000:

```
0x200 rc=0  w= 00000000 00000001 00000000 00000001 0000000a ...
0x201 rc=0  w= fffffff1 ...                      (-15 at +0)
0x202 rc=0  w= 00000000 00000000 fffffff1 ...    (-15 at +8)
0x203 rc=0  w= 00000000 00000000 fffffff1 ...    (-15 at +8)
0x204 rc=0  w= all zero (status 0)
0x205 rc=0  w= all zero (auth-token-key path succeeds, empty blob)
0x206 rc=0  w= fffffff1 ...                      (-15 at +0)
```

Conclusions:
- The stub-level "0x201 is ungated here" discrepancy is NOT exploitable:
  the handler returns -15 anyway (the state/fuse check lives inside the
  handler or the called session code).
- 0x200 info, 0x204 milestone and 0x205 auth-token-key are callable
  from HLOS on the fused unit; 0x201/0x202/0x203/0x206 are denied.
- This matches the earlier P2 observations (0x203 -15, 0x204 0).
- 0x205 is the only un-gated vendor command returning success; with a
  proper request (auth_type 1/2, non-zero cmd_len) it yields the
  encapsulated auth-token key blob (relevant to the fingerprint
  hw_auth token path, not to RPMB).
