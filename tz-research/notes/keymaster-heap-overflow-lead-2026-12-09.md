# keymaster UPDATE/FINISH — heap overflow lead (2026-12-09)

Status: **lead, not yet confirmed exploitable.** Builds on
`function-0x18640-notes.md` and `keymaster-finish-dataflow-2026-12-09.md`
(both produced by the Claude CLI with minimal technical prompts; see the
safeguard note at the end).

## Mechanism (from the dataflow trace)

- BEGIN creates a handle object; the object's `+0x00` is `arg`, a context with:
  - `+0x18` = `bs`, a pointer to a bit-length struct; `L = *(u32*)(bs+4)`,
    `B = L/8` (the key size in bytes);
  - `+0x3c` = `S`, a lazily allocated accumulation buffer (capacity stored at
    `+0x40`, observed 0x200 on this path and 0x20 at a second init site
    0x9460);
  - `+0x44` = `C`, the number of bytes accumulated so far.
- **UPDATE append 0x184c4** (UPDATE handler 0x3fd8 → shim 0x18c58):
  - requires `C ≤ ~n` and `C + n ≤ B` — the bound is **B, not capacity**;
  - if `S == NULL`, allocates `zalloc(0x200)` and sets cap 0x200;
  - copies `min_unsigned(cap − C, n)` bytes to `S + C` (bounded copy
    min(cap−C, n)), but then **`C += n` — the full n, not the copied count**
    (0x185f6–0x185f8).
  - Once `C > cap`, the next append computes `cap − C` as an unsigned wrap
    (huge), so `min(huge, n) = n` and n attacker bytes are written at
    `S + C`, beyond the buffer.
- **FINISH 0x18640** (FINISH 0x34c8 → shim 0x18c0c):
  - `B > C, C != 0`: `tmp = zalloc(B)`; `memcpy(tmp, S, C)`;
    `memset(S, 0, B)`; `memcpy(S + (B−C), tmp, C)`.
  - **Capacity at +0x40 is never read.** If `B > cap`, `memset(S,0,B)` is a
    zero-fill heap overflow of size B, and the final copy writes attacker
    bytes at `S + (B−C)` (also past the buffer).
- The write content/length: for FINISH, zeros of size B plus C attacker bytes
  at a fixed offset; for UPDATE, attacker bytes of length n at offset C.

## Why this matters

If a key with `B > 0x200` can be created/imported (e.g., RSA-4096 → B=512) and
the UPDATE/FINISH path is reachable, this is a **TZ heap overflow** with
attacker-controlled length and content. A successful TZ write primitive is
the missing piece for the persistent goal (e.g., clearing the TZ feature/
milestone bitmap or reaching the RPMB storage path).

## Open questions before any phone test

1. **Supported key sizes.** GENERATE_KEY 0x108 / IMPORT_KEY 0x10b carry a
   KEY_SIZE parameter. Does the TA accept a size with B > 0x200 (RSA 3072/
   4096), or does it cap at 2048 (B=256, no overflow)? Which algorithm/auth
   mode reaches the 0x3c/0x44 accumulation object, and which reaches the
   0x20-byte init site 0x9460 (much smaller, overflow with small B)?
2. **Handle table mismatch.** The trace reports insert (0x14136) writes the
   key at slot−8/−4 while lookup (0x1425c) reads slot−0x10/−0xc; if real,
   inserted handles never match and the path is unreachable. Must be resolved
   (decode error vs real bug) — the whole lead depends on it.
3. **Reachability sequence.** BEGIN with a TA-returned blob, UPDATE with data
   to push C past cap, FINISH — does this exact sequence hit the append and
   the memset? What are the minimum request sizes (UPDATE len ≥ 0x1c,
   out_len > 0x13; FINISH len ≥ 0x1c, out_len > 0xf)?
4. **Heap layout.** What is adjacent to the 0x200 buffer (other TA objects,
   crypto contexts, function pointers)? A realistic target for the overflow.

## Update 2026-12-09 (Claude/Haiku, `keymaster-0x20-buffer-2026-12-09.md`)

- The 0x9460 site is the **AES ECB/CBC PKCS#7 update buffer** (UPDATE 0x111 on an
  AES object via vtable slot +0xc), capacity 0x20. It is **safe**: the buffered
  copy runs only when `C+len ≤ 15`, the block-fill only when `C ≤ 15`, and each
  call writes at most 16 bytes. **The "small-B overflow at 0x9460" is refuted.**
- 0x9400/0x9b58 never read `[ctx+0x18]`; the bit length chain belongs to the
  0x18640 object, whose creator/setter is still unknown. They may be different
  object types.
- Accepted key sizes (shared validator 0xfa44): **AES 128/192/256,
  EC 224/256/384/521; RSA has no enumerated set (only a low-2-bit check);
  HMAC unresolved.**
- Consequence: the 0x200 accumulation path overflows only if B (key size/8)
  can exceed 0x200 (512 B) — i.e. RSA > 4096 bits accepted by the validator —
  or if the 0x18640 object's bit length is settable to a larger value.
- RSA key-size gate: the validator's only RSA check is
  `ldrb r8,[ip,#0x68]; tst r8,#3; bne error` at 0x100be — a low-two-bits
  test, **no explicit maximum**. RSA-8192 (multiple of 4) is not rejected
  there; whether the generation/import backend or the crypto provider accepts
  it is still open. Next: trace which algorithm/purpose reaches the
  0x184c4/0x18640 accumulate (UPDATE 0x4628, FINISH 0x3b46) and where the
  object's `[+0x18]+4` bit length is set.

## Update 2 — bit-length setter (Claude/Haiku, `keymaster-bitlength-setter-2026-12-09.md`)

- L is **not** derived from the key modulus or KEY_SIZE. Two setters, both
  allocate a 0x28-byte struct:
  - **Path A — 0xb2ac / write 0xb324**: `[rec+0x18]+4 = LE32(request) << 3`.
    **Request-controlled**, max L = 0xFFFFFFF8 → max B = 0x1FFFFFFF. Reached
    through the RSA-group dispatch table VA 0x326f0, entry 0xb2ad. The
    selector is not yet traced.
  - Path B — 0x18318 / write 0x18366: `L = [ctx+0x208] << 3`; every writer of
    ctx+0x208 stores 0 or a negated error status, so normally L = 0.
- `arg` is a 0x84-byte record built by BEGIN's parser (0x18ca4) from a pool;
  `+4` is a mode value. Whether `rec == *(u32*)obj` is still unverified.
- **Consequence if Path A is reachable:** the attacker sets B directly. With
  B = 0x300 and the 0x200 buffer, UPDATE appends can push C past the buffer
  and the next append writes attacker bytes at S+C; FINISH `memset(S,0,B)`
  writes B bytes at S. That is a TZ heap overflow with controlled length and
  content. The last open item is the BEGIN dispatch selector for 0xb2ac and
  which request field supplies L.

## Update 3 — Path A reachability (Claude/Haiku, `keymaster-bitlength-reachability-2026-12-09.md`)

- Real dispatch table at **0x326f8** (via global 0x6b094): groups RSA 1, EC 3,
  AES 0x20, HMAC 0x80, 7 slots each. RSA slot 1 = 0xb2ad; its only loader is
  0xf9ea/0xf9f0 in parser B 0xf948, called only from BEGIN 0x56ac.
- `L = LE32(blob + [blob+0x84] + 4) << 3`, where blob = ctx + [ctx+8]; on the
  BEGIN path ctx is an object pointer, not the request buffer. Who fills that
  blob is open.
- **Negative:** the parser-B object sets `O[0]=rec`, `O[4]=0x84` but **never
  `O+0x48=1`** (only parser A, 0x5572, sets it). UPDATE/FINISH require
  `O+0x48==1`. So append 0x184c4 / core 0x18640 are **not reached from this
  object as traced**.
- Remaining bridge: the other writer of `O+0x48` at **0x7974 (in 0x7008)** —
  check whether it applies to the parser-B object. If not, the lead is closed:
  the gate-passing object uses Path B (L from ctx+0x208, normally 0).

## Update 4 — lead CLOSED (Claude/Haiku, `keymaster-gate-o48-2026-12-09.md`)

- The premise about 0x7974 was wrong: that store writes **0** to +0x48, not 1.
- The **only** byte-1 writer to an object +0x48 is **0x5572**, on the
  parser-A success path (r0=1 set at 0x556c). Parser A (0x18ca4) and parser B
  (0xf948) contain no such store.
- Therefore the parser-B handle (whose L comes from the request) **never**
  satisfies `O+0x48==1`; UPDATE/FINISH reject it. The only L setter found
  (0xb2ac) is on that blocked chain. The parser-A object passes the gate but
  has no verified L setter (0x18318 normally yields 0).
- **Conclusion: the UPDATE/FINISH heap-overflow lead is closed** barring a
  missed parser-A bit-length setter. No phone test for this lead.

## Next steps (host-only)

- Resolve the handle-table mismatch and the key-size acceptance from the
  binaries (disassembly of 0x14120/0x141a8/0x1425c and the GENERATE/IMPORT
  key-size checks).
- If both are favorable, build the exact BEGIN/UPDATE/FINISH request sequence
  and a sacrificial-unit test (a TA fault is recoverable by reboot; a bad
  heap write is the risk).
- The Claude CLI works for these analyses only with minimal, purely technical
  prompts and the Haiku model; Sonnet/Opus flag `[cyber]`. Use Haiku with
  clean env (`env -i`, cwd /tmp/claude-audit, --add-dir to the repo).
