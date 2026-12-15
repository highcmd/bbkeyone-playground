# keymaster_dev.elf: UPDATE 0x3fd8 → shim 0x18c58 → append 0x184c4 (accumulation object)

Static analysis only (capstone via `/tmp/km-audit/kdis.py`; nothing executed). Text VA = file offset − 0x3000. Scratch scripts are in `/tmp/km-verify` (outside tz-research). Builds on [[function-0x18640-notes.md]], [[keymaster-finish-dataflow-2026-12-09.md]], [[keymaster-0x20-buffer-2026-12-09.md]].

Verified in this pass means I re-read the disassembly. Anything else is marked "from notes" or "open".

## Summary

| # | Question | Answer |
|---|---|---|
| 1 | Dispatch selecting the 0x4628 call | **No algorithm, purpose or padding test.** The block 0x4600–0x4628 is straight-line code. The only gates are the lookup hit at 0x4528 and `[obj+0x48] == 1` at 0x4534–0x4538. Algorithm is read only on the separate 0x498e → 0xe758 vtable path. |
| 2 | Operation/key type for the +0x18/+0x3c/+0x40/+0x44 object | **Open.** The UPDATE path appends into this object, and it is not tied to an algorithm in the code I read. Creator is BEGIN 0x4b9c (handle insert at 0x550c/0x5946), but BEGIN does not write `[arg+0x18]+4`. The bit-length setter is not found. |
| 3 | RSA maximum KEY_SIZE | **No maximum found in the validator, the GENERATE/IMPORT spans, or the RSA backend.** The gate reads one byte and tests only its low two bits. Any KEY_SIZE whose low byte is a multiple of 4 passes (4096, 8192, 65536 …). No upper bound is enforced in code I traced. |

## 1. UPDATE 0x3fd8: the 0x4628 path

Verified disassembly (VA):

```
4528 bl 0x1425c        lookup(lo=req[0..3], hi=req[4..7])      r0 = obj
452c mov r6,r0 ; 452e cmp r6,#0 ; 4530 beq 0x464a         NULL → error path
4534 ldrb r3,[r6,#0x48] ; 4538 cmp r3,#1 ; 453a bne 0x4696  table flag must be 1
4540-4584  n = LE32(req+0x18); data = (n≠0) ? req+LE32(req+0x14) : NULL
4588-45a8  cap = LE32(out+0xc); if cap≠0 → out_ptr = out + LE32(out+8)
45da ldr r2,[r6]       arg = *obj       (first word of the table object)
45d4 add r3,sp,#0x20   &cap_local (= LE32(out+0xc))
45c8/4600-4626 stack/regs set up (see below)
4628 bl 0x18c58        UPDATE shim
```

Stack and register layout at 0x4628 (checked register-by-register):

| Slot | Value | Source |
|---|---|---|
| `[sp+0]` | `n = LE32(req+0x18)` | `ip` at 0x454c–0x4556 |
| `[sp+4]` | `out + LE32(out+8)` if `LE32(out+0xc) ≠ 0`, else 0 | `[sp+0x1c]`, 0x45c8 / 0x455e |
| `[sp+8]` | `&cap_local` (sp+0x20) | 0x45d4 → `str r3,[sp,#8]` at 0x4610 |
| `[sp+0xc]` | `&accepted_local` (sp+0x24, zeroed at 0x3ffc) | 0x460c |
| `r0` | `req + LE32(req+0x0c)` | dropped by shim |
| `r1` | `LE32(req+0x10)` | dropped by shim |
| `r2` | `arg = *obj` | 0x45da |
| `r3` | `data` | `[sp+0x18]`, 0x4626 |

Shim 0x18c58 (verified): `cmp r2,#0`, `cmpne [r7+0x14],#0`; either NULL → return −32 (`mvn r0,#0x1f`, 0x18c66). Otherwise it stores `[&cap_local, &accepted_local]` to its own stack and calls append `0x184c4(arg, data, n, out, cap*, accepted*)` (0x18c7a–0x18c82). The shim ignores `r0`/`r1`, as the FINISH shim does.

Caller dispatch, as far as traced:
- 0x4108/0x410c and 0x4128/0x412c: if `req+0x10` (record count) or `req+0x0c` (record offset) is 0 → 0x4152, which skips the 12-byte record loop (0x4412–0x44d6).
- 0x4174: `req+0x14 == 0` → 0x42d8. 0x4196: `req+0x18 == 0` → 0x42d8.
- 0x4318 / 0x4340: `out+8 == 0` or `out+0xc == 0` → 0x44f4, which falls into the lookup at 0x4528.
- Both out fields nonzero → bounds checks (0x4368–0x43fe) → 0x44d8 → 0x44f4 → lookup.

So the lookup is reached on every non-error path. I did not map the choice between the record-output path and the direct path beyond this. Neither branch tests algorithm, purpose or padding.

### Well-formed UPDATE request (from the checks above)

| Offset | Requirement | Where |
|---|---|---|
| len | ≥ 0x1c | 0x3ff0 |
| out_len | > 0x13 (i.e. ≥ 0x14) | 0x4002 |
| +0x00..+0x07 | key `lo`, `hi`; lookup must hit; the 64-bit key must be nonzero (zero → 0x408a) | 0x4528, 0x4062–0x4066 |
| +0x0c, +0x10 | record offset/count. Dropped by the shim | 0x4128, 0x412c |
| +0x14 | blob offset. `data = req+off` only if `n≠0` | 0x4540–0x4584 |
| +0x18 | blob length `n`. Passed as `n` to append | 0x4540 |

Output descriptor: `+8` = out offset, `+0xc` = pointer-valued cap cell (the value at the cell is copied to a local and then a pointer is formed from it, as the code at 0x4588–0x45a4 shows).

Append 0x184c4 (verified, with corrections to the notes; see §5):
- Entry gates: `arg≠0`, `out≠0`, cap cell≠0, accepted cell≠0 (0x184cc–0x184f6). Otherwise −38 (`mvn r8,#0x25`).
- `data==0` or `n==0` → write 0 to **both** cap and accepted cells, return 0 (0x184fa–0x18506).
- `[arg+0x18] ≠ 0` else −38 (0x18508–0x18510).
- `[arg+0x10] == 0` else −1000 (0x18516–0x1851a).
- `(([arg+4] & ~1) == 2)` else −1000 (0x18522–0x1852a). Mode 2 and mode 3 both pass here.
- `C ≤ ~n` (0x1854c–0x18552), then `C+n ≤ B` where `B = (L + sign_round) >> 3`, `L = [[arg+0x18]+4]` (0x18580–0x1858e). Failure → −21 (`mvn r8,#0x14`).
- If `[arg+0x3c] == NULL`: `S = zalloc(0x200)` (0x144a0), `[arg+0x40] = 0x200`. Failure → −41 (0x18604–0x18616).
- Copy `k = min_unsigned(cap − C, n)` bytes to `S+C` via 0x144d4 (0x185e4–0x185ec).
- `C += n` with **full n, not k** (0x185f6–0x185f8). Then `*cap_cell = 0`, `*accepted = n`.

Append reads `[arg+0x40]` (cap) at 0x185c4 when `S` already exists. It does not read any algorithm field; the reads are +0x18, +0x10, +4, +0x44, +0x3c, +0x40.

## 2. Who uses this object and who sets the bit length

Verified:
- BEGIN 0x4b9c is the enclosing function of both insert call sites: `bl 0x14120` at 0x550c and 0x5946. The inserted value is `[sp+0x28]`, and the returned 64-bit handle is written to the output at 0x5510–0x5540.
- BEGIN calls `0xe460` (alg validator) at 0x5814, and `0x18ca4` at 0x5410. 0x18ca4 is a parser state machine that touches `[lr+0x54]`, `[lr+0x5c]`, `[lr+0x60]`, `[lr+0x84]`. It does not write `+0x18`, `+0x3c` or `+0x40` of the object.
- In BEGIN, the stores to `[sp+0x28]` (the inserted object) are:
  - `strd r0,r1,[r2,#0x38]` at 0x5568, which writes `+0x38` and `+0x3c`. The values `r0`/`r1` are not traced.
  - `movs r0,#1; strb r0,[r2,#0x48]` at 0x5572. This sets the table flag that UPDATE/FINISH test.
  - `str r1,[r3,#0x18]` at 0x5774, with `r1 = [sp+0x84] + [sp+0x8c]`. This is a pointer sum, not a bit-length struct pointer. Its target is the table object, not necessarily `arg`.
  - `str r2,[r3,#0x14]`, `str r1,[r3,#0x1c]` at 0x575c–0x576e.
- No `str` to offset +4 of a `[arg+0x18]` pointer was found in BEGIN. The bit-length setter is still unknown.
- Insert caller 0x7876 is in the function at 0x77f4 (not BEGIN). Not traced.

Open:
- Whether the table object (`*(u32*)obj` = `arg`) is the same struct as the table value `obj`. BEGIN writes `+0x38/+0x3c/+0x48` on the table value, while the 0x18640/0x184c4 code reads `+0x3c/+0x40/+0x44/+0x18` on `arg`. These only coincide if `obj[0]` points at a struct whose fields are set by a different routine. Not resolved.
- The setter of `[arg+0x18]+4` (L). Candidates: 0x77f4 (insert caller 0x7876), 0x18ca4 (parser) and its callers, `0x5da4`, `0x90f8`, `0x7ea8`.
- Whether L is an RSA/EC/AES key size. The notes only say that L is "KEY bits" for the B = L/8 bound; this is not shown.

## 3. RSA key size: GENERATE 0x1810, IMPORT 0x12edc, validator, backend

Verified:
- GENERATE span (0x1810–0x1d00) and IMPORT span (0x12edc–0x13000): the only `+0x68` hits are stack or literal-pool offsets. Neither handler reads `[ctx+0x68]` itself. Both call the validator wrapper 0x10868 (`bl` at 0x1b66 and 0x1333e).
- Validator 0xfa44 (entry from notes; the gates below were re-read):

| Alg | Gate | Accepted | Reject |
|---|---|---|---|
| AES 0x20 | `cmp alg,#0x20` (0x10156) → `ldr r2,[r0,#0x68]` (0x1018a), `cmp #0x80/#0xc0/#0x100` (0x1018c–0x1019a) | 128, 192, 256 | −6 (0x101a6–0x101ae) |
| EC 3 | `cmp r2,#0x208` (0xff44) plus per-size compares | 224, 256, 384, 521 (from notes) | −6 |
| RSA 1 | `ldrb r8,[ip,#0x68]` (0x100be), `tst r8,#3` (0x100c4), `bne` (0x100c8) | any with low byte & 3 == 0 | −6 (0x100b6, mvn #5) |

- RSA backend 0xaf3c: `ldr r3,[sb,#0x68]` (0xaf64, word read); `M = KS >> 3` (0xaf6a); output size `3M + 0x18` (0xaf6c–0xaf70); compared with the caller's capacity at 0xaf74–0xaf76. No maximum is applied. For any 32-bit KS, `3·(2^29) + 0x18 < 2^32`, so this size does not wrap.
- Other size-like compares in the text segment, all ruled out as key-size gates:
  - 0x1b59e `cmp ip,#0x1000` compares `[obj+0x80] + n` against a 4096-byte cap. Not a key-size check.
  - 0x12738 and 0x12918 `cmp sb,#0x1000; movhi sb,#0x1000` clamp a length to 4096. These are in functions before the IMPORT entry 0x12edc, not in IMPORT's body.

**Largest accepted RSA size:** no maximum is enforced in the RSA gate, the validator, the GENERATE/IMPORT spans, or the RSA backend. The gate reads only the low byte of KEY_SIZE, so bits 8 and up are never checked. Sizes such as 4096 (0x1000) and 8192 (0x2000) pass the gate because their low byte is 0. Whether a larger modulus is rejected downstream (bignum limits, memory) is not determined from the code read here.

## 4. Consequence for the accumulation object (conditional)

Append's copy bound is `B = L/8` (the bit-length check), while the buffer `S` is 0x200 bytes (`cap` at `[arg+0x40]`). Two appends can write past `S` if B > 0x200 and the first append leaves `C > cap`:
- Append 1: `n0 = 0x300` with `C = 0`. Copies `min(0x200, 0x300) = 0x200` bytes; `C = 0x300`.
- Append 2: `n1 = 0x100`. `cap − C = 0x200 − 0x300` wraps; `k = min(huge, 0x100) = 0x100`. Writes 0x100 bytes at `S + 0x300`, past the 0x200 buffer.

This needs `B ≥ 0x400`, i.e. `L > 4096` bits. Whether `L` can be set that large is the open item in §2. This matches the notes' "append drives C past cap" finding, but this pass adds the exact threshold.

## 5. Corrections to earlier notes

1. **Append 0x184c4 does not check `[arg+0xc] == 1`.** The earlier dataflow note listed this as an append precondition. The only `cmp` on `arg+0xc` is in 0x18640 (per the earlier notes; not re-read here). Append only passes `[arg+0xc]` to a log call (0x1852c).
2. **Append 0x184c4 `data==0`/`n==0` path** writes 0 to both the cap cell and the accepted cell (0x184fa–0x18502), not only the cap cell.
3. **`+0x40` is read by append.** The earlier note says "never read by 0x18640", which may still hold for 0x18640 itself. Append reads it at 0x185c4 and writes it at 0x185dc.
4. **BEGIN writes the table object** (`[sp+0x28]`), including `+0x48 = 1`. This does not match the earlier claim that the bit-length struct is set from `arg`. See §2.

## 6. Open items

- Identify the struct `arg` points to (creator, +4 mode, +0xc/+0x10 flags, `+0x18` bit-length pointer).
- Find the writer of `[[arg+0x18]]+4` (L). Look at 0x77f4 and the callers of 0x18ca4.
- Confirm whether `obj` and `arg` are the same struct (§2).
- Runtime check (not done): send UPDATE 0x111 with `n` values summing past 0x200 on an object whose L is > 4096 bits, and see whether a write passes `S+0x200`.
