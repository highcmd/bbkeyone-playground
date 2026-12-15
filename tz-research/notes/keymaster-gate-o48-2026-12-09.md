# keymaster_dev.elf: who can set O+0x48 to 1 (the UPDATE/FINISH gate)

Static only (capstone linear sweep of the text segment, 71,593 instructions, nothing executed). Text VA = file offset − 0x3000 (PT_LOAD at file 0x3000 maps VA 0x0, size 0x2d079). Scratch scripts are in `/tmp/km-gate` (outside tz-research): `scan48.py` (stores covering +0x48), `dump.py`, `xrefs.py`, `r6writes.py`, `addbase.py`.

"Verified" means re-read in this pass. "Open" means not established here. Builds on [[keymaster-bitlength-reachability-2026-12-09]] and [[keymaster-accum-path-2026-12-09]].

## Summary

| # | Question | Answer |
|---|---|---|
| Gates | Tests of byte `+0x48 == 1` | UPDATE **0x4534–0x4538** `ldrb r3,[r6,#0x48]; cmp r3,#1; bne 0x4696`. FINISH **0x3a4e–0x3a54** `ldrb r1,[fp,#0x48]; cmp r1,#1; bne 0x3ba6`. Both verified. |
| 1 | What is at **0x7974**? | It writes **0, not 1**. `strb sl,[r0,#0x48]!` with `sl = 0` (set at **0x793e**). The enclosing function is **0x7008**. The object is the record at pool+cursor, reached from BEGIN **0x54f0** through **0x7d90**. It is **not** the parser-B object O. |
| 2 | Writers of byte 1 at an object +0x48 | Exactly one: **0x5572** `strb.w r0,[r2,#0x48]` with `r0 = 1` (0x556c), in BEGIN, on the **parser-A success path** (0x541a → 0x5504 → 0x5550). `r2 = fp = [sp+0x28]`, the handle O. Parser A (0x18ca4) and parser B (0xf948) contain no object +0x48 store. |
| 3 | Can append 0x184c4 / core 0x18640 see an attacker-influenced L through the B object? | **No, not through O.** The gate admits only handles that carry +0x48 = 1, and those come only from parser-A success. The only L writer found (0xb2ac, §3) sits on the parser-B chain, and the parser-B handle keeps +0x48 = 0. So the gate blocks exactly the case where the B-rec's L would be used. Whether a parser-A handle's L is attacker-controlled is **open**. |

## 1. The store at 0x7974 and its enclosing function

### 1a. Enclosing function: 0x7008 (verified)

- Entry `push.w {r4,r5,r6,r7,r8,sb,sl,fp,lr}` at **0x7008**. A scan of the text found no `pop {…,pc}` or `bx lr` between 0x7008 and 0x7974. The store is inside this function.
- No branch or `bl` target lands in **0x7940–0x7980** (xref scan). The straight-line run 0x793e–0x7974 can only be entered from its start.
- Arguments on entry (verified): `r5 = r0` (blob), `r6 = r1` (count, reassigned later), `r8 = r2`, `r4 = r3`.
  - `r4` (arg3) is spilled to `[sp+0x34]` at **0x7078** (`str r4,[sp,#0x34]`). No write to `r4` between 0x702c and 0x7078.
  - At **0x78c4** `r8 = [sp+0x34]`; at **0x78cc** `mov r6,r8`. This is the last `r6` write before 0x7974.
  - At **0x7950** `mov r0,r6`, so `r0 = X = arg3`.

### 1b. What is stored (verified)

```
0793e  mov.w sl,#0            ; sl = 0
07942..07966                   ; no write to sl in this run
07968  strb.w sl,[r6,#0x49]   ; X+0x49 = 0
07974  strb sl,[r0,#0x48]!    ; X+0x48 = 0; r0 = X+0x48
07978  strb.w sl,[r0,#3]      ; X+0x4b = 0
0797c  strb.w sl,[r0,#2]      ; X+0x4a = 0
```

So 0x7974 writes **0** to bytes +0x48..+0x4b of X. Nothing in 0x7008 writes 1 at +0x48. The brief's premise that 0x7974 writes 1 does not hold.

### 1c. Callers and what the object is (verified)

- Direct `bl` to 0x7008: only **0x7dea**, inside `0x7d90` (`push.w {r4-r8,lr}`). No literal-pool word equal to 0x7008 or 0x7009 exists in the file.
- Direct `bl` to 0x7d90: only **0x54f0**, inside the BEGIN function **0x4b9c** (`push.w` at 0x4b9c; the BEGIN body is not fully mapped). The predecessor of the block around 0x54a0–0x54f0 was not traced.
- At the call site, BEGIN sets `r2 = sp+0x30 = &P` (0x54d4). `r0 = req + LE32(req+0x10)` (0x54ec). `r1 = LE32(req+0x14)` (0x54dc).
- Inside 0x7d90: `r3 = [P+0x54] + [P+0x5c]` (0x7dd8). `P+0x54 = sp+0x84` and `P+0x5c = sp+0x8c`, the same pool+cursor pair that the 0x5604 block uses for `obj[0] = rec`. 0x7d90 then advances the cursor `[P+0x5c] += 0x74` (0x7dd4).
- So the object X that 0x7974 writes to is a **0x74-byte record at pool+cursor**, a rec-position. It is not the handle O (see §5).

## 2. Every store covering +0x48 (verified by scan of all 71,593 instructions)

The scan found 20 hits. "obj" means the base is a non-sp register.

| VA | Instruction | Object / creator | Value written | Byte 1 at +0x48? |
|---|---|---|---|---|
| **0x5572** | `strb.w r0,[r2,#0x48]` (r2 = fp = [sp+0x28]) | BEGIN 4b9c, **parser-A success path** (0x541a → 0x5504 → 0x5550 → 0x5558) | `movs r0,#1` at 0x556c | **YES** |
| 0x7974 | `strb sl,[r0,#0x48]!` | record X at pool+cursor, in 0x7008 (via 0x7d90 ← BEGIN 0x54f0) | 0 (`sl = 0`, 0x793e) | no |
| 0x14690 | `str r1,[r4,#0x48]` | cleanup 0x14668: if +0x48 is nonzero, `bl 0x14358` (presumably free, not verified), then zeroes it | 0 (`movs r1,#0`, 0x1468e) | no |
| 0x14810 | `str r0,[r4,#0x48]` | 0x147f8: stores the result of `zalloc(0x1000)` (0x144a0) | heap pointer | no (assumed; see §4) |
| 0x1d0e0 | `str r0,[r4,#0x48]` | 0x1d084: `r0 = [VA 0x6b030]` | 0x2d04e (static, file data) | no (low byte 0x4e) |
| 0x21ebc | `str.w r1,[fp,#0x48]` | 0x21df4 (sole caller 0x21a30); `fp` = PC-relative global | caller's `r1 = sp+0x1c` (0x21a24) | no (≡ 4 mod 8) |

Stack-slot writes that cannot be object fields (base sp, not a heap object): 0x621e, 0x82c8, 0xca7c, 0xd352, 0xfb16, 0xfbea, 0xffbc, 0x10366, 0x10884, 0x1b21a, 0x1b27c, 0x1b7aa, 0x2283a, 0x23ff8 (14 hits). 0xfbea `str r1,[sp,#0x48]` writes 1, but to the stack.

Classification by creator:
- **Parser A 0x18ca4**: no object +0x48 store in its body (no hit in 0x18ca4–0x18fff).
- **Parser B 0xf948**: no object +0x48 store (hits in 0xfb16–0xffbc are sp-relative stack slots only).
- **BEGIN 0x4b9c**: the byte-1 store 0x5572 (parser-A success path), plus the 0x7d90 path into 0x7008 which zeroes.
- **Other**: 0x14690 and 0x14810 (heap object with a +0x48 pointer field, 0x147f8/0x14668), 0x1d0e0 (0x1d084, global-copy), 0x21ebc (global object in 0x21df4), and 0x7974 (record X).

## 3. Consequence for append 0x184c4 and core 0x18640

### 3a. The B handle never passes the gate (verified path, static)

- O = `[sp+0x28]` is taken from the pool (0x5da4 → 0x158ec). That pool is a 0x3000-byte block from zalloc 0x144a0, which calls the fill helper 0x230a8 with fill 0 (0x144b4). So fresh memory is zero.
- On the parser-B path (0x5604 → 0xf948 → insert at 0x5946), BEGIN writes O+0x00 and O+0x04 but **no** store with base O reaches +0x48. The only BEGIN store of byte 1 to +0x48 is 0x5572, which is on the parser-A path (reached only via 0x541a `beq`; 0x5504 has a single predecessor, 0x541a).
- Therefore O+0x48 stays 0 and UPDATE 0x4534 and FINISH 0x3a4e take the rejecting branch (0x4696 / 0x3ba6). **Append and core are not reached through the B handle.**

### 3b. Why the gate matters for L (verified formula, source of L open)

- Append reads `arg = *obj` (UPDATE 0x45da, FINISH 0x3b10). For a B handle, `arg = O[0] = rec` (verified 0x5634–0x5638).
- Append then reads `L = [[arg+0x18]+4]` (0x18580–0x1858e).
- The only writer of `[rec+0x18]+4` found is **0xb2ac** (the RSA slot-1 setter, reached only from parser B via 0xf9f0). It computes `L = LE32(blob + [blob+0x84] + 4) << 3` (0xb324). So the attacker-supplied data that yields L is on the **parser-B chain**.
- The gate is exactly what blocks that chain from reaching append/core: a B handle keeps +0x48 = 0.

### 3c. What this leaves for parser-A handles (open)

- Parser-A handles do get +0x48 = 1 (0x5572). Append then runs with `arg = [O]`, but for parser A `[O]` is not traced (0x5504–0x5586 never store to `[O]`).
- Append needs `[arg+0x18] ≠ 0` (0x18508–0x18510). Parser A (0x18ca4) does not write +0x18 of its rec, per the accum-path note. So whether `[arg+0x18]` is set on this path is **open**.
- The brief says L comes from "ctx+0x208, normally 0". That is **not confirmed here**. The setter for L found above uses `blob+[blob+0x84]` (0xb2ac), not `ctx+0x208`. Writers of `[X+0x208]` exist at 0x15340, 0x173b0, 0x17ae6, 0x1c2f4, and an init at 0x18e3a (`str.w r5,[r0,#0x208]`). Their value flow into `[[arg+0x18]]+4` was not traced.

**Answer to 3:** the gate effectively limits append and core to handles created by the **parser-A success path**. It blocks the parser-B handle, and that is the only L setter found. Whether a parser-A handle's L can be attacker-influenced is open (§3c).

## 4. Open items and caveats

1. **Parser-A rec +0x18**: find whether anything sets `[rec+0x18]` (the bit-length struct pointer) for parser-A recs. If not, append returns −38 at 0x18508 and the parser-A route is also closed.
2. **Stale memory**: 0x1545c (the object allocator used from 0x158ec) does not call the zero-fill helper 0x230a8 (no `blx 0x230a8` in 0x1545c–0x15600). Whether a freed slot that held a +0x48 = 1 parser-A handle can be reused with the byte still 1 is **unverified**. The cleanup routine 0x14668 zeroes +0x48, which suggests this is handled, but the pool-slot reuse path was not traced.
3. **0x14810 low byte**: assumed 8-aligned heap pointers, so the byte is never 1. Not verified against the allocator.
4. **0x1d0e0**: the value is read from VA 0x6b030 in the file image (0x2d04e). A runtime write to that global would change it. Not checked.
5. **Scan limits**: the scan covers direct displacement forms only. Register-offset stores, `stm`, and stores through a base computed by `add rX,#0x48` (heuristic, 6-instruction window) were not fully covered. The `add` heuristic found none.
6. **Predecessor of 0x54f0**: which branch in BEGIN reaches the 0x54a0–0x54f0 block (and so 0x7d90/0x7008) was not traced. It is unknown whether that path and the parser-B path can run in the same BEGIN call.

## 5. Corrections

1. **0x7974 writes 0, not 1** (§1b). The brief assumed 1.
2. **0x7008 is not the handle object.** Its target is the 0x74-byte record at pool+cursor (`[sp+0x84]+[sp+0x8c]`), reached via 0x7d90 from BEGIN 0x54f0, not the parser-B handle O (0x5946) or its record path (0x5604 → 0xf948). The bit-length note's "0x7974 (value of sl not traced)" is now resolved: `sl = 0`.
3. The accum-path note's "BEGIN writes +0x48 = 1 on the table object" holds only on the parser-A success path (0x5572), as the bit-length note already said.
4. The bit-length note's claim that the only writers of +0x48 in the text are 0x5572 and 0x7974 is **incomplete**: 0x14690, 0x14810, 0x1d0e0 and 0x21ebc are also object-base +0x48 stores (§2). None of them writes byte 1 to a handle in a way that reaches the gate, but they were not listed.
