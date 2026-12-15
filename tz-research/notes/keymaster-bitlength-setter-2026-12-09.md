# keymaster_dev.elf: who sets the bit length L at [arg+0x18]+4

Static only (capstone linear sweep with resync over the text segment, 71,593 instructions; nothing executed). Addresses are text VA (file offset − 0x3000). Scratch scripts are in `/tmp/km-bl` (outside tz-research). Builds on [[keymaster-accum-path-2026-12-09.md]], [[keymaster-finish-dataflow-2026-12-09.md]], [[function-0x18640-notes.md]].

"Verified" means I re-read the disassembly in this pass. "From notes" is taken from the earlier notes and not re-checked.

## Summary

| # | Question | Answer |
|---|---|---|
| 1 | Layout | `arg` is a 0x84-byte record allocated from a pool at `P+0x54` (cursor `P+0x5c`), created in BEGIN (0x4b9c). Verified: `+0`=1 (0x18d00), `+4`=mode/arg0 (0x18d02, 0xe810), `+0x14`=0x28 (0x18354), `+0x18`=bit-length struct pointer (0x18346). `+0x0c/+0x10/+0x3c/+0x40/+0x44` not traced here. |
| 2 | Stores to `arg+0x18` / `[arg+0x18]+4` | Two pointer setters (0xb2dc, 0x18346), both allocate a 0x28-byte struct and then write `+4`: **0x18346 → 0x18366** (in 0x18318) and **0xb2dc → 0xb324** (in 0xb2ac). No other store to `[arg+0x18]+4` was found. Other `+0x18` word stores are other objects (see §2). |
| 3 | Source and max | **Not derived from the RSA modulus or KEY_SIZE** (`[ctx+0x68]`) in either setter. Path A (0xb2ac): from a request blob, `L = LE32 << 3`; max `L = 0xFFFFFFF8`, `B = 0x1FFFFFFF`. Path B (0x18318): `L = [ctx+0x208] << 3`; every writer of `ctx+0x208` in the binary stores 0 or a negated status, so the normal value is 0. |

Bottom line: the earlier notes' "L = KEY bits" is not supported by the code. The setter reached from BEGIN takes its bit length from a context field, not from the key size.

## 1. Layout of the object (`arg`)

BEGIN 0x4b9c is the enclosing function of all the calls below. I checked that 0x5410, 0x56ac and 0x5568 all have push-start 0x4b9c.

### Parser that builds `arg` (verified)

Parser **0x18ca4** (called from BEGIN at 0x5410, verified):

```
18ca4  push {r4..r8,sb,sl,fp,lr}; lr = r3 (4th arg, P = &local)
18cbe  r0 = [P+0]                              ; ctx pointer (= r0 at the call 0x18db2; no writes to r0 between)
18cd0  r5 = [P+0x54]; (cmp r5,#0)             ; pool base
18cd8  r1 = [P+0x60]; (cmp r1,#0 → else err)  ; tested only for nonzero
18ce2  r6 = [P+0x5c]                           ; cursor
18ce8  [P+0x5c] = r6 + 0x84                    ; advance by 0x84 per record
18cf6  lr = r5 + r6                            ; rec = pool + cursor
18d00  [rec+0] = 1                             ; movs r4,#1; str r4,[r5,r6]
18d02  [rec+4] = ip                            ; ip = arg0 of 0x18ca4 (mode/alg value)
18d06  [sp] = rec
18db2  bl 0x18318(r0=ctx, r1=rec)             ; the bit-length setter, see §2
```

The sibling parser at **0xf948** (called from BEGIN at 0x56ac, verified) follows the same pattern: `[P+0x54]`, `[P+0x5c]`, `+0x84`, `[sp]=rec` (0xf98e–0xf992), then `bl 0xe7ec` at 0xf99c with 5th argument = rec. Inside 0xe7ec, `[rec+4] = arg0` (0xe80e–0xe810). So `rec+4` is written by both parsers with the mode-like value, not with a bit length.

`arg` is the 0x84-byte rec. The notes' `arg` fields `+4` (mode), `+0x18` (bit-length pointer), `+0x3c`, `+0x40`, `+0x44` line up with rec. The notes' `+0xc == 1` and `+0x10 == 0` are not checked here.

Not verified: that rec equals `*(u32*)obj` (the table value for BEGIN's insert). BEGIN's insert value is `[sp+0x28]`, and I did not trace its origin.

### Handle object (from notes, partly re-checked)

- BEGIN inserts through 0x14120 at 0x550c and 0x5946 (from notes).
- `obj+0x48 = 1` at 0x5572 and `strd` at 0x5568 writing `+0x38/+0x3c` (from notes, not re-read in this pass).

## 2. Every store to `arg+0x18` and `[arg+0x18]+4`

### 2a. Word stores to `+0x18` (search: all `str`/`strd`/`stm` with `#0x18` and `+0x14` strd cover)

| Address | Code | Classification |
|---|---|---|
| **0x18346** (in 0x18318) | `str r0,[r4,#0x18]`, r4 = rec | **Bit-length struct pointer.** Preceded by `movs r0,#0x28; bl 0x144a0` (alloc) and `str r6,[r4,#0x14]` (r6 = 0x28). |
| **0xb2dc** (in 0xb2ac) | `str r0,[r4,#0x18]` | **Bit-length struct pointer.** Same pattern (alloc 0x28, memset 0x28, `+0x14` = 0x28). |
| 0x9a22 (in 0x9a04) | `str r0,[r5,#0x18]` after alloc of `[r4+0x80]` bytes | Data buffer; `+0x14` = size; copy from `r4+0x84`. No `+4` write. |
| 0x10c8e | `str r0,[r5,#0x18]` after alloc of `[r6+0x80]` bytes | Data buffer, same pattern. No `+4` write. |
| 0xcd4c (in 0xcd2e) | `str r1,[r6,#0x18]`, r1 = (KEY_SIZE+7)>>3 | A **byte count** from `[sb+0x68]` (KEY_SIZE), stored as a value, not a pointer. r6 is not `arg` (a pointer field read as an address would crash). |
| 0xde10 (in 0xddd8) | `str r1,[r5,#0x18]`, r1 = `[sb+0x18]` | Copy of another object's `+0x18` field. If `sb` is `arg`, the struct pointer is shared. Not traced. |
| 0x1b37e | `str.w sb,[r0,#0x18]`, sb = length+0x18 | Size value into another object (`r0 = [sp+0x34]`). Not a pointer. |
| 0x146cc (in 0x146b8) | `str r0,[r4,#0x18]` after alloc 0x200 | 0x200-byte buffer with `+0x1c` = 0x200. Different object. |
| 0x1465c (in 0x14634) | `str r2,[r4,#0x18]` (r2 = 0) | Teardown: frees `[r4+0x18]` (0x14358) and nulls it. |
| 0x1cf50 | `str r3,[r6,#0x18]`, r3 = r6+0x58 | Static init: self-pointer. |
| 0x1d0a4 | `str r1,[r4,#0x18]`, r1 = *global | Static init of an ops object. |
| 0x1d304 | `str r3,[r7,#0x18]` | Stack spill. Not a struct. |
| 0x1c164 | `strd r0,r1,[r6,#0x10]` | Covers +0x10/+0x14 only. Not `+0x18`. |

Byte and halfword stores to `+0x18` (strb/strh at 0x22d88, 0x2538a … 0x2cc58) are flags in other structs. They cannot hold a 32-bit pointer, so I did not classify them further.

### 2b. Stores to `[X+0x18]+4` (pointer loaded from +0x18, then `+4` stored)

| Address | Setter | Stored value | Source |
|---|---|---|---|
| **0x18366** (in 0x18318) | `str r3,[r6,#4]`, r6 = `[rec+0x18]` (ldr at 0x1835a) | `r3 = [ctx+0x208] << 3` (`lsls r3,r0,#3` at 0x18360; r0 = `ldr [r5,#0x208]` at 0x18356) | ctx field, see §3 |
| **0xb324** (in 0xb2ac) | `str.w r0,[lr,#4]`, lr = `[rec+0x18]` (ldr at 0xb2f0) | `r0 = fp << 3` (`lsl.w r0,fp,#3` at 0xb320) | `fp = LE32` read at `ctx+[ctx+0x84]+4` (0xb2f4–0xb31c) |

Readers of `[X+0x18]+4` (the other side): 0x1db16 (`ldr r2,[r3,#4]`, r3 = `[r2+0x18]` at 0x1db10); the append and core readers use the same field (see the accum/finish notes).

Things the tracker reported that are not `[arg+0x18]+4` writes:
- 0xe810 (`str r1,[r6,#4]`): `r6 = [sp+0x18 of caller]` (5th argument = rec), so this is `rec+4` (mode), not `[rec+0x18]+4`.
- 0x1efc8 (`str.w sb,[r0,#4]`, sb = 0): `r0 = 5th argument`, a stack output pair written as `(handle, 0)`. Not a bit-length write.

Not swept: `strd` or `stm` at offset 0 of the bit-length struct (six `strd` sites at +0 in the text were listed but not checked for a `+0x18`-loaded base). Possible gap.

## 3. Derivation and largest value

### Path A (0xb2ac → store at 0xb324)

- `L = LE32(ctx + [ctx+0x84] + 4) << 3`, computed as a 32-bit `lsl` (wraps mod 2^32).
- The input is the request blob at ctx, offset from `[ctx+0x84]`. It is **request-controlled**, not from KEY_SIZE or the modulus.
- B = L/8 = `LE32 mod 2^29`. Largest stored `L` is `0xFFFFFFF8` (LE32 = 0x1FFFFFFF). Largest `B` is **0x1FFFFFFF** (about 512 MB). The only comparison the notes show against B is `C+n ≤ B`, and the buffer is 0x200 bytes, so the heap overflow in the notes is reachable if this path is used.
- Reached from: a dispatch table at VA 0x326f0. The `1` (RSA) group holds `0xaf3d, 0xb2ad, 0xb56d, 0xb6fd, 0xc411, 0xc465, 0xc78d`; `0xb2ad` is the second entry (i.e., this op). No direct `bl` to 0xb2ac exists. **The table selector (which op index BEGIN's flow uses) is not traced.** This path is therefore conditional.

### Path B (0x18318, called from parser 0x18ca4 at 0x18db2)

- `L = [ctx+0x208] << 3` (mod 2^32).
- Writers of `ctx+0x208` in the binary (search: all `str*` to `#0x208]`; no strd/stm covering it):

| Address | Store | Value |
|---|---|---|
| 0x15340 | `str.w r0,[r1,#0x208]` | 0 (r0 = 0 at 0x1533e) |
| 0x173b0 | `str.w r6,[r8,#0x208]` | 0 (`movs r6,#0` at 0x173ae) |
| 0x17ae6 | `str.w fp,[r4,#0x208]` | −\|status\| (negated when > 0, at 0x17adc–0x17ae2). Status comes from the big parser 0x1745c, with r4 = its `[sp+0x30]` |
| 0x18e3a | `str.w r5,[r0,#0x208]` | 0 on successful init (`movs r5,#0`) |
| 0x1c2f4 | `str.w r0,[r1,#0x208]` | 0 on successful init |

- No writer stores a positive size, KEY_SIZE, or modulus length into `ctx+0x208`.
- Normal (zero) status → `L = 0`, `B = 0`.
- Error status `k` (small) → `L = 2^32 − 8k` → `B = 2^29 − k` (0x1FFFFFFF for k = 1). This is conditional on the error path reaching 0x18318 (not verified).
- The three copies in 0x18318 (bl at 0x1836c, 0x1837e, 0x18390) use `ctx+0x208` as a raw length: `copy(rec+8, ctx+0x20c, [ctx+0x40c])`, `copy(rec+0xc, ctx+0x420, [ctx+0x620])`, `copy(rec+0x10, ctx+8, [ctx+0x208])`. The copy routine 0x152f0 was not traced. If it treats the length as unsigned, a negated status produces a huge copy length. Open.

### KEY_SIZE and modulus

- KEY_SIZE is `[ctx+0x68]` (validator 0xfa44, RSA gate at 0x100be–0x100c8 from notes). Neither setter reads `+0x68`. The only `+0x68` read in this path is in 0xcd2e, and it writes a byte count to a different object.
- So for the BEGIN → 0x18318 setter, **L is not the RSA modulus size**. If `ctx+8` is the modulus (the copy suggests it, but this is not proven), then `ctx+0x208` is the modulus byte length, and that length is set by none of the writers above on the success path.

## 4. Corrections to earlier notes

1. "L = KEY bits" (accum note §2): not supported. Both setters use a value derived from a context field (path B) or request data (path A).
2. The earlier "bit-length setter not found" is now located: 0x18346 (in 0x18318) and 0xb2dc (in 0xb2ac).
3. `+4` of the arg object is a mode/alg value (0x18d02 and 0xe810), not the bit length. The bit length is at `[arg+0x18]+4`.

## 5. Open items

- Identify the caller of the table op 0xb2ad (selector and whether BEGIN reaches it). This decides whether path A is reachable from the request.
- Trace 0x1745c's status value (and who calls it), and whether ctx+0x208 can be positive on any path. If not, path B is always 0.
- Trace 0x152f0 (copy routine) to see if a negated length is used unsigned.
- Confirm rec == `*(u32*)obj` and where `[sp+0x30]` (ctx) is created in BEGIN's flow (0x18e10 allocates 0x20c bytes; its callers are 0x17828, 0x1783a, 0x1784c, 0x17c2e, 0x17c40, 0x17c52).
- Confirm `+0xc == 1` / `+0x10 == 0` are set in 0x18ca4 or 0xf948 (not seen in the parts read).
- Pool bound: 0x18ca4 checks `[P+0x60]` only for non-zero and does not compare the cursor with it. Whether that is an overflow depends on what `[P+0x60]` means. Not established.
- Runtime check (not done): not performed; this is static only.
