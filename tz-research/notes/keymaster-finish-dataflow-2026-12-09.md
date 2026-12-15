# FINISH (0x34c8) → 0x18640: data flow into arg+0x3c / arg+0x44 (keymaster_dev.elf)

Static only (capstone, linear decode checked against branch targets). Nothing was executed. Builds on [[function-0x18640-notes.md]]. Text VA = file offset − 0x3000.

## Corrections to the brief

- The shim that FINISH calls is at **0x18c0c**, not 0x18c08. 0x18c08 is a non-entry halfword pair (`cmp r6,#0x8b; movs r1,r0`). The `bl` at 0x3b46 targets 0x18c0c exactly.
- The shim **ignores r0 and r1**. It overwrites both before use (`ldr r0,[r7,#0x14]` at 0x18c1c, `mov r1,r3` at 0x18c22). So the 0x3b46 values in r0/r1 never reach 0x18640.
- The 0x3b46 call is inside the FINISH function. The linear decode from 0x34c8 to 0x3b46 has one `push` and one `sub sp,#0x24`, and no other `sp` adjustment, so the frame is stable and `[sp+0x1c]` is the same local throughout.
- The UPDATE-side shim is at **0x18c58** (`push {r4,r5,r7,lr}`), called from the UPDATE handler **0x3fd8** at 0x4628. It is not 0x18c54.

## 1. Call chain

```
FINISH 0x34c8 ──bl 0x18c0c (shim FIN) ──bl 0x18640 (core) ──► 0x17068 (mode 3) | 0x16fd4 (mode 2)
                    │
                    └─ if arg≠0, always: bl 0x14cfc(arg)   (teardown, runs after success and failure)
UPDATE 0x3fd8 ──bl 0x18c58 (shim UPD) ──bl 0x184c4 (append)
```

## 2. Where the object and its fields live

- **Handle lookup** `0x1425c(lo, hi)`: linear scan of 20 slots at `ctx+0x1f0`, slot stride 0x18. Returns the u32 value of the first slot whose key matches. `ctx` is loaded from a pc-relative global cell. That global is not identified.
- **Key:** `lo = LE32(req+0x00)`, `hi = LE32(req+0x04)`. The same key is used by FINISH (0x3a40) and UPDATE (0x4528).
- **Object** `obj` = the returned value. `obj+0x00` is the `arg` pointer. The FINISH and UPDATE paths both load `arg = *(u32*)obj` (0x3b10, and `ldr r2,[r6]` at 0x45da). `obj+0x48` (byte) must equal 1 on both paths.
- **Insertion:** `0x14120` (callers 0x550c, 0x5946) and `0x141a8` (caller 0x7876). Who creates `obj` and `arg` was not traced.
- **Open conflict:** `0x14136` (insert) writes the key at slot−8/slot−4. `0x1425c` (lookup) and the occupancy test read it at slot−0x10/slot−0xc. Unless I misdecoded one side, inserted handles never match. This is unresolved; see section 7.

### `arg` (the 0x18640 `r4`) fields used

| Offset | Meaning (observed) | Checked / written where |
|---|---|---|
| +0x04 | mode. Only `(mode & ~1) == 2` enters the S/C logic. Exact 2 selects the fifth-arg branch (mode 2). 3 selects the 0x17068 branch (mode 3). | 0x18690, 0x187e0 |
| +0x0c | must be 1, else −1000 | 0x1866a |
| +0x10 | must be 0, else −1000 | 0x18660 |
| +0x18 | pointer `bs` to bit-length struct. `L = *(u32*)(bs+4)`, `B = (L + sign-round) >> 3`. Must be non-NULL, else −38. `*bs` is set to 0 (mode 3) or 1 (mode 2). | 0x18650, 0x18700s, 0x188e6 |
| +0x3c | `S`, data buffer. Must be non-NULL, else −38. | 0x1869e, 0x185c0 |
| +0x40 | capacity of S. Observed values: 0x20 (init at 0x9460) and 0x200 (lazy alloc at 0x185c0). **Never read by 0x18640.** | 0x9460, 0x185dc |
| +0x44 | `C`, bytes accumulated into S so far. Initialised to 0 at 0x9466/0x946c. | 0x9492, 0x18580s, 0x185f8 |
| +0x60 | cleanup pointer for 0x16918 in modes 2/3 | 0x18774 |

## 3. How +0x3c and +0x44 are populated (UPDATE path)

UPDATE request use (`req` = UPDATE request; the output descriptor `r4` is the same as in FINISH):

- Preconditions: `len ≥ 0x1c` and `out_len > 0x13` (0x3fd8–0x4004). Lookup and `obj+0x48 == 1`.
- `n = LE32(req+0x18)` (passed as shim stack word 0, read in 0x184c4 as `r2`).
- `data = req + LE32(req+0x14)` if `n ≠ 0`, else NULL (0x4540–0x4584, passed in `r3`).
- Output descriptor `r4`: `cap_cell = LE32(r4+0xc)`, copied to a local. `out = r4 + LE32(r4+8)` if `cap_cell ≠ 0`, else 0. The two are passed as shim stack words 1 and 2.
- The shim's `r0` (`req+LE32(req+0x0c)`) and `r1` (`LE32(req+0x10)`) are dropped, as in FINISH.

`0x184c4` (append), in order:

1. Requires `arg ≠ 0`, `out ≠ 0`, and `sl`/`sb` (the cap cell and accepted cell) non-NULL. If `data == 0` or `n == 0`, it writes 0 to the cap cell and returns 0.
2. Requires `bs = arg+0x18 ≠ 0`, `arg+0x10 == 0`, `arg+0xc == 1`, and `(arg+4 & ~1) == 2`. Otherwise an error return.
3. Requires `C ≤ ~n` (no overflow) and `C + n ≤ B` (0x18580–0x18592). **The bound is B, not the capacity.**
4. If `S == NULL`: `S = zalloc(0x200)`, `cap = 0x200` (0x185c0–0x185dc).
5. Copy: `k = min_unsigned(cap − C, n)` bytes to `S + C` (0x185e0–0x185ec, helper 0x144d4 → 0x22238; the min is unsigned, `movls`).
6. `C += n`. **The full n is added, not k** (0x185f6–0x185f8).
7. `*cap_cell = 0`, `*accepted = n`.

So +0x3c is a lazily allocated accumulation buffer (0x200 bytes on this path). +0x44 is the running total of the UPDATE data. Both are built only from the UPDATE request blob (`req+LE32(0x14)`, length `LE32(0x18)`). The 0x9460 site (zalloc 0x20, cap 0x20, C = 0) is a second initialiser, not yet attributed to an opcode.

## 4. FINISH request layout and the call at 0x3b46

FINISH entry: `r0 = req`, `r1 = req_len`, `r2 = out` (descriptor `r4`), `r3 = out_len`. Preconditions: `req_len ≥ 0x1c` and `out_len > 0xf` (0x34f0). Error path writes −21 as a 4-byte status at `out` when `out_len ≥ 4`.

Request header (0x1c bytes; body follows):

| Off | Field | Use on the path to 0x3b46 |
|---|---|---|
| +0x00 | key lo | lookup key |
| +0x04 | key hi | lookup key. Must be nonzero together with +0x08 (0x3556) |
| +0x08 | — | only in the `+0x04 | +0x08 != 0` check |
| +0x0c | recA offset | dropped by shim. If nonzero with +0x10: must be ≥ 0x1c and in body (0x3670–0x3808) |
| +0x10 | recA count | dropped by shim. 12-byte records (0x3744 overflow check) |
| +0x14 | blob offset | `w3 = req + off` if `+0x18 ≠ 0`, else 0 |
| +0x18 | blob length | `w4`. Mode 3: upper bound on B. The blob must be in the body when nonzero (0x36d2–0x37c0) |

Output descriptor `r4` (FINISH `out`):

| Off | Field |
|---|---|
| +0x00 | status out. Written on some exit paths (0x38a0 stores the return value; the 0x3b46 success exit was not traced) |
| +0x08 | out offset. `w5 = r4 + [r4+8]` if `[r4+0xc] ≠ 0` |
| +0x0c | out capacity cell. Copied to the local at `sp+0x1c` (0x3ace) |

Gate: the path to 0x3b46 is taken only when `[r4+8] == 0` or `[r4+0xc] == 0` (0x37e0–0x3800, `beq 0x3a06`). If both are nonzero the function takes the 12-byte record path (0x3828–0x3918 and onward), not the 0x18640 path. Lookup must hit, and `obj+0x48 == 1` (0x3a4e–0x3a52).

### Argument mapping at the call (0x3b46 → shim 0x18c0c → 0x18640)

| 0x18640 arg | Value at the call | Source |
|---|---|---|
| `r0` arg | `*(u32*)obj` | obj table entry (0x3b10) |
| `r1` | `w3 = req+LE32(req+0x14)` if `LE32(req+0x18) ≠ 0`, else 0 | 0x3a8c–0x3ab4, 0x3b44 |
| `r2` | `w4 = LE32(req+0x18)` | 0x3b0e, 0x3b2a |
| `r3` | `w5 = r4 + LE32(r4+8)` if `LE32(r4+0xc) ≠ 0`, else 0 | 0x3ad0–0x3af0, 0x3b2c |
| fifth (stack) | `w6 = &local`, where the local = `LE32(r4+0xc)` | 0x3ace, 0x3b34–0x3b36 |

The shim then calls `0x14cfc(arg)` (0x18c44–0x18c46). This runs after success and failure when `arg ≠ 0`.

## 5. The fifth (stack) argument

It is a pointer to a u32 cell that holds a copy of the FINISH out-descriptor's `+0xc` value. The role depends on the mode:

- **Mode 2** (`arg+4 == 2`): input. `*fifth` must be ≥ B, or the call returns −28 (0x187fc, 0x18820). `w5` must be nonzero, or −28 (0x188dc). Then `*bs = 1`, and `0x16fd4(bs, [arg+0xc], [arg+0x10], 0x14, S, B, w5, fifth)`.
- **Mode 3** (`arg+4 == 3`): not read at entry. On success (0x17068 returns 0), `*fifth = 0` if non-NULL (0x18948–0x18956).

## 6. Conditions tested on the fields before the call

Before the FINISH call (the chain that decides whether it happens):
- `arg ≠ 0` (shim; else −32).
- `obj+0x48 == 1`.
- `req` and `out` layout checks listed in section 4.

Inside 0x18640 (`arg` fields, in order):
1. `arg ≠ 0` and `arg+0x18 ≠ 0`, else −38.
2. `arg+0x10 == 0` and `arg+0xc == 1` and `(arg+4 & ~1) == 2`, else −1000.
3. `S = arg+0x3c ≠ 0`, else −38.
4. `B` vs `C`: `B < C` returns −21. `B == C` continues. `B > C` with `C == 0` does `memset(S, 0, B)`. `B > C` with `C ≠ 0` does a temp-buffer rotate (see the earlier notes).
5. Mode 2 only: `*fifth ≥ B`, `w5 ≠ 0`.
6. Mode 3 only: `B ≤ w4` (0x1882e), `w3 ≠ 0` (0x18858).

**No check compares B, or C, with `arg+0x40`.**

## 7. Findings (static; not runtime-verified)

1. **Heap overflow candidate, `S` capacity.** `memset(S,0,B)` and `memcpy(S+(B−C), tmp, C)` write up to B bytes into a buffer of `cap` bytes (0x200 on the lazy path). B is `L/8`, where L comes from `*(arg+0x18)+4`. The request-side upper bounds (mode 3: `req+0x18`; mode 2: out capacity) do not compare against `cap`. Reachable if L can be set large. **Source of L is not traced.**
2. **Append drives C past cap.** 0x185f6 adds the full `n`. When `n > cap − C`, the copy is truncated but `C` is not. The next append computes `cap − C` as an unsigned wrap (0x22238 `movls`), so `k = n`, and it writes at `S + C` past the buffer. Bounded only by `C + n ≤ B`.
3. **Teardown leaves dangling pointers.** `0x14cfc` calls `0x14358` (→ `0x1cea8`, indirect dispatch, presumed free) on non-NULL fields at +0x18, +0x24, +0x2c, +0x34, +0x3c, +0x48, +0x50, +0x58, +0x5c, +0x60, +0x78. It does not clear them. If the handle stays in the table after FINISH, a second FINISH or UPDATE on it uses freed `S` and `bs`. **Not checked:** whether FINISH removes the table entry, and whether `0x14358` is free.
4. **Record blob dropped.** Both shims discard `r0/r1` (`req+off`, `count`). The FINISH and UPDATE callers both pass it. Either the shim prototype is mismatched, or the record blob is meant for a different variant. Worth checking against the 0x3918 path.
5. **Slot layout mismatch** (section 2). Insert writes key at slot−8/−4. Lookup and occupancy read slot−0x10/−0xc. Possible dead table.
6. The temporary-buffer leak from the earlier notes still stands.

## 8. Open items

- Who creates `obj` and `arg`, and sets `bs` (L), `arg+4` (mode), and `arg+0xc`/`arg+0x10`. Candidates: insert callers 0x550c, 0x5946, 0x7876.
- Identity of `ctx` (global cell behind `ctx+0x1f0`).
- Semantics of 0x16fd4, 0x17068, 0x16918, 0x15358, 0x14cfc, 0x14358/0x1cea8.
- Whether FINISH (or the 0x3ba6 branch) removes the handle.
- Whether the 0x3c-side writes at 0x9460 are the same object.

Environment note: `capstone` lives in the user site-packages, so `python3 -I` cannot import it. The scripts were run from `/tmp/claude-audit` as `python3 /tmp/km-audit/kdis.py …`. Running from `/tmp` picks up `/tmp/dis.py`, which shadows the stdlib `dis` module.
