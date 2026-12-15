# keymaster_dev.elf: function containing 0x9460 (the 0x20-byte buffer init)

Static analysis only (capstone; nothing executed). Text VA = file offset − 0x3000. RW data: file 0x30080 ↔ VA 0x2e000. Thumb throughout. Builds on [[function-0x18640-notes.md]] and [[keymaster-finish-dataflow-2026-12-09.md]]. Companion to [[keymaster-heap-overflow-lead-2026-12-09.md]].

## Summary

| # | Question | Answer |
|---|---|---|
| 1 | Entry of the function containing 0x9460 | **0x9400** (`push.w {r4-r8,sb,sl,fp,lr}`, `sub sp,#0x14`). Epilogue `pop.w` at **0x98ca**, result in r0. |
| 1 | Direct `bl` callers of 0x9400 | 0x9c74, 0x9cd2, 0x9f16, 0xa030. All four are inside **0x9b58** (AES update dispatcher, epilogue 0xa4a6). |
| 1 | Caller of 0x9b58 | No `bl`/`b` in code refers to 0x9b58. Its only reference is a data word, so it is an **AES vtable slot**: record at VA 0x32738 (alg 0x20), slot +0xc = VA 0x32744 = `0x9b59`. Reached from **0xe7b0** (`blx r6`) inside **0xe758**, which is called from **0x498e** inside **UPDATE 0x3fd8**. |
| 2 | Operation | **UPDATE (cmd 0x111)** on an **AES** object, block mode **ECB or CBC**, purpose **ENCRYPT (0) or DECRYPT (1)**, padding **PKCS#7 (0x40)** on the path into 0x9400. Inferred from comparisons (section 4). |
| 3 | Where bit length comes from | 0x9400 and 0x9b58 **never read `[ctx+0x18]`**. The key size lives in the parsed parameter block at `+0x68` (KEY_SIZE, bits), which the generate and import backends read. The `+0x18 → +4 → /8` chain belongs to the **0x18640** object, whose setter is still unknown. |
| 3 | Can 0x9400 exceed the 0x20-byte buffer? | **No, for the paths traced.** Each copy into `S` is guarded: a buffered copy runs only when `C+len ≤ 15`; a block-fill copy runs only when `C ≤ 15` (0x94a6–0x94a8). Every call writes at most 16 bytes into `S`. (Section 2.) |
| 4 | Accepted key sizes | GENERATE and IMPORT share the tag validator `0xfa44`. **AES: 128/192/256. EC: 224/256/384/521. RSA: no set found (only low-2-bit check). HMAC: not resolved.** Details in section 6. |

## Corrections to earlier notes and to the brief

- **"Same context layout as 0x18640" is only partly true.** The offsets `+0x3c` (buffer), `+0x40` (cap) and `+0x44` (count) coincide. The meanings of other fields differ. Here `+0x04` is the **purpose** (0 = ENC, 1 = DEC; `cmp #1` at 0x9be8). In 0x18640 it is the **mode** (2 or 3). Here `+0x08` is the **block mode** and `+0x0c` the **padding**; the 0x18640 notes use `+0x0c` as a `== 1` check. **0x9400 never touches `+0x18`.** These look like two different object types. I have not shown they are the same object.
- **0x9460 is now attributed.** It is the AES ECB/CBC PKCS#7 buffer, reached from UPDATE through the vtable. The lead in [[keymaster-heap-overflow-lead-2026-12-09.md]] ("0x9460 … overflow with small B") is **refuted for this site**. The 0x9400 path cannot overflow its 0x20-byte buffer.
- **Vtable slot mismatch in [[keymaster-legacy.md]] §21.3.** The AES row there gives `entry+0x14 = 0xa8f1`. The data at VA 0x32738 is: `+0x10 = 0xa8f1`, `+0x14 = 0xada9`, `+0x18 = 0xade5` (import, Thumb 0xade4). The RSA, EC and HMAC rows check out. I have not edited that note.

## 1. Function boundaries and callers

- Prologue scan (raw halfwords): lr-pushes at 0x9400 and 0x9b58 are the nearest entries. Bytes at 0x93c4–0x93fe read as a data table. No other lr-push sits between 0x9400 and 0x98ca.
- 0x9400 callers (`graph.py callers 0x9400`): `bl` at **0x9c74, 0x9cd2, 0x9f16, 0xa030**. Each is in the body of **0x9b58** (no prologue between 0x9b58 and 0xa4a6).
- Call setup, same at each site: `r0=ctx(r4)`, `r1=data(r1 of 0x9b58)`, `r2=len`, `r3=flag`, `[sp]=fp`, `[sp+4]=sl`, `[sp+8]=final` (0x9c74 sets 1, 0x9cd2 sets 0).

### 0x9b58 is reached through the AES vtable

Alg-keyed table at VA 0x326f8 (one 0x20-byte record per algorithm, `[alg, fn0..fn6]`). Records present: RSA 1 (0x326f8), EC 3 (0x32718), **AES 0x20 (0x32738)**, HMAC 0x80 (0x32758). AES record, from the data segment:

| Slot | VA | Value | Note |
|---|---|---|---|
| alg | 0x32738 | 0x20 | |
| +0x04 | 0x3273c | 0x9985 | generate (matches notes) |
| +0x08 | 0x32740 | 0x9a05 | not traced |
| **+0x0c** | **0x32744** | **0x9b59** | **0x9b58 (this dispatcher)** |
| +0x10 | 0x32748 | 0xa8f1 | called from FINISH path (see below) |
| +0x14 | 0x3274c | 0xada9 | |
| +0x18 | 0x32750 | 0xade5 | import (matches notes) |
| +0x1c | 0x32754 | 0xaf19 | |

The code that selects the record is `0xde4c` (alg lookup). Its two call sites in the operation handlers:

- **UPDATE path:** `bl 0xe758` at **0x498e** (inside 0x3fd8). In 0xe758: `ldr r6,[r5]` at 0xe78e (alg = `*obj`), `bl 0xde4c` at 0xe792, `ldr r6,[r0,#0xc]` at 0xe7a4, `blx r6` at **0xe7b0**. Calls 0x9b58 with `r0 = obj`.
- **FINISH path:** `bl 0xe5a4` at **0x3e7e** (inside 0x34c8). In 0xe5a4: `ldr r6,[r0,#0x10]`, `blx r6` at **0xe5ec**. This calls slot +0x10 (0xa8f1), **not** 0x9b58.

So UPDATE reaches 0x9400 and FINISH does not. Slot names are inferred from these call sites: +0x0c = update, +0x10 = finish, +0x04 = generate, +0x18 = import. Not verified against the spec.

Function ownership: 0x498e is inside 0x3fd8 (UPDATE, cmd 0x111) because the next prologue after 0x3fd8 is BEGIN at 0x4b9c. 0x3e7e is inside 0x34c8 (FINISH, cmd 0x112), the nearest prologue below it. Command table from [[keymaster-0day-audit-2026-12-09.md]].

## 2. 0x9400: the buffered block update

Arguments (inferred from 0x9400's own use): `r0 = ctx`, `r1 = data` (memcpy source), `r2 = len`, `r3 = flag`, stack0 = `fp`, stack1 = `sl`, stack2 = final flag (`[r7+0x20]`, `eor …,#1`).

State in `ctx`:

| Offset | Use | Where |
|---|---|---|
| `+0x5c` | must be non-NULL, else −38 | 0x940a–0x9414, 0x9442 |
| `+0x3c` | buffer S; if NULL: `S = zalloc(0x20)` (0x144a0), `cap = 0x20` (`str r1,[r4,#0x40]`), `C = 0` | 0x945a–0x946c |
| `+0x44` | C = bytes held. Stored at 0x946c (0), 0x9492 (`C+len`, only when ≤ 15), 0x9512 (16, transient), 0x957a and 0x9672 (remaining count, not range-checked), 0x959a (`len & 0xf`) | 0x946c, 0x9492, 0x9512, 0x957a, 0x959a, 0x9672 |

Logic:
1. `C + len ≤ 15`: copy `len` bytes to `S+C`, `C += len` (0x946e–0x9492).
2. Otherwise, if `C ≠ 0`: copy `16 − C` bytes to `S+C` (0x947e, `rsb r1,r2,#0x10`). Process full blocks (0x16e70/0x16d18/0x16f04, key-schedule arguments from `+0x20`/`+0x24`, not traced). Then copy the tail `len & 0xf` bytes to `S+0` (0x9584–0x9596).
3. Output count `*sl` is set to `len` on the buffered path (0x9494). `*fp = 0` on success.

### Why the 0x20 buffer is safe

All writes into `S` go through `0x144d4`, which copies `k = min(r1, r3)`:
- Buffered copy (0x9472–0x9486): runs only when `C + len ≤ 15` (`cmp r1,#0xf; bhi` at 0x9472–0x9474), so `r3 = len` and `k ≤ 15`.
- Block-fill copy (0x94a2–0x94b4): runs only when `C ≠ 0` and `C ≤ 15` (`cmp r2,#0xf; bhi 0x94b8` at 0x94a6–0x94a8). Then `r1 = 16 − C` and `k ≤ 16 − C`. Writing at `S+C` ends at byte 16.
- Tail copy (0x956c–0x9596): `r1 = 0x10`, so `k ≤ 16`. The `0x956c` copy writes `min(16, remaining)` at `S+0`.
- A stored `C` above 15 (from 0x957a or 0x9672) skips the block-fill copy, because the guard at 0x94a6 fails. It is not used as a copy size.

So each call writes at most 16 bytes into `S`, and the 0x20 allocation is not exceeded on these paths. This relies on the guards, not on a proven invariant. The "bound 0x10−C" in the brief is the right bound for the block-fill copy.

Caveat: the buffered-path guard `C + len ≤ 15` is an unsigned add. A very large stored `C` could wrap it. I did not check whether such a `C` is reachable.

## 3. How ctx+0x18 / key bit length is set, and whether it can exceed 0x20

- **0x9400 and 0x9b58 never read `[ctx+0x18]`.** Checked by grep: all r4-relative offsets used by 0x9b58 are `+0x0c, +0x20, +0x24, +0x28, +0x2c, +0x30, +0x38, +0x3c, +0x40, +0x44, +0x5c` (plus `+0x04`, `+0x08`). `+0x18` appears only with other base registers.
- **Where the size is:** the validated parameter block, `+0x68` = KEY_SIZE in bits (`ldr r2,[r0,#0x68]` at 0x1018a; RSA reads it as a byte at 0x100be). The AES generate backend 0x9985 reads it at 0x998c and 0x99ba. The AES import backend 0xade4 reads it around 0xadfa–0xae28 and requires `M == KEY_SIZE/8` (from [[keymaster-legacy.md]] §13.2).
- **The 0x18640 chain** (`bs = [arg+0x18]`, `L = [bs+4]`, `B = L/8`) belongs to the FINISH path via 0x18c0c. Its setter is untraced. That object's `+4` means mode 2/3, which conflicts with the AES object's purpose field.
- **Exceeds 0x20?** For the 0x9400 object: **no**, the buffer logic caps writes at 16 bytes and the size field is not read. For the 0x18640 logic, which uses `B = KEY_bits/8` as its bound: AES-256 gives B = 0x20 (fits exactly). EC-384 (B = 0x30) and EC-521 (B = 0x41) exceed 0x20, and RSA sizes (B = KS/8) are unbounded in the sets I traced. Whether such keys reach the 0x18640 object is unknown.

## 4. The operation (inferred from comparisons, not run)

Dispatch in 0x9b58 (`r4 = obj`, the AES record's object):

| Field | Test | Meaning used |
|---|---|---|
| `+0x5c` | non-NULL (0x9b88–0x9b8c) | engine / ops pointer; NULL → −38 (0x9bc2) |
| `+0x04` | `== 1` → decrypt branch (0x9be8); else `cbnz` → error (0x9cf4) | purpose: 0 = ENC, 1 = DEC (matches the purpose set in [[keymaster-legacy.md]] §12.1) |
| `+0x08` | `0x20` → 0x9d06 (GCM-like path); `3` → 0x9d16 (CTR-like); `1` or `2` → the 0x9400 call sites | block mode: 1 = ECB, 2 = CBC, 3 = CTR, 0x20 = GCM (matches notes' `{1,2,3,0x20}`) |
| `+0x0c` | `== 0x40` → 0x9400 (0x9c50–0x9c58, 0x9cb0–0x9cb4); `== 1` → other path (0x9d6c, 0x9f4a) | padding: 0x40 = PKCS#7, 1 = none (notes' `{1..5,0x40}`) |

The two 0x9400 call sites in the ECB/CBC path:
- **0x9c74** (`final = 1`): purpose 1 (DECRYPT), ECB/CBC, PKCS#7. (Why `final` differs by purpose is inferred, not traced.)
- **0x9cd2** (`final = 0`): purpose 0 (ENCRYPT), ECB/CBC, PKCS#7 (0x9c9a → 0x9cb0 path).

**0x9f16** and **0xa030** also call 0x9400, from other branches of 0x9b58 that I did not gate in full (0x9f16 sits before the `cmp #1` at 0x9f4a). Treat them as "ECB/CBC (or padding NONE) update" until traced.

Operation: **UPDATE (0x111)**, AES, ECB or CBC, ENC or DEC, PKCS#7. The UPDATE handler reaches this through 0x498e → 0xe758 → 0xe7b0, but only when the word assembled at 0x4900–0x4912 is not 1 (`cmp lr,#1` at 0x4916 sends ==1 to 0x1b548 instead). The FINISH path (0x3e7e → 0xe5a4) uses the +0x10 slot, not 0x9400. Its gate is untraced.

## 5. Other items

- **Object creation:** the AES object (alg at `+0`) is probably created by BEGIN (0x4b9c). It calls the validator `0xe460` at 0x5814. Not traced.
- **0x498e argument mapping:** `r0 = sb + r5` (0x4986), `r1` = assembled word (0x498a). `r2`/`r3` not traced.
- **Teardown:** the 0x9400 buffer `S` is never freed in these functions. In 0x9b58, `[ctx+0x2c]` is freed (`bl 0x14358` at 0x9bde) when the helper at 0x9ba6 (`bl 0x16e68`) returns NULL and `[ctx+0x38]==0` (alg 0x20 path). The pointer is not cleared on that path.

## 6. Accepted key sizes (GENERATE 0x108 and IMPORT 0x10b)

Both handlers call `0x10868`, which calls the tag validator **`0xfa44`** (`bl` at 0x108de; `0x10868` callers are 0x1b66 in GENERATE 0x1810 and 0x1333e in IMPORT 0x12edc). All size gates below sit inside 0xfa44's body (no prologue between 0xfa44 and 0x10868), so they apply to both. I did not verify that IMPORT reaches them on every path.

| Alg | Branch (validator) | Accepted KEY_SIZE (bits) | Failure |
|---|---|---|---|
| **AES 0x20** | `cmp alg,#0x20` at 0x10156 → 0x10180–0x1019a | **128 (0x80), 192 (0xc0), 256 (0x100)** | "Key size not allowed" → **−6** (0x101a6–0x101ae) |
| **EC 3** | `cmp alg,#3` at 0xff22 → 0xff44–0xff62; `> 0x208` → 0x102fe | **224 (0xe0), 256 (0x100), 384 (0x180), 521 (0x209)** | → 0x10308 → **−6** (mvn #5 at 0x10318) |
| **RSA 1** | `cmp alg,#1` at 0xff18 → 0x100a8 | No set found. `ldrb [ctx+0x68]` (0x100be), `tst #3`, must be 0 (else → 0x1059c). Output is sized as `3·(KS/8)+0x18` in the generate backend 0xaf3c. **Unresolved.** | low-2-bit fail → −6 (0x100b6) |
| **HMAC 0x80** | alg > 0x7f → 0xff14 → 0xff62 (`cmp #0x80`) | Not traced past 0xff68. Prior notes use 0x80/0x100 for import. **Unresolved.** | |

Reading of these tables:
- 0x10180–0x1019a is the AES gate; it reads a word (`ldr r2,[r0,#0x68]`).
- For EC the gate at 0xff40 reads a word from the same field.
- RSA reads a byte, which is a weaker check. Only the low byte is tested for `& 3`. Larger RSA sizes are not rejected in the visible branch.

## 7. Open items

1. Who creates the AES object and sets `+4`, `+8`, `+0xc`, `+0x5c`. Candidates: BEGIN 0x4b9c (`bl 0xe460` at 0x5814).
2. Why 0x498e is gated by `lr != 1` (0x4916), and what 0x1b548 does.
3. Full gate for FINISH 0x3e7e (the 0xe5a4 path).
4. Whether the 0x9b58 AES object and the 0x18640 `arg` are the same type. The `+4` meaning differs (purpose vs mode).
5. RSA and HMAC accepted KEY_SIZE sets. Continue from 0x100a8 (RSA) and 0xff68 (HMAC).
6. Full gates for 0x9f16 and 0xa030.
7. Runtime check (not done): send UPDATE 0x111 on an AES ECB/CBC PKCS#7 handle with lengths 1–17 across calls, and check that no write to the 0x20 buffer passes byte 16. Also check whether `C` can be stored above 15 at 0x957a or 0x9672 and then wrap the `C+len` guard.

## Method and tools

Static only. Scripts in `/tmp/claude-audit`: `sweep.py` (linear sweep that skips invalid halfwords), `refs.py` (branch and literal references to given targets), `blxscan.py` (indirect `blx` with preceding `ldr` offset). Existing: `/tmp/km-audit/kdis.py`, `/tmp/km-audit/graph.py` (`bl`-only call graph).

Note: `graph.py` only counts `bl`/`blx` with immediate targets. Vtable calls, `b` tail calls and literal function pointers need `refs.py` or `blxscan.py`. That is how 0x9b58 was found.
