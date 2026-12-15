# keymaster_dev.elf: reachability of the bit-length setter 0xb2ac (entry 0xb2ad)

Static only (capstone linear sweep of the text segment, 71,593 instructions, matching the earlier count; nothing executed). Addresses are VAs. Text VA = file offset − 0x3000. Data VAs are mapped through the PT_LOAD segments (0x326f0 is file-backed in the RW segment at file offset 0x34770, not in text). Scratch scripts are in `/tmp/km-reach` (outside tz-research). Builds on [[keymaster-bitlength-setter-2026-12-09.md]], [[keymaster-accum-path-2026-12-09.md]], [[keymaster-finish-dataflow-2026-12-09.md]].

"Verified" means re-read in this pass (disassembly or dumped bytes). "Open" means not established here.

## Summary

| # | Question | Answer |
|---|---|---|
| 1 | Table | Not a flat table at 0x326f0. Four 8-word groups at **0x326f8, 0x32718, 0x32738, 0x32758** (stride 0x20), keyed by algorithm: **1 (RSA), 3 (EC), 0x20 (AES), 0x80 (HMAC)**, 7 handler slots each. Reached through the global pointer at **0x6b094** (= 0x326f8). Selector = leaf **find_group 0xde4c**. Six callers. |
| 2 | Who selects 0xb2ad | Slot 1 (+0x08) of the RSA group. The only load of slot 1 is at **0xf9ea/0xf9f0** in parser B **0xf948**, which is called only from **BEGIN 0x4b9c** at **0x56ac**. Selection key is `rec[0]`, stored at **0xeb74** from `[lr+0x14]` inside the stage-1 loop of **0xe7ec**. It selects RSA iff that value is **1**. |
| 2b | Source of L | **L = LE32(blob + [blob+0x84] + 4) << 3**, stored at **0xb324** into `[rec+0x18]+4`. blob = `ctx + [ctx+8]` (0xf994). On the BEGIN path, ctx = `[P+0]` (an object pointer, not the request buffer) and `[P+8]` comes from `[fp+0x130]` (0x5624). **L is not a field of the BEGIN request header.** It is read from the object's data. How that data is filled is **open**. |
| 3 | rec vs handle object | The BEGIN insert value is **O = [sp+0x28]**, not rec. On the parser-B path, **O[0] = rec** (verified address math, 0x5634–0x5638) and **O[4] = 0x84** (0x56be–0x56ce). The handle insert is at **0x5946** (verified). UPDATE and FINISH then require **O+0x48 == 1**, and **BEGIN's parser-B path never writes that byte**. So append 0x184c4 and core 0x18640 are **not reached** from this object as traced. They are reached only through the other path (see §3c). |

Corrections to earlier notes are listed in §5.

## 1. Dispatch table and selector

### 1a. Layout (verified by dump)

The RW pointer at **VA 0x6b094** holds **0x326f8**. The first two words of the area, at **0x326f0** and **0x326f4**, are not part of the group table. They point to the strings **"finger"** (0x2ca65) and **"iris"** (0x2ca6c), which are biometric-type names used by the lookup at 0x218ec. The notes' "dispatch table at 0x326f0" was therefore off by 8 bytes.

Each group is one key word followed by 7 handler pointers (Thumb addresses, bit 0 set):

| Group header | Key (alg) | slot 0 (+4) | slot 1 (+8) | slot 2 (+0xc) | slot 3 (+0x10) | slot 4 (+0x14) | slot 5 (+0x18) | slot 6 (+0x1c) |
|---|---|---|---|---|---|---|---|---|
| 0x326f8 | 1 (RSA) | 0xaf3d | **0xb2ad** | 0xb56d | 0xb6fd | 0xc411 | 0xc465 | 0xc78d |
| 0x32718 | 3 (EC) | 0xc9f9 | 0xce59 | 0xcf71 | 0xd0c9 | 0xda81 | 0xda9d | 0xdd69 |
| 0x32738 | 0x20 (AES) | 0x9985 | 0x9a05 | 0x9b59 | 0xa8f1 | 0xada9 | 0xade5 | 0xaf19 |
| 0x32758 | 0x80 (HMAC) | 0x10be1 | 0x10c71 | 0x10d01 | 0x10d65 | 0x10f0d | 0x10f3d | 0x11045 |

Slot k is at header+4+4k. 0x32778 is zero. The table is not indexed by a slot number. The caller picks the slot by a fixed offset.

### 1b. Selector: find_group 0xde4c (verified)

```
de4c ldr r3,[pc,#0x28] ; de4e add r3,pc      -> r3 = 0x6b094 (global pointer)
de50 ldr r2,[r3]                              -> r2 = 0x326f8 (table base)
de52 add.w r3,r2,#0x60                        -> r3 = 0x32758 (HMAC header)
de56 movs r2,#4                               4 headers
de5c-de6e loop: ip=[r3] (key); r3-=0x20; if ip==r0 → r1 = header (adds r1,#0x20 at de70); else reset r1=0
de72 mov r0,r1 ; bx lr                        -> returns header pointer, or 0 if no key matches
```

Input r0 = algorithm. The header is the group. The function does not test purpose, digest or padding.

### 1c. Call sites (all six, verified)

| Caller | Enclosing function | Slot loaded | What it does |
|---|---|---|---|
| **0xf9e2** | parser B **0xf948** (sole caller 0x56ac in BEGIN) | **slot 1, `ldr r3,[r0,#8]` 0xf9ea; `blx r3` 0xf9f0** | args r0=blob (r6), r1=rec (r5). Only path that reaches 0xb2ad. |
| 0xe472 | validator **0xe460** (callers 0x341e, 0x5814 in BEGIN) | slot 4, `ldr r1,[r0,#0x14]; blx r1` 0xe47a–0xe47e | obj arg r0=r4 |
| 0xe5d2 | **0xe5a4** (caller 0x3e7e) | slot 3, `ldr r6,[r0,#0x10]; blx r6` 0xe5e4–0xe5ec | 5 args |
| 0xe792 | **0xe758** (caller 0x498e) | slot 2, `ldr r6,[r0,#0xc]` 0xe7a4 | 6 args |
| 0xe410 | **0xe3b8** (caller 0x13c1a) | slot 6, `ldr.w ip,[r0,#0x1c]; blx ip` 0xe422–0xe428 | 4 args |
| 0x10908 | validator wrapper **0x10868** (callers 0x1b66 in the GENERATE span, 0x1333e in the IMPORT span) | slot 5, `ldr lr,[r?,#0x18]; blx lr` 0x10992–0x109ac | header kept at [sp+0x1c] |

Slot 0 (+4) has no loader in this pass. Only the caller at 0xf9e2 uses slot 1.

## 2. Request path to entry 0xb2ad

### 2a. Chain (verified unless marked)

1. Op dispatch: **0xdfc** `b.w 0x4b9c` (BEGIN). The op-code test that reaches 0xdfc is **open**.
2. BEGIN 0x4b9c: `cmp sl,#0x18` (0x4bcc) requires input length ≥ 0x18. P = sp+0x30 is memset to 0x6c bytes (0x4bc8).
3. BEGIN decodes the request as LE32 fields (decoded below), then two parsers are reachable: parser A **0x18ca4** (bl at 0x5410, allocates a 0x84 rec from the pool, rec+0 = 1, rec+4 = arg0) and parser B **0xf948** (bl at 0x56ac).
4. Parser-B path: 0x5450 → `bl 0x1b478` with r0 = &P at **0x5458**. 0x1b478 requires `[P]`, `[P+0xc]`, `[P+0x54]` and `[P+0x60]` nonzero, copies `P+4 = [ctx+0x15c]` and `P+8 = [ctx+0x158]`, then serializes into the pool. `beq` at 0x5462 → **0x5604**.
5. 0x5604 block (verified): `obj=[sp+0x28]`; `obj[0] = [sp+0x84] + [sp+0x8c]` (pool + cursor) at 0x5634–0x5638; `obj[4] = cursor` at 0x562c; `P+8 = [fp+0x130]` at 0x5624 (fp is reloaded many times in BEGIN; the value on this path is not pinned).
6. `bl 0xf948` at **0x56ac** (verified arg decode below).
7. Parser B 0xf948 (verified): `ip=[P+0]`, `r4=[P+8]`, `r6=ip+r4` (blob). `bl 0xe7ec(r0,r1,r2,r3=blob, [sp]=rec)` at **0xf99c**. If it returns 0 (0xf9a2 `cbz`), then `key = [rec+0]` (0xf9dc), `find_group(key)` (0xf9e2), `blx slot1(blob, rec)` (0xf9f0).

### 2b. Request layout as consumed by BEGIN → parser B (verified decode)

BEGIN's `r5` is the request buffer (0x4b9c; `ldrb` from `[r5,#n]`). Bytes are assembled little-endian at the call sites.

| Request offset | Field | Consumed as | Where |
|---|---|---|---|
| min length 0x18 | total input | `cmp sl,#0x18` | 0x4bcc |
| **+0x04 LE32** | arg0 (mode) | parser A r0 (0x5410 path); parser B r0 = **r0 = LE32(+4)** (orr chain 0x566e–0x5676) | → rec+4 at **0xe810**; membership test at 0xe814–0xe836 |
| **+0x10 LE32** | data offset | parser B r1 = `r5 + LE32(+0x10)` (0x56a8, orr chain 0x5698–0x56a2) | stage-1 data base; stored `[sp+0x30]` (0xe7fa) and reloaded as `sb` (0xe864) |
| **+0x14 LE32** | entry count | parser B r2 = LE32(+0x14) (orr chain 0x568a) | stage-1 loop counter `r5` (0xe842; `subs r5,#1` at 0xeb42) |
| +0x18 | 5th argument (`sl`, stacked at 0x5696) | not traced | |

Stage-1 0xe7ec (verified where noted):
- **Membership test** (0xe812–0xe836): `r1 = arg0`; loop over `[blob+4k]` for k < `[blob+0x10]`. `r8 = 1` if found, else 2 (stored at `[sp+0x10]`, 0xe83c). The consumer of `[sp+0x10]` is **open**.
- **Loop**: `str r4,[r6]` at **0xeb74** stores `r4 = [lr+0x14]` (0xeb6e), where `lr` is the current entry. `lr` is reassigned inside the loop at 0xe92e, 0xe9c8 and 0xea30, so the stored value is the last processed entry's +0x14 word. **Open**: the entry stride and which tag is +0x14.
- `cmp r4,#0x7f` at 0xeb72 is placed after the store and does not affect it.
- The key that the selector uses is therefore **the value the stage-1 loop wrote last**, not a fixed header field. An RSA selection needs that word to equal **1**.

### 2c. Purpose, digest, padding

- Purpose: only the mode membership test above. Not used for the slot choice.
- Digest and padding: no test on this path (0xf948 → 0xe7ec → 0xf9e2). Not established.
- Key size: no `#0x68` operand in 0xe7ec–0xf9ff or 0xb2ac–0xb4a0 (checked by sweep). L is not derived from `KEY_SIZE` on this path (see §4).

### 2d. Where L comes from (verified formula, source open)

Setter 0xb2ac (verified):
```
b2d4-b2e0 alloc 0x28 (144a0), rec+0x18 = struct   (b2dc)
b2ec r8 = [r5+0x84]                                 r5 = blob
b2f4 r1 = r8+4 ; r6 = r5+r1                         bytes at blob+[blob+0x84]+4
b2fc-b31c fp = LE32(r5+r1)
b320 r0 = fp << 3                                   L
b324 str r0,[lr,#4]   lr = [rec+0x18]               [rec+0x18]+4 = L
```

So **L = LE32(blob + [blob+0x84] + 4) << 3**, with **blob = ctx + [ctx+8]**. Two indirections: `[blob+0x84]` is a data-held offset, and the LE32 is read at blob + that offset + 4. Nothing in the code read here writes `blob+0x84` (grep for `#0x84`: only cursor math at 0xf988 and reads). So it is data, not a value computed by the parser.

Where ctx and blob live on the BEGIN path:
- `ctx = [P+0]` is an **object pointer**. 0x1b478 reads it as `[ctx+0x15c]` and `[ctx+0x158]`, so it is not the request buffer.
- `[P+8]` on this path is `[fp+0x130]` (0x5624). The source of `[P+0]` was not traced in this pass.

**Open**: which request (GENERATE, IMPORT or an earlier BEGIN) fills ctx+[ctx+8] with the 0x84-based blob. The earlier notes' ctx object (allocated in 0x18e10, 0x20c bytes) may be the same object, but that is not confirmed here.

## 3. Insert value, rec, UPDATE and FINISH

### 3a. Insert and the handle object (verified)

- **Parser-B path** (after 0xf948 returns 0 at 0x56b0): 0x56be → 0x5850 → 0x591a → insert **`bl 0x14120` at 0x5946**, with `r2 = [sp+0x28]` loaded at 0x5920 (no `r2` write in 0x5920–0x5946). Handle is returned in r0:r1 and stored at `obj+0x38/0x3c` (0x598c, verified) and to the output (0x594e–0x5980). This path is taken only if the bounds checks at 0x56d8–0x570c pass (`bls` to 0x5850); otherwise 0x5710 → 0x5748 with no insert.
- **Parser-A path** (0x541a `beq` → 0x5504): insert **`bl 0x14120` at 0x550c** with `r2 = [sp+0x28]`. Handle nonzero → 0x5550 → `strd` at 0x5568 (+0x38/+0x3c), **`strb` at 0x5572 sets `obj+0x48 = 1`**.
- `obj = [sp+0x28]` comes from `bl 0x5da4` (0x5382), which returns the result of 0x158ec. That function lazily creates a 0x3000-byte global pool (0x158ec, `mov.w r0,#0x3000` at 0x1591a). **O is an entry from that pool, not rec.**

### 3b. Is the insert value equal to rec?

- **No.** The inserted value is O (a pointer). The object found by the lookup is O.
- **On the parser-B path, `*O == rec`:** O[0] = pool + cursor at 0x5638, which is the rec that parser B then allocates at the same cursor (the cursor is not changed between 0x5604 and 0x56ac; no store to sp+0x84/sp+0x8c in 0x5604–0x5950, only `sp+0x28`). O[4] = 0x84 (0x56ce).
- **On the parser-A path, `*O` is not traced**: 0x5504–0x5586 never store to `[O]`. Parser A returns status only; its rec is at pool + cursor and is not stored into O.

### 3c. UPDATE and FINISH reach append 0x184c4 / core 0x18640?

- UPDATE 0x3fd8 → lookup 0x1425c at 0x4528 → `obj=r6`; **gate `ldrb [obj+0x48]; cmp #1; bne 0x4696` at 0x4534–0x4538 (verified)**; `arg=*obj` at 0x45da; shim 0x18c58 at 0x4628 (verified); append at 0x18c82 (verified caller list).
- FINISH: shim 0x18c0c, called only at **0x3b46**. In the op function around 0x3a40 (lookup at 0x3a40, `obj` saved at 0x3a5e). **Gate `ldrb.w [obj+0x48]; cmp #1; bne 0x3ba6` at 0x3a4e–0x3a54 (verified)**; `arg = *obj` at 0x3b10 (`ldr r2,[ip]`); shim returns −32 if arg = 0 (0x18c16 `mvn r5,#0x1f`, skipped by `cbz` at 0x18c1a); core **0x18640** at **0x18c2c** (verified).

**Result for the BEGIN parser-B object O:**
- `O[0] = rec` holds (§3b).
- `O+0x48` is **never written by BEGIN on that path** (the only BEGIN writer is 0x5572, on the parser-A path). Two `strb` writers exist in the whole text: 0x5572 and **0x7974** (`strb sl,[r0,#0x48]!`, inside the function starting at **0x7008**, not BEGIN, value of `sl` not traced). Word and strd writes covering 0x48 were checked; none in BEGIN.
- So UPDATE and FINISH on the parser-B handle **fail the flag gate** and go to 0x4696 / 0x3ba6, unless the object was pre-set to 1 by the allocator or by 0x7008. Neither was found. **Conclusion: append and core are not reached from the parser-B handle as traced.**
- On the parser-A path the flag is set, but `*O` is not known to be rec, so the append argument is not established.

## 4. Relation to the earlier notes

- The setter L formula in the earlier note (`L = LE32(ctx+[ctx+0x84]+4) << 3`) is confirmed. The ctx is the blob (`[P+0]+[P+8]`), not the request buffer.
- The earlier claim that L is a KEY_SIZE/bit count from the RSA modulus is still unsupported: neither setter reads `ctx+0x68`.
- BEGIN's insert value is O, not rec. `*O == rec` holds on the parser-B path only.

## 5. Corrections to earlier notes

1. **"Dispatch table at 0x326f0"**: the groups start at **0x326f8**. 0x326f0/0x326f4 are biometric name pointers ("finger", "iris").
2. **"Selector not traced"**: now traced. Selector 0xde4c, base at global 0x6b094, keyed by algorithm.
3. **"Path A conditional"**: the setter is reached from BEGIN parser B when stage-1 leaves `rec[0] == 1`. The condition is now the stage-1 loop result, not an open table index.
4. **"Insert value = rec"** (implied in the accum note): false. Insert value is O; `*O == rec` only on the parser-B path.
5. **"+0x48 = 1 set on the BEGIN object"**: true only on the parser-A insert path (0x5572). Not on the parser-B path.

## 6. Open items (what would settle them)

1. **Stage-1 entry layout in 0xe7ec**: stride and tag position for entries walked from the data pointer `req+LE32(+0x10)` (count `LE32(+0x14)`), and which entry is processed last. This decides whether the request can set `rec[0] = 1`.
2. **Source of `[P+0]` (ctx) and `[P+8]`**: which op fills ctx+[ctx+8] with the 0x84-based blob (GENERATE 0x1810 span, IMPORT 0x12edc span, or BEGIN itself). This decides whether the bit length is request-controlled.
3. **`[O+0x48]` on the parser-B object**: check whether 0x7008 (the function containing 0x7974) runs on the same object, and whether the allocator 0x1545c initializes the byte to 1. If not, UPDATE and FINISH never reach append or core for this handle.
4. **Op code for 0xdfc → 0x4b9c** (BEGIN) and the branch that reaches the 0x5424 block.
5. **Consumer of `[sp+0x10]`** (membership result 1/2 from 0xe83c).
6. **0x13c1a caller** (the GENERATE/IMPORT caller of 0xe3b8) and slot 0 loader (not found).
7. **Runtime check** (not done): BEGIN with a params blob whose `[blob+0x84]` offset points at 0xFFFFFFF8-scale values, then UPDATE with n summing past 0x200.

## 7. Method notes

- Table found by dumping VA 0x326f0 through the PT_LOAD map (text-only mapping gave zeros). The code reference was found by PC-relative resolution (`ldr rX,[pc,#k]` + `add rX,pc`), not by a literal to 0x326f8 (no such literal exists).
- Linear sweep: `/tmp/km-reach/scripts/sweep.py` (71,593 instructions). Run with `python3 -I`. `/tmp/dis.py` exists in `/tmp`, and it shadows the stdlib `dis` module when Python is run from `/tmp`. Scripts were run from `/tmp/km-reach` with `sys.path` set explicitly.
