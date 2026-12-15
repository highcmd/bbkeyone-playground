# QSEE IPC / shared-buffer layer in tz_dev (AArch64 kmod), static audit — 2026-12-09

Scope: read-only static analysis of `artifacts/extracted/tz_dev.elf` (AArch64 EXEC, static, stripped,
no section headers). Read first: `ta-milestone-2026-12-09.md`, `keymaster-hmac-provider-2026-12-09.md`.
Nothing under `tz-research/` was modified. Helpers live in `/tmp/claude-audit/scripts/`
(`tzdis.py`: LOAD-segment VA→file mapping + capstone AArch64 disassembly; `xref.py`: BL/B and
absolute-pointer xref scan). Dumps are in `/tmp/claude-audit/out/`.

Addresses are VAs. Function starts are as given in the task unless noted. No symbols were available,
so every role below is inferred from code.

## Bottom line

- **Write possible? No write primitive shown.** Every NS-controlled length, count, index and pointer I traced
  reaches a bounds or overflow check before a TZ-side write or an NS-side write. The output-descriptor
  path, the only one that writes to NS memory, is validated per descriptor by the validator.
- **Two candidate defects in the page-bitmap predicates** (F1, F2 below). Both are read-side. They can make a
  range that touches secure memory count as allowed. Neither has a demonstrated write. Reachability from NS
  is not established.
- **Corrections to the task premises** (see §6): `0x86546f98` is a predicate, not a copy helper. The arginfo
  values are not literal immediates in code; they are nibble-packed counts. `0x8006` is rejected as too large.
  No SMC vector was located.

## 0. Segment map (from LOAD headers)

| VA range | Flags | Role |
|---|---|---|
| `0x86500000–0x86508568` | R E | early text |
| `0x86540000–0x865e4100` | R E | main text (dispatcher, parser, validator, bitmap, realm helpers) |
| `0x865e5000–0x865f8600` | RW | rodata/jump tables (`0x865ea000`, `0x865ef000`, `0x865ff000` pages) |
| `0x865f9000–0x86651480` | RW | globals: bitmap `0x8661bc54`, realm ptr `0x865ff0f8`, bitmask `0x8661c03c` |
| `0x86616000` page | RW | global ptr `0x866166e0` (= `[0x86616000+0x6e0]`), the runtime QSEE context |

Static file contents of the relevant globals:

| Address | File value | Meaning |
|---|---|---|
| `0x8661bc54` (512 B, 1 MB granule) | all zero | page-section bitmap; runtime-filled |
| `0x865ff0f8` | `0x865fef78` | pointer to realm table (static, in RW data) |
| `0x865fef78` | 0x18-byte records | realm table: `{u32 id @0, u8 flags @4 (bit1 = range entry), u64 lo @8, u64 hi @0x10}`; sentinel `id == -1` |
| `0x8661c03c` | `0x0` | milestone-style bitmask (same bit as in `ta-milestone` note) |
| `0x866166e0` | `0x0` | runtime QSEE context pointer (set at boot) |

## 1. SMC / request entry path

1. **Request callback `0x86584c04`.** Registered through a pointer in a rodata table at `0x865424b0`
   (xref: `ptr-in-data`). It is the only static reference to `0x86584c04`; the SMC vector that reaches the
   table was not found by xref. The callback:
   - takes `w0 = cmd`, `w1 = arg1`, and a request struct pointer `[sp+0x18]`, filled by a function at `0x865422bc`
     (called via `[sp+0x10]` with `w1 = 0x1d`; not analysed further);
   - special-cases `cmd == 0xFFFFFF00` (`cmn w19,#0x100`) and `cmd == 0xFFFFFF01` (`cmn w19,#0xff`);
   - builds seven 0x18-byte records `{ptr, len, attr}` on the stack from the NS struct (attrs 4 and 6,
     stride 0x18, at `sp+0x130…0x1c0`), and checks each one with `0x865884ac` (table-membership wrapper,
     0 = OK) against the table at `0x86616738` (count 7, stride 0x28);
   - calls the dispatcher `0x86582aec` at `0x86584e98` with `w0 = cmd`, `x1 = sp+0x18`.
2. **Dispatcher `0x86582aec`** (single caller: `0x86584e98`). Selects by the signed `w0`:
   - `w0 ∈ [-0xfc, -0xf2]`: jump table `0x865ea000+0xef0` (11 entries, `cmp w11,#0xa; b.hi`).
   - `w0 ∈ [-0x79, -0x1]`: jump table `0x865ea000+0xb28` (121 entries, `cmp w10,#0x78; b.hi`).
   - Anything else goes to the default log-and-error exit (`0x86582bc4`).
   Several handlers take `ptr=[x19]`, `len32=[x19+8]`, and call the validator `0x86588388` with attr 2/3/4.
   Others pass `[x19]`/`[x19+8]` directly to helpers without the validator (§3).
3. **Request parser `0x86586a38`** (reached by tail-call from `0x865882c8`; handler `0x86582cb0`
   at jt0 index 9, `w0 = -0xf3`). Arguments: `x0 = ctx`, `x1 = entry index`, `x2 = cmd`,
   `x3 = NS data pointer`, `x4 = arginfo` (full 64-bit value from `[x19+0x18]`; only bits 0–15 are used).

### 1a. arginfo decoding (the values named in the task)

`0x86586a38` splits arginfo into four 4-bit counts:
`n0 = bits[3:0]`, `n1 = bits[7:4]`, `n2 = bits[11:8]`, `n3 = bits[15:12]`, and requires
`n0+n1+n2+n3 <= 0xc` (`0x86586ac8 cmp x19,#0xc; b.ls`). Otherwise error `-0x5e`.

| arginfo | n0 | n1 | n2 | n3 | total | result |
|---|---|---|---|---|---|---|
| `0x1` | 1 | 0 | 0 | 0 | 1 | accepted |
| `0x22` | 2 | 2 | 0 | 0 | 4 | accepted |
| `0x82` | 2 | 8 | 0 | 0 | 10 | accepted |
| `0xa2` | 2 | 10 | 0 | 0 | 12 | accepted (at the cap) |
| `0x804` | 4 | 0 | 8 | 0 | 12 | accepted (at the cap) |
| `0x8006` | 6 | 0 | 0 | 8 | **14** | **rejected** (`-0x5e`) |

The literal values `0x1`, `0x22`, `0x82`, `0xa2`, `0x804`, `0x8006` do not appear as immediates in
`0x86582aec` or `0x86584c04`. `0xa2` in those functions is an address offset (`add x1,x1,#0xa2`).
The decoding above is the interpretation; the values are not compared directly.

### 1b. Parser flow (`0x86586a38`)

- Index check: `sxtw x14,w1; cmp x14,[ctx+0x18]; b.hs` (`0x86586afc`). Entry = `[ctx+0x20] + idx*16`:
  `{fn @0, arg @8}`; `cbz fn` → error. Then `blr fn` (`0x86586b44`).
- Descriptor-array validation **before** any read from NS memory: `0x86586b8c bl 0x8658850c` with
  `ptr = x24`, `len = total * [ctx+0x60] * 2`, attr 6 (`[ctx+0x60]` is the pointer width, 8 or 4).
- Input descriptors `[0, n0)`: each `{ptr, len}` (stride `2*width`) is checked by `0x865884ec` (attr 4, flags 3)
  at `0x86586c0c`. Output descriptors `[n0, n0+n1)`: checked by `0x8658852c` (attr 6, flags 3) at `0x86586cc0`.
- Descriptor reads: 8-byte mode uses `ldp x,x`; 4-byte mode uses `ldp w,w` (zero-extended).
- Parser scratch array: `0x8658a774` (memset, body verified) zeroes `total*16` bytes at `sp+0xa8`.
- Output marshalling helpers `0x865870dc`, `0x865871cc`, `0x865872c4` write into `sp`/`ctx`
  arrays. Index bounds: `[ctx+0x18]` checked with `cmp/b.hs` or `cmp/b.lo` in each.

## 2. Validation helpers

### 2a. Validator `0x86588388(ptr, len, ctx, attr, flags)`

Return convention (corrected in this pass; an earlier reading had it inverted): **0 = valid, 1 = invalid**
(`cbz w0` on the dispatcher side is the valid-continue path; `cbnz` in the parser is the error path).

- `len == 0` → valid (0).
- `ctx == NULL` or `ptr == NULL` → invalid (1).
- `ptr + len` overflows 2^64 (`cmn x19,x22`, `0x865883c0`) → invalid (1).
- Bit0 of flags: the range must lie inside one active entry of the tables at `ctx+0x278` (count 7, via
  `0x86588324`), `0x86612d68`, `0x86612c50` (both count 7), or the `sid` check `0x8657fcd0(ctx[0x30], …)`.
  Any match → valid.
- Bit1 of flags: the range must lie fully inside one of 6 registered slots at `ctx+0x218` (`{u64 base @-8, u32 len @0}`,
  stride 0x10, `cmp w8,#6`; slots with base 0 are skipped). Containment: `end <= base+len && base <= ptr`.
- No match on the enabled checks → invalid (1).
- Wrappers: `0x865884ec` (attr 4, flags 3), `0x8658850c` (attr 6, flags 3), `0x8658852c` (attr 6, flags 3,
  per descriptor). `0x865884ac` is a different wrapper: table-only check, 0 = OK.

### 2b. Table helper `0x86588324(tbl, count, start, len, mask)`

Entries of stride 0x28: flags `@0x18` (`(flags & mask) == mask`), `base @0x8` (base 0 → skipped),
`size @0x10`. Match iff `start+len <= base+size && base <= start`. Returns 1 on a match.

### 2c. Page bitmap predicates (global `0x8661bc54`)

Granule: 1 MB (`lsr #20`); bit set = restricted (**inferred** from how `0x86546f98` uses it). Verified by bodies:

- `0x8657a394(start, w1 = len32)`: returns 1 if **any** section in `[start, start+len)` is set.
  Returns 0 on zero length or if `start+len` wraps (`cmp x11,x8; b.ls`).
- `0x8657a3f8(start, w1 = len32)`: returns 1 only if **every** section in the range is set. Returns 0 otherwise,
  including on wrap.

### 2d. Realm-range lookups (table pointer from `0x865ff0f8`)

- `0x86546cb4(tbl, lo, hi_incl)`: sentinel-terminated walk (`id == -1`) over entries with flags bit1; returns 1 when
  `[lo, hi]` is covered by a range entry (one-sided test when `hi == 0`). Used by the strict gate `0x86546f98`.
- `0x86546c28(tbl, lo, hi_incl)`: similar walk, different boundary logic. Used by `0x86546f44`.
  Not fully analysed.

### 2e. Secure-copy / range gates

The task calls `0x86546f98` the secure-copy helper. It is a **predicate**:

- `0x86546f98(start, len)` (63 callers): if `0x8657a394` reports any restricted section, return 0.
  Otherwise return the realm lookup `0x86546cb4(realm, start, start+len-1)`. Wrap gives `end < start` → 0.
- `0x86546f44(start, len)`: if `0x8657a3f8` reports "not every section restricted", return 1 (allowed).
  Otherwise return the realm lookup `0x86546c28(realm, start, start+len-1)`.
- `0x86546ff8(start, len)`: rejects `start > 2^36 - len`, then calls `0x86546f98` and `0x86579ab4` for types
  1, 2, 3, 4, 6. Used by `0x8657f7f0`, which is the jt0 index-0 handler path (`0x86582b4c`).
- `0x8657f7f0(ptr, w1 = len32)`: rejects `ptr > 2^36 - len32` before any read (`0x8657f818`), then uses
  `0x86546ff8`. Protected.

### 2f. Exact-match slot lookups

`0x8657fb68` and `0x8657fbc8` search the six `ctx+0x218` slots for an **exact** `(base, len)` match.
They are not range checks. Returns -1 (not found), else calls `0x8657e40c` / `0x8657e3fc`. Callers pass
`[x19]` and `[x19+8]` directly (§3).

## 3. Shared-buffer registration and request checks

- **Descriptor address and length**: dispatcher handlers take `ptr = [x19]` (u64) and `len = [x19+8]` (u32 in
  the `w1` handlers, u64 in the `x` handlers). The parser takes `x3 = [x19+0x10]` as the NS data pointer and
  `x4 = [x19+0x18]` as arginfo. Per-descriptor ptr/len come from the NS data array at `x3`.
- **Pointer+length overflow**: checked in the validator (`cmn`), in `0x865884ac` (`cmn x2,x3`), and in
  `0x8657f7f0` (`2^36` bound). Not checked in the `0x8657fb68`/`0x8657fbc8` exact-match lookups (none needed,
  since they do no range math).
- **Range against registered buffers**: validator bit1 (6 slots at `ctx+0x218`, containment, base-0 skipped).
  Exact match only in `0x8657fb68`/`0x8657fbc8`.
- **Range against secure memory**: bitmap predicates (§2c, §2e) and realm lookups (§2d). These are the
  checks with the defects in §4.
- **Alignment**: no alignment check found in the validator, parser, or the handlers read. Only memset/memcpy
  internals use alignment. `0x8658a774` (memset) and `0x8658a7dc` (memcmp) are verified by body.

## 4. Length / offset / count / index findings

Severity reflects the code, not an exploit. "Reachable" means shown from an NS input. "Unverified" means the
caller chain was not traced.

### F1 — `0x86546f44` allows ranges that are only partially restricted (medium, reachability unverified)

- `0x86546f44`: `bl 0x8657a3f8` (`0x86546f58`); `cbz w8` → `return 1` (`0x86546f88`).
  So a range is allowed unless **every** section is restricted. A range that is partially restricted
  (some sections set, some clear) returns 1 with no realm lookup.
- Contrast: `0x86546f98` (strict) rejects any restricted section (`0x8657a394`).
- Callers of `0x86546f44`: `0x86568fa0` (inside the function at `0x86568bbc`; `len = end - start`, 64-bit) and
  `0x865795bc` (inside the function at `0x8657830c`; `len` assembled from four bytes at `x19+0xc…+0xf`).
  The `x19` source was not traced to the NS request.
- Write? Not shown. A straddling range would pass this gate. Whether that is a read of secure memory or a copy
  into NS depends on what those callers do with the range. Not traced.

### F2 — 32-bit truncation of the length in the bitmap predicates (low, reachability unverified)

- `0x8657a394` and `0x8657a3f8` both compute `end = start + w1` with `add x11,x8,w1,uxtw`. They use only the low
  32 bits of the length.
- Callers pass 64-bit lengths: `0x86546f98` at `0x86546fac` (its own `len`), and `0x86546f44` at `0x86546f58`.
  `0x86568fa0` passes `end - start` as 64-bit, so lengths ≥ 4 GiB are truncated in the bitmap check. The realm
  check (`0x86546cb4`/`0x86546c28`) still uses the full 64-bit `end`.
- Impact: a length of `L + k·2^32` is checked against only `L` in the bitmap. Combined with F1, this can
  allow a range that the realm check would reject. The realm check still applies, so the bypass depends on
  realm-table contents.

### F3 — wrap-around treated as "clean" by `0x8657a3f8` (low, reachability unverified)

- `0x8657a3f8` returns 0 when `start+len` wraps (`cmp x11,x8; b.ls`). Via `0x86546f44`, a wrap is treated as
  "not all restricted" → allowed.
- Reachable only if `start` is attacker-controlled near 2^64 and the caller (`0x86568fa0`, `0x865795bc`) has no
  upstream range check. Not traced.
- `0x86546f98` (strict gate) is not affected: its realm lookup sees `end < start` and returns 0.

### Checked, bounded (no defect found)

- arginfo total cap: `cmp x19,#0xc` (`0x86586ac8`).
- Entry index: `sxtw` + `cmp/b.hs` against `[ctx+0x18]` (`0x86586afc`).
- Descriptor array: validated as `total*width*2` bytes before the first read (`0x86586b8c`).
- Input descriptors (attr 4) and output descriptors (attr 6) validated per entry (`0x86586c0c`, `0x86586cc0`).
- Output scratch and marshalling indices (`0x865870dc`, `0x865871cc`) bounded by `[ctx+0x18]`.
- Jump tables: `cmp w11,#0xa; b.hi` and `cmp w10,#0x78; b.hi`.
- Registered slots: fixed loop count 6, base-0 skipped.
- `0x8657f7f0`: `2^36 - len` bound before any read.
- `0x86588388`: overflow and NULL checks.
- arginfo bits 16–63 are ignored (no effect on safety).

## 5. Write-possibility verdict

No statically demonstrated write from NS-controlled values into TZ memory outside a validated range.

- The output-descriptor path (`0x86586cc0` loop) is the only one that writes into NS memory. Each output
  `{ptr, len}` is checked by the validator (attr 6). Bitmap predicates are not on this path.
- F1–F3 are read-side predicate defects in the `0x86546f44` gate and its callers. They do not give a write
  unless those callers write to the range they gate. That is unverified for `0x86568fa0` and `0x865795bc`.
- The actual NS-visible writes happen in handler bodies reached through `blr fn` (`0x86586b44`) and `blr x4`
  (`0x86586d54`). Those bodies were not traced. A write primitive would have to be shown there.

## 6. Corrections to the task premises

- `0x86546f98` is a predicate returning 0/1, not a copy helper. The copy/set helpers are `0x8658a774` (memset)
  and `0x8658a7dc` (memcmp). No NS copy routine was identified.
- The arginfo values are not compared as literals. They are decoded as four nibble counts (§1a). `0x8006`
  is rejected (total 14 > 12).
- No SMC vector was located by xref. The callback `0x86584c04` is reached through the pointer table at
  `0x865424b0` only.
- The validator `0x86588388` returns 0 for valid, 1 for invalid (my first pass had this inverted).
- The earlier note's "kmod invoke at `0x865894b0`": `0x865894b0` has a prologue but no BL or pointer
  references in `tz_dev.elf`. Not confirmed as the invoke entry.

## 7. Unverified / next steps

1. Trace the NS source of `x19` in `0x865795bc` and `0x86568fa0`'s `start/end`. Identify the callers of
   `0x86568f80` (`0x865684c8`, `0x865684f0`, `0x86568518`, `0x8656954c`). This settles F1–F3's reachability.
2. Decide the bit semantics of the bitmap (restricted = 1 is inferred from `0x86546f98`). Confirm with a
   known-good secure-range sample.
3. Read `0x86546c28` and `0x86546cb4` boundary logic (the `hi == 0` branch) and the contents of the realm
   table beyond the first few entries.
4. Trace the handler bodies reached through `blr fn` (`0x86586b44`) and `blr x4` (`0x86586d54`) to confirm
   whether any write uses an NS-controlled offset.
5. Locate the SMC vector (entry point `0x86500000`; check the early text at `0x86500000–0x86508568`).
