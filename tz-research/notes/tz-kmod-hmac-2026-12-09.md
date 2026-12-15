# TZ kmod registry and HMAC provider (tz_dev.elf, AArch64) — 2026-12-10

Scope: read-only static analysis of `artifacts/extracted/tz_dev.elf` (AArch64 EXEC, no section
headers, statically linked). Addresses are VAs; file offset = VA − segment VA + segment file
offset (program headers). Starts from `keymaster-hmac-provider-2026-12-09.md` (C1 path,
registry global 0x2e500) and `keymaster-0day-audit-2026-12-09.md` (addendum: provider at
0x866056e0, invoke 0x865894b0). Disassembly was done with Capstone (AArch64) through the
scripts in `/tmp/claude-audit/scripts/` (`tzdis.py`, `tzrefs.py`, `tzadrp.py`, `tzrd.py`). Nothing
in the research tree was changed.

## Bottom line

- The provider is **{invoke = 0x865894b0, ctx = N}** at **0x866056e0** (RW data, zero in the file,
  written at runtime by the kmod init 0x86554b84). `ctx` N is a 0xb8-byte registry node.
- Algorithm IDs are **registered from a text spec**, `n=kmod;p=0:ffffffff,32;s=…;o=0;`, at VA
  **0x865ef4db** (132 bytes). Its `s=` list **contains 0x29 and 0x2a**.
- Lookup: `invoke(N, op 0, w3=0x1001, desc{&alg,4})` → kmod node fn **0x86554bf4** → jump table
  **0x865e6790** (index alg−0x0b) → for 0x29 and 0x2a both go to **0x86554d34** → HMAC constructor
  **0x8655274c** (mode 1 for 0x29, mode 2 for 0x2a). The returned pair is **{fn 0x86552868, obj =
  HMAC ctx}**.
- The HMAC update (op 0, count 1, `desc{src,len}`) is **0x86552948 → 0x8656efb0 → 0x8656d9f0**
  (SHA-256-style buffered update). **No destination is sized by `len`.** The only CPU writes are
  bounded copies of at most 64 bytes into a fixed buffer, plus a fixed digest-sized output. The
  bulk of `len` is handed to the crypto engine (MMIO 0xA0730000) by pointer, so a huge `len`
  leads to **reads** of `src` (until a fault or an engine-side error), **not writes**.
- Two items still block a full reachability claim (see §6): the first gate for op 0 on 0x29/0x2a
  looks like it may fail under my reading of the parser, and the engine-side length limit is not
  confirmed on the update path.

## 1. Kmod registry layout

### Provider struct (kmod-side keymaster handle)

| VA | Field | Notes |
|---|---|---|
| 0x866056e0 | `invoke` = **0x865894b0** | written by 0x86554bc8/0x86554bd4 (`str x8,[x9,#0x6e0]`) |
| 0x866056e8 | `ctx` = **N** (registry node) | written by 0x86554bdc (`str x1,[x8,#8]`) |

- Writer: kmod init **0x86554b84** (called from 0x86548d58). It does `N = 0x865897a8(spec, 0x84)`,
  `0x865892dc(N, 0x86554bf4, 0)` (set node fn), then `0x8658949c(N)`, which returns
  `{0x865894b0, N}`.
- A second reader of the struct (0x86556df0–0x86556e30) loads `[0x866056e0]`/`[0x866056e8]` and
  calls `invoke` with op 0 (purpose not traced, probably a bring-up self-test).
- No literal in the file contains 0x865894b0 or 0x866056e0 (scans of 8-byte literals and ADRP+ADD
  pairs), which is why the registry reads as zero in the file.

### Registry node N (0xb8 bytes, allocated by 0x865897a8 via 0x865483fc)

| Offset | Content |
|---|---|
| +0x00 | u32 refcount (ops 0xfffe / 0xffff) |
| +0x08 | global list link: `next` at N+8, `prev` at N+0x10 (head = sentinel **0x866160a0**) |
| +0x18 | "p" chain (supported set): blocks `{u32 key, u32 mask}` × 2 at +0x18, next at +0x28 |
| +0x30 | "s" chain (handler set): blocks at +0x30, next at +0x40 |
| +0x48 | handler **fn** (u64); the kmod node uses **0x86554bf4** |
| +0x50 | handler **obj** (u64) |
| +0x58 / +0x60 | optional hook fn / obj (set by 0x86589494, called by op 2) |
| +0x68 / +0x70 | copy of the spec string (`malloc`, len) — set by 0x865897a8 |
| +0x78 | parser state sub-object |

Bitmap encoding (used by both chains): a block entry is `key = group | 0x1f`, `mask` has bit
`alg & 0x1f` set for each algorithm in the group. A key of 0 marks an empty slot.

## 2. invoke 0x865894b0 — ops and convention

Signature (AArch64): `invoke(x0 = ctx N, w1 = op, x2 = desc*, w3 = count/class)`.
`op = w1 & 0xffff`. `desc` is an array of 16-byte entries `{u64 ptr, u64 len}`; only the low 32
bits of `len` are used by the HMAC path.

| op (w1) | w3 required | Behavior |
|---|---|---|
| 0xfffe | any | refcount +1 (N+0) |
| 0xffff | any | refcount −1; at 0 unlink and free (0x865890b0 → 0x865890d8) |
| 0 | 0x1001 | **Lookup.** `desc[0].len == 4`, `alg = *(u32*)desc[0].ptr`. Gate: `0x865893d4(N, alg)` over the "p" chain (N+0x18). If clear → **−11 (0xb)**. Else walk the global list from 0x866160a0: for each node M whose "s" chain (M+0x30) has `alg`, call `M.fn(M.obj, op 0, {&alg,4}+out slot, 0x1101)`. Success returns the pair from the callee; "not mine" (0xa) → next node. |
| 1 | 1 | Trace print: `0x86589f98` → `0x86586318(fmt @0x865f0cac, desc[0].len, desc[0].ptr)`. Returns 0. |
| 2 | 1 | **Hook.** `desc[0].len == 4`; calls `N.hook(N.hookobj, *(u32*)desc[0].ptr)` if N+0x58 is set. |
| other | — | returns 2. |

Return codes seen: 0 ok, 1 (blob/size), 2 (bad op/args), 0xa (not mine), 0xb (no alg), 0xff.

## 3. Registration and population

- **Spec string** at 0x865ef4db, exactly 132 bytes (the length passed at 0x86554b98):
  `n=kmod;p=0:ffffffff,32;s=0,1,5,B,C,D,E,F,10,11,12,13,14,15,17,19,1A,1C,20,23,24,25,26,27,28,29,2A,2B,2C,2D,30,31,33,34,35,36,FF;o=0;`
  (values are hex). `/qsee/img_a…` at 0x865ef55b is a separate string.
- **Parser** in 0x865897a8: copies the spec into N+0x68 (0x8658a810), then tokenizes it with
  0x86589d14. The `p` token goes to N+0x18 (`csel` on 'p'=0x70), the `s` token to N+0x30 (on
  's'=0x73). For each value `a` it sets key `a|0x1f`, bit `1 << (a&0x1f)` (code at
  0x86589904–0x865899d8).
- **Static provider table**: a loop at 0x8657e89c–0x8657e8e8 walks **16 records of 0x60 bytes**,
  each with a `(ptr, len)` spec at +0x40/+0x48, and calls 0x865897a8. The table base was not
  identified.
- **Handler/hook setters**: 0x865892dc(N, fn, obj) stores fn at N+0x48 and obj at N+0x50 (it first
  calls an existing fn with op 0xffff if one is set). 0x86589494 stores the hook at N+0x58/+0x60.

## 4. Algorithm ID 0x29 / 0x2a → HMAC handler

- Node fn **0x86554bf4**: `alg = *(u32*)desc[0].ptr`. If `alg − 0xb ≤ 0x2b`, `br` through the
  table at **0x865e6790** (entry = `0x865e6790 + 8·(alg−0x0b)`).
- Entries: **0x29 → 0x865e6880 → 0x86554d34**; **0x2a → 0x865e6888 → 0x86554d34**.
- 0x86554d34: `x1 = desc base; b 0x8655274c` (w0 = alg still set).
- **HMAC constructor 0x8655274c**: `malloc(0x18)` (ctx). Sets `ctx+0 = 1` (refcount),
  `ctx+4 = 1`, `ctx+0x10 = mode`: **mode 1 for 0x29, mode 2 for 0x2a** (`cmp w21,#0x29` /
  `cmp w21,#0x2a`). It calls 0x8656d4d0 and 0x8656ef48 (ctx+8, mode), which sets up the inner
  hash object `H = *(ctx+8)`. It then returns the pair `{0x86552868, ctx}`.
- **HMAC object dispatcher 0x86552868** (`fn` in the pair): op 0 = update (count 1, §5), op 1 = final
  (count 0x10, `{tag, outlen}`; outlen 0x14 for mode 1, 0x20 for mode 2), op 2 = setkey (count 2,
  `desc{&op,4}, {key, keylen}`), 0xfffe/0xffff = refcount / release (0x86552a68).
- Output size 0x14 (mode 1) and 0x20 (mode 2) match the keymaster notes. The 0x14 size suggests
  HMAC-SHA1 for 0x29, but the engine mode constants were not checked.

## 5. HMAC update path (op 0) — `desc{src, len}` audit

Chain: `0x86552948` → `0x8656efb0(H, &msg, 1)` → `0x8656d9f0(H, &msg, 1)` → (tail) `0x8656db00`
→ `0x8656d714` → `0x8656d7e8` → `0x865cbb48` → `0x865cddd0` (engine request builder).

- **0x86552948 (dispatcher):** requires `count == 1`. `src = desc[0].ptr` (64-bit). **`len =
  desc[0].len` is truncated to u32** (`str w12,[sp,#0x10]`). `src == NULL` → error 1. There is no
  bound on `len`.
- **0x8656efb0:** if `len == 0`, returns. Otherwise it runs the HMAC ipad/opad setup (64-byte
  constant XOR) on the first update, then calls `0x8656d9f0(H, msg, 1)` with the raw
  `{src, len}`.
- **0x8656d9f0 (SHA-256 buffered update):**
  - `H+0x128` (u32) = `buffered`; `H+0xe8` = 64-byte block buffer.
  - Global flag `0x8661b054` must be nonzero, or error 1.
  - Overflow check: `buffered + len` (u32) with carry → error 1.
  - If `buffered + len ≤ 0x40`: `memcpy(H+0xe8+buffered, src, len)` — bounded by 64 − buffered.
  - Else: `memcpy(H+0xe8+buffered, src, 64 − buffered)` (only when buffered ≤ 0x3f), then a
    full block from H+0xe8 via 0x8656d714.
  - Remaining full blocks: `0x8656d714(H, src, chunk, 0)` in chunks of `0x7fc0` or `0xfffffffc`
    (chosen by the byte at `0x8661b058`), with `src` advanced. Read-only on `src`.
  - Tail: `memcpy(H+0xe8, src+len−tail, tail)` with `tail = len & 0x3f` (or 64). `H+0x128 = tail`.
- **0x8656d714 → 0x8656d7e8:** writes `H+0x99` (final flag), `H+0x9c` (u32 len), `H+0xa0` (offset),
  `H+0xa4` (length). It then calls `0x865cbb48`, which tail-calls `0x865cddd0`. That routine copies
  the 0x20-byte block header from `H+0x9c..` into the global request block at **0x86605200**
  (fixed offsets +0x34..+0x88), and submits `src` to the engine (MMIO 0xA0730000).

### Buffers and writes

| Buffer | Size | Written by | Bounded by |
|---|---|---|---|
| `msg` struct (stack) | 16 B | dispatcher | fixed |
| `H+0xe8` block buffer | 64 B | memcpy in 0x8656d9f0 | `64 − buffered` / `tail ≤ 64` |
| `H+0x70` digest | 0x14 / 0x20 | engine output (ctx+0x70) | mode-fixed |
| engine request block 0x86605200 | fixed | 0x865cddd0 | fixed offsets |
| `src` (keymaster memory) | — | **read only** (engine DMA / CPU read) | — |

Copies with `memcpy` at 0x865ce04c (digest size, 0x14/0x20 by mode) and 0x865ce1f8 (tail) are the
only length-driven copies in the engine builder. The tail copy is ≤ 64 bytes. I did not confirm
that the engine side refuses or truncates the `0xfffffffc` chunk size.

### Verdict on the C1 question

- **Can a huge `len` write? Not on the path traced.** No allocation or copy is sized by `len`. Every
  memcpy in the update path is bounded by 64 or by a mode constant. The 32-bit overflow in
  `buffered + len` returns error 1 before any copy.
- **What a huge `len` does:** the engine reads `src` for the whole length (chunks ≤ 0xfffffffc).
  That is a read of keymaster memory past the blob until a fault, plus a wasted digest. The digest
  is never returned in full, so this is not a data-return path beyond the 0x20-byte tag.
- **Possible issue (unverified):** the chunk selector at 0x8656db54 uses bit 0 of `0x8661b058`,
  while the loop's subtract at 0x8656db7c uses "byte ≠ 0". They can disagree when the byte is
  nonzero but even. I did not find a case where this matters, because the loop is entered only
  when `len > 0xfffffffc`, which a u32 cannot reach here.

## 6. Verified vs hypothesis / open items

**Verified statically:** provider struct writer (0x86554b84); node layout (refcount, list link,
"p"/"s" chains, fn/obj at +0x48/+0x50, hook at +0x58); spec string and its `s=` list containing
0x29 and 0x2a; the jump-table entries for 0x29/0x2a; HMAC ctor 0x8655274c and its mode mapping;
the dispatcher ops 0/1/2 and their count checks; the update chain and every copy bound in §5.

**Open (not resolved here):**

1. **Gate on op 0 for 0x29/0x2a.** Lookup first calls `0x865893d4(N, alg)` over the "p" chain
   (N+0x18), which tests key `alg|0x1f` (= 0x3f for 0x29). The parser sets keys from the first
   value of each token and (as far as I read it) only single-value tokens are stored. The token
   `p=0:ffffffff,32` has multiple values. So the "p" chain may be empty or hold only key 0x1f
   (bit 0). In that case lookup returns **−11** for 0x29/0x2a, and the HMAC handler is never
   reached through this path. Settle this by simulating the parser or by a device trace.
2. **Result slot mismatch.** The lookup copies the callee's `{fn,obj}` from `desc+0x20`
   (`ldp x17,x18,[x27]`, x27 = x22+0x20), but the HMAC ctor writes it at `desc+0x00`
   (`stp x8,x20,[x19]`, x19 = desc base). One of these is misread. It matters for which pair the
   keymaster-side ctx receives.
3. **Keymaster ↔ kmod bridge.** I did not establish how keymaster's registry global 0x2e500
   obtains `{invoke, ctx}` from the kmod struct at 0x866056e0 (cross-world bridge or a shared
   table). The notes' claim that 0x2e500 is this provider is not verified here.
4. **Keymaster-side ctx size.** If the kmod's 16-byte `{fn,obj}` pair is marshalled into the 8-byte
   keymaster ctx (malloc 8, `[0..3]`=fn, `[4..7]`=obj), that is a size mismatch to check. Not
   verified.
5. **Engine length limit.** `0x865ce11c` rejects a submission with `((len−1)>>6) > 0x1fe` (len >
   0x7fc0). It reads `len` from `ctx+0xac`, and I did not confirm it is called on the update path
   (no BL/B to it was found).
6. Global flags `0x8661b054` (must be nonzero) and `0x8661b058` (chunk selector) were not
   identified. The static provider table base (16 × 0x60 at ~0x8657e8xx) was not identified.

## 7. Corrections to earlier notes

- `keymaster-hmac-provider-2026-12-09.md` §6 said the `(fn,obj)` pair for 0x29/0x2a was not
  identified. It is now identified: `{0x86552868, HMAC ctx}` from the ctor 0x8655274c, via kmod
  node fn 0x86554bf4 and jump-table entry 0x865e6880/0x865e6888.
- The keymaster note's op numbering for the HMAC object (update count 1, final count 0x10,
  setkey count 2) matches the dispatcher at 0x86552868.
- The 0day addendum's "lookup alg 0x29/0x2a → provider" is confirmed at the kmod side (`s=` list
  and jump table), with the §6 caveats.

## Tools

- Disassembly: `python3 -I /tmp/claude-audit/scripts/tzdis.py <elf> <start> <end>` (Capstone
  ARM64; `-I` is fine because the script inserts the user site-packages itself). `objdump` in this
  environment has no AArch64 support. `tzrefs.py` finds data pointers and BL/B sites, `tzadrp.py`
  finds ADRP+ADD/LDR address materialization, `tzrd.py` dumps bytes and strings.
- Run Python from a directory with no `dis.py` (a stray `/tmp/dis.py` shadows the stdlib `dis`
  module and breaks Capstone).
