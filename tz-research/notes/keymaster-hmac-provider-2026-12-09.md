# keymaster HMAC provider behind blob auth (0x16b44) — 2026-12-10

Scope: read-only static analysis of `keymaster_dev.elf` (ARM32 Thumb-2 TA; text VA =
file_off − 0x3000, RW VA = file_off − 0x2080 for the data segment), with
`cmnlib_dev.elf` (ARM32, **ARM mode, not Thumb**), and `tz_dev.elf` (AArch64 kmod)
checked for where the provider lives. Starting point: `keymaster-0day-audit-2026-12-09.md`,
lead C1. Helper scripts live in `/tmp/km-audit/scripts/` (outside the repo).

## Bottom line

- **C1 length path (0x90f8 → 0x16b44):** the length is passed through unchecked, as a
  32-bit value, to an opaque provider. Keymaster allocates no destination sized by it.
  The only keymaster-side writes are a fixed 0x20-byte tag and an 8-byte context.
  **No write is shown statically.** A huge `len` reads from `src` until a fault.
- **Where the provider lives:** not in keymaster or cmnlib as far as I could find. Keymaster
  resolves the algorithm through a runtime-filled registry at **0x2e500**. The file contains
  zeros there and has no relocations, so the target is set at runtime. The kmod side is on
  AArch64 `tz_dev`. The `(fn,obj)` pair that the registry returns is not identified, so the
  update routine that consumes the 0x20-byte-plus-`len` request is **unresolved**.
- **HMAC slot parsers (0x10be1…0x11045):** the key import, update, final and free paths are
  bounded on the keymaster side. The residual items are listed in §5. None of them gives a
  write primitive from the parsers alone.
- **Correction to the prior note:** the 5th argument to 0x16b44 is the **HMAC key length**
  (u16 `0x20`), not an output length. The output length is set by the mode (0x20 for
  mode 2). The 6th argument is the tag output pointer, the 0x20-byte `malloc` from 0x144a0.

## 1. Provider call chain (all addresses are Thumb VAs)

| Step | Address | What it does |
|---|---|---|
| caller | 0x90f8 → 0x91c4 | Blob routine. 0x91c4 calls `malloc(0x20)` (0x144a0) for tag and `0x16b44(4, src, len, key, 0x20 as u16, tag)`. The malloc size is a constant `movs r0,#0x20` at 0x25c2 in the 0x109 caller, so it is fixed, as the prior note said. |
| stub | 0x16b44–0x16b82 | Rejects NULL `src`, key or tag (−38). `op==4` → mode 2, `op==2` → mode 1, else −12. Tail-calls 0x213b0 with `(mode, src, len, key, keylen, tag)`. **No `len` check.** |
| dispatcher | 0x213b0–0x2140a | `ctx = 0x211c0(mode)`, `setkey`, `update`, `final`, `free`. Final output size is mode-derived: `r5 = 0x14` (mode 1), `0x20` (mode 2). |
| ctx alloc | 0x211c0 | `malloc(8)` (0x1cdf0). Calls lookup 0x1e50c with **alg = 0x29 (mode 1) / 0x2a (mode 2)**. Context layout: `[0..3]` = handler fn word, `[4..7]` = handler object. |
| lookup | 0x1e50c | Indirect call `blx r8` with `r0 = sb` (object from registry global), `r1 = 0` (op), `r2` = desc `{&alg, 4}`, `r3 = 0x1001`. Returns `(fn, obj)` into ctx. The global is at **0x2e500**; it is zero in the file, so the value comes at runtime. |
| setkey | 0x21328 | `blx [ctx+0]` with op 2, count 2, desc `{&op,4}, {key, keylen}`. `keylen` is the 5th argument (0x20). |
| update | 0x21240 | `blx [ctx+0]` with op 0, count 1, desc `{src, len}`. **`len` is the raw 32-bit value. No check.** |
| final | 0x212b4 | `blx [ctx+0]` with op 1, count 0x10, desc `{tag, outlen}`. `outlen` = mode size (0x20 for mode 2). |
| free | 0x21214 | `blx [ctx+0]` with op 0xffff, then `free(ctx)`. |

The provider is therefore reached only through the runtime-filled `(fn,obj)` pair. Static
reading of this TA cannot show what `fn` does with `len`.

## 2. Input-length handling (C1 path)

- **Who computes `len`:** the 0x109 caller (0x25c4–0x260c) computes `r3 = B − 0x120` as u32
  and passes `src = cmd+off+0x120`. With `B < 0x120` the length wraps to `0xFFFFFFxx` (for
  `B=0x100`, `len=0xFFFFFFE0`).
- **Guard before the subtraction:** `bl 0x18124` is a header check. It tests the blob magic
  `0x4B4D4B42` ("BKMK") at `cmd+off` and returns an error otherwise. It does **not** check `B`
  against `0x120`. In the window read (0x25c4–0x260c) there is no `B >= 0x120` guard.
- **Consumers:** `len` goes 0x90f8 → 0x91c4 (`mov r2, sb`) → 0x16b44 (`r2`) → 0x213b0
  (`r2` → `mov r6,r2`) → 0x21240 (`str r2,[sp,#8]` into the desc). Nothing bounds it.
- **Buffers:**
  - `src`: attacker-chosen (`cmd+off+0x120`), read for `len` bytes. Read-only.
  - tag: fixed 0x20 `malloc`, written only by the final call (`outlen` is mode-fixed).
  - key: device-derived pointer from `0x8c1c(1)`, 0x20 bytes fixed. Not attacker-controlled.
  - context: 8-byte object from `malloc(8)`.
- **Destination sized by `len`?** None found on the keymaster side.
- **Can a huge `len` write?** Not shown. On the keymaster side the only writes are the 0x20-byte
  tag and the context. The kmod update may read `len` bytes from `src` until the first unmapped
  page, which is a fault. Whether the kmod update copies `len` bytes into any internal buffer
  is unknown without the `(fn,obj)` target.

### Copy primitive (for reference)

- 0x144d4 → 0x22238: `copy(dst, dst_len, src, src_len)` = `memcpy(dst, src, min(dst_len, src_len))`.
  Truncating, so no overflow on the keymaster side.
- 0x144d8: constant-time 0x20-byte compare. The expected tag is `a7` from the caller (its
  `fp`), not re-derived here.

## 3. Request layout for the C1 path (0x109 caller, decoded)

Little-endian u32 fields, from the 0x109 call site:

```
cmd+0x00 : u32 cmd           (0x109 for this caller)
cmd+0x04 : u32 off           blob = cmd + off
cmd+0x08 : u32 B             len = B - 0x120 (u32)
cmd+off  : blob header; u32 magic 0x4B4D4B42 ("BKMK") checked by 0x18124
cmd+off+0x120 .. : src for len = B-0x120 bytes
```

The `off` and `B` fields are consistent with the existing note's `{cmd;off;size;...}`. The
offset `+4` for `off` is inferred from the 0x2576 copy path, and `+8` for `B` from the
0x25a6–0x25c4 decode. Other sites (0x10c, 0x10d, 0x10f, EXPORT 0x13ab8) use the same
underflow pattern per the prior note and were not re-decoded here.

Other callers of 0x90f8 (not audited here): 0x260c, 0x5244, 0x5cac, 0x13ab8, 0x1a04e, 0x1b2ba.
Other callers of 0x16b44: 0x637a, 0x6a08, 0x715c, 0x90bc, 0x91f6, 0x11716, 0x11be4, 0x122fc.
Callers of 0x213b0: 0x16b7c, 0x177a8, 0x17bc6, 0x17d4e, 0x17de6, 0x17f16, 0x18184, 0x18282, 0x1a20e, 0x1c4ba.

## 4. HMAC algorithm group (record 0x32758, alg 0x80)

Table, from the RW data (VA 0x32758): `[alg=0x80, fn0 0x10be1, fn1 0x10c71, fn2 0x10d01, fn3 0x10d65, fn4 0x10f0d, fn5 0x10f3d, fn6 0x11045]`.
Thumb bit stripped in the notes below.

| slot | addr | role (from code) |
|---|---|---|
| fn0 | 0x10be0 | key-size query / material out. Reads `ctx[0x68]` (bits), `bytes = bits>>3`, compares to `*out_len`. If short: writes `*out_len = bytes`, returns −21. Success path (0x10c24) not fully traced. |
| fn1 | 0x10c70 | `buf = malloc(ctx[0x80])`, then bounded copy of `ctx[0x80]` bytes from `ctx + ctx[0x84]`. Writers of `ctx[0x80]`/`[0x84]` not traced. |
| fn2 | 0x10d00 | **HMAC update.** Requires `ctx`, `in`, `len`, out ptrs non-NULL. Calls 0x16bac → 0x21240 with raw `(in, len)`. `in==0` or `len==0` → no-op, `*out = len`. |
| fn3 | 0x10d64 | **HMAC final.** Calls 0x16bc0 → 0x212b4 with a 0x20-byte stack buffer. Fixed 0x20 output. |
| fn4 | 0x10f0c | **Free.** 0x16bdc → kmod destroy (op 0xffff) → `free(ctx)`. |
| fn5 | 0x10f3c | **Import** (op 3 only). Key length must equal `ctx[0x68]>>3`, or set it on first use. Bounded copy `min(bytes, keylen)`. |
| fn6 | 0x11044 | **Export unsupported.** `*out = 0`, returns −17. |

## 5. Parser audit notes (residual items)

1. **fn5 import, wrap risk:** on first import `ctx[0x68] = keylen << 3` (u32). For
   `keylen >= 0x20000000` the shift wraps, so `bytes = keylen & 0x1fffffff` ≠ `keylen`. The
   copy is still bounded by `min(bytes, keylen)`, so this is a size mismatch, not an overflow.
   Whether the caller bounds `M` (the IMPORT length) was not traced. The prior note records
   a u16 truncation for RSA `M`.
2. **fn2 update, no keymaster-side bound on `len`.** The generic UPDATE path (0x3fd8,
   descriptors checked around 0x40e4–0x44d8) validates lengths. The C1 blob path does not go
   through UPDATE, so it bypasses those checks.
3. **fn1 copy:** the source offset `ctx[0x84]` and size `ctx[0x80]` are read from the object.
   The destination is sized by the same `ctx[0x80]`, so this can only read out of bounds. It
   cannot write. Writers were not traced.
4. **fn0 success path** (0x10c24) not fully traced.

## 6. Verified vs hypotheses

**Verified statically:**
- Stub 0x16b44 and dispatcher 0x213b0 chain, with the argument mapping above.
- Mode table: mode 1 → alg 0x29, final 0x14; mode 2 → alg 0x2a, final 0x20.
- The 0x20-byte tag `malloc` (0x25c2 `movs r0,#0x20`) and its use as tag and compare size.
- Registry global 0x2e500: zero in file, no relocations.
- Bounded copy 0x22238 (truncating, not overflowing).
- Slot table and slot roles fn0–fn6.

**Hypotheses / unresolved:**
- The `(fn,obj)` pair returned for alg 0x29/0x2a. Candidates: ARM32 stubs in keymaster, ARM32
  code in cmnlib (linked, runtime-registered), or a bridge to the AArch64 kmod in `tz_dev`
  (kmod `invoke` at 0x865894b0 per the 2026-12-09 addendum). The ARM32 `blx` cannot target
  AArch64 code directly, so a bridge stub is likely.
- Whether any kmod or cmnlib HMAC update copies `len` into a fixed buffer. A literal and
  PC-relative scan of `cmnlib_dev.elf` ARM text found no reference to the SHA-256 IV (file
  0x26944, VA 0x23944), and only one `#0x36` immediate (`eorsls`, not HMAC). This is weak
  evidence: the ARM decode skips undecodable words, so it may have gaps. Treat "no inline HMAC
  in cmnlib" as unconfirmed.

## 7. How to settle the open question

1. Find the writer of the registry global 0x2e500 (who fills `{invoke, ctx}`), and resolve the
   `(fn,obj)` pair returned for alg 0x2a.
2. If `fn` is an ARM32 stub, read its update path for a `memcpy(…, len)` into a fixed buffer.
   If it is a bridge, read the AArch64 kmod update (tz_dev, reached via `invoke`) for the same.
3. On device (sacrificial boot only): trace one `0x109` request with `B < 0x120` and watch for a
   write to the context or to any buffer sized from `len`. The prior note's control is
   `size=0x120` (clean −33).

## Note on tooling

- `cmnlib_dev.elf` is ARM32 **ARM mode**. Capstone in Thumb mode decodes it as junk.
- Capstone needs the user site-packages; run with plain `python3` from a directory that
  does not contain a `dis.py` (it shadows the stdlib module).
