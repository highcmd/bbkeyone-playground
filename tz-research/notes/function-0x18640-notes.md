# Function 0x18640 (keymaster_dev.elf): field data flow

Static analysis only (capstone). No symbols and no section headers. Text LOAD segment: file offset = VA + 0x3000.
Thumb state for 0x18640, 0x144c0, 0x144d4, 0x22238. ARM state for 0x230a4 and 0x230a8, which are reached by `blx` with 4-byte-aligned targets.

## Fields used

| Field | Role | Use |
|---|---|---|
| `[arg+0x18]` (r5) | pointer to bit-length struct | must be non-NULL; `L = *(u32*)(r5+4)` |
| `[arg+0x3c]` (S) | data pointer | must be non-NULL; destination of in-place write |
| `[arg+0x44]` (C) | u32 length | compared unsigned against B |

Derived size: `B = L / 8` (signed, rounds toward zero: `(L + ((L>>31)>>>29)) >> 3`).

## Preconditions and error returns

- `arg == NULL` or `[arg+0x18] == NULL` returns -38 (0xFFFFFFDA).
- `[arg+0x10] != 0` returns -1000 after a log call.
- `[arg+0xc] != 1` returns -1000 after a log call.
- `([arg+4] & ~1) != 2` returns -1000 after a log call.
- `S == NULL` returns -38.

## Size comparison (B vs C)

- **B < C:** logs and returns -21 (0xFFFFFFEB). No write occurs.
- **B == C:** no padding. Continues to a tail that reads the fifth (stack) argument as a pointer and requires `*fifth >= B`, otherwise logs. Not traced further.
- **B > C, C == 0:** `memset(S, 0, B)`.
- **B > C, C != 0:**
  1. `tmp = zalloc(B)` (`0x144a0`); NULL returns -41.
  2. `memcpy(tmp, S, C)`.
  3. `memset(S, 0, B)`.
  4. `memcpy(S + (B-C), tmp, C)`.

  Net effect: the C-byte value in S is left-zero-padded to B bytes, right-aligned, in place.

## Helper semantics

- **0x144c0** = `memset(dst=r0, c=(u8)r1, n=r2)`; returns dst. Calls 0x230a8 (ARM), which swaps arguments and tail-jumps to an indirect thunk at 0x248a8.
- **0x144d4** = `b.w 0x22238`, a bounded copy: `k = min(r1, r3)`; `memcpy(dst=r0, src=r2, k)`; returns k. The copy goes through 0x230a4 (ARM), not 0x230a8, which is the call path you noted; it tail-jumps to the thunk at 0x248b8.
- **0x144a0** (not in your list, but called): `p = 0x1cdf0(n)`; if p is non-NULL, `memset(p, 0, n)`; returns p or NULL. 0x1cdf0 forwards to an allocator at 0x1cdf8, not analysed.

The memset/memcpy identities come from argument shape only. The 0x248a8 and 0x248b8 thunks are indirect (`ldr ip,[pc]; bx ip`), so no symbol confirms them.

## Issues to verify

1. **Leak:** the temp buffer from 0x144a0 (stored at `[sp+0x10]`) is never freed in this function. The only `bl` calls in the function are to logging, the 0x144a0/0x144c0/0x144d4 helpers, 0x15358 on struct members, 0x16918 on `[arg+0x60]`, 0x17068, and 0x16fd4. None frees the temp. It is a leak unless the allocator is arena-based.
2. **Capacity contract:** in the B > C path the function writes B bytes into S without checking S's capacity. This is safe only if the caller guarantees `capacity(S) >= B`. If `[arg+0x44]` is an allocation size rather than a valid length, every B > C call is an out-of-bounds write. Check the struct definition.
3. **Unverified:** the B == C tail (fifth-argument contract and its later branches), the success return value, and the semantics of 0x15358, 0x16918, 0x16fd4, 0x17068, 0x1d2f4, and 0x1cdf8.
