# mdtp TA triage (2026-12-04)

Loadable from a root client (start_app rc=0). **AArch64 TA**
(ELF Machine EM_AARCH64, Class 64-bit) - important: the TEE on this
device runs 64-bit TAs, unlike the 32-bit fpctzapp/goodixfp family.

Image:
- code PT_LOAD: file 0x3000, VA 0, size 0x14C9A1 (b02, 1362273 B);
- data: file 0x14F970, VA 0x14D000, size 277776 (memsz ~0x125000);
- RW/R: VA 0x271000/0x272000/0x273000.

Content: ASN.1/X.509 library (certificate verify, CRL, RSA/DSA,
bmpstring, ASN1_CHECK_TLEN, "asn1 parse error", "certificate verify
error") plus content-protection logic. Rich parser surface.

## Framework addressing (same family as securemm/isdbtmm)

- Entry stub at VA 0: `cmp x0,#2; cmp x1,#1; ... bl 0x130000; bl 0x690`
  (QSEE TA start pattern).
- A string pool starts at **0x130CF8** containing "[stub]", the log
  formats `"%s: Cmd failed: cmd id %d"` (0x130D25), the function name
  `mdtp_cmd_handler` (0x130D3F), `"%s: Cmd failed: cmd id %d != %d"`,
  `"%s: Cmd failed: req len %d buff len %d, rsp len %d buff len %d"`,
  `"%s: Cmd %d OK"`, `"%s: Cmd %d is not allowed in state 0x%x"`,
  `"%s: Cmd failed"`, `tz_app_cmd_handler` (0x130DFC).
- A per-function getter at 0x84 returns the pool base (0x130CF8) with
  `adrp x0,#0x130000; add x0,x0,#0xcf8`. 577 direct BL call sites use
  it; strings are referenced as pool base + offset (mdtp_cmd_handler =
  +0x47).
- No direct ADRP+ADD to the dispatcher strings; a first scan for
  `add x?, x?, #0x47/#0x2d/#0xb9/#0xc9` within 20 instructions of a
  getter call found none - the log macro likely calls the getter once
  per function and reuses the base later (or through a thunk).

## Next

1. Anchor `mdtp_cmd_handler`: find the getter that returns the pool
   base used by that function (scan for BL to 0x84 preceded/followed by
   the command-count comparison), or find the command-count check by
   the "Cmd %d is not allowed in state" log.
2. When anchored, map commands and fuzz the ASN.1/certificate parsers
   (structure-aware; the TA is unused on a European unit, but avoid
   state-changing commands until mapped).

## Pointer tables in the RW segment

Scan of the data segments for 64-bit code pointers (VA range
0x1000..0x14C9A1) found two real tables in the RW PT_LOAD at
VA 0x271000:

```
0x271038: 0x130238 0x0CFC40 0x120238 0x0B60C8 0x037608 0x05E77C (6)
0x271518: 0x0DCC08 0x060458 0x0B6140 0x14C93B 0x0EC950 (5)
```

No ADRP+ADD/LDR references to these table bases/offsets were found in
the code with the standard `adrp; ldr/add` patterns, so they are likely
consumed by the TA runtime/loader (or via an indirect base), not by a
command dispatcher. The 0x14DD98 run of 0x1000/0x2000 values is page/
size metadata, not code pointers.

Next: anchor `mdtp_cmd_handler` via the string-pool access pattern
(the log macro loads the pool base and adds per-string offsets 0x2d/
0x47/0xb9/0xc9). A wider scan (function-wide register tracking) or a
decompiler would resolve it; alternatively correlate with the
`tz_app_cmd_handler` entry in the same pool.

## Syscall gateway and table classification

- VA 0x130000 is the TEE syscall gateway, not the app handler:
  `mov w0,#-256; svc #0x1400; ret`; 0x130044 uses `mov w0,#-255;
  svc #0x1401`; 0x1300a4 is a 6-argument generic wrapper around
  `svc #0x1400`. The VA-0 entry stub's `bl 0x130000` is a syscall.
- The RW table at 0x271038 mixes data (0x130238 -> data/udf) and real
  AArch64 functions (0x0CFC40, 0x120238, 0x0B60C8, 0x037608, 0x05E77C,
  all with normal prologues and ADRP-loaded globals). It is an ops/
  runtime table, not a command registry; 0x271518 is similar.

The dispatcher `mdtp_cmd_handler` is still not anchored; the remaining
routes are the string-pool access pattern with full register tracking
(decompiler-grade) or the framework registry the TEE uses to invoke
`tz_app_cmd_handler`.

## Strategy note

mdtp is AArch64 with ASN.1/X.509 parsers - the richest remaining TA
surface, but anchoring is expensive and blind command sweeps are unsafe
(content-protection keys). If the next static pass does not anchor it,
the loop should pivot to a dynamic, non-destructive surface (e.g. IFAA
schema with the existing oracle) or reassess.

## App init and callback (anchor found)

- Init function **0x690** fills the TEE app descriptor at
  **0x14DA30** (data segment) with function pointers and values:
  +8 = 0x740 (Thumb?AArch64 callback), +16/+24/+32/+40/+56/+64/+72/+80
  = globals or function results (bl 0x12d0, 0x12c4, 0x1458), +88 = 0x40,
  +96 = global, +104 = 4. The VA-0 entry stub calls this init.
- Callback **0x740** validates a framework request structure at x19:
  - w1 (16-bit): {0xFFFE, 0xFFFF} -> 0; 0 -> proceed; other -> error;
  - requires w3 == **0x1101** (magic/ID);
  - requires [x19+8] == 8;
  - builds two 64-bit values from the bytes at x19+16..31 (two
    little-endian u64s) and calls **0xE00** with them, then calls
    0x528 with a global.
  This is the TEE app ABI layer (framework request), not yet the
  user-visible command dispatcher.

Next: follow 0xE00 (the actual processing of the two u64s) and the
descriptor's other pointers; the user command dispatch likely splits
by the values parsed there.

## Shared serializer/type registry (same framework as IFAA)

At 0xECC there is the same type dispatcher seen in the IFAA TA
(`cmp w0,#254; sub w9,w0,#11; cmp #43; ldrsw table` at 0x1030). Each
ID 11..54 jumps to a tiny stub that loads a 16-byte descriptor object
and jumps to 0xF2C, which returns `(descr[0], descr[8])` and lazily
initializes it through 0xE2C / the global pointer at 0x14DAD0 (set by
the 0xE00 trampoline from the app init). Many IDs share the default
0xF54 (unsupported).

Descriptor addresses (data segment):
- id11 0x14DB10, id12 0x14DAF0, id15 0x14DB00, id16 0x14DB30,
  id17 0x14DBC0, id19 0x14DBA0, id20 0x14DB70, id21 0x14DC00,
  id23 0x14DBB0, id25 0x14DB90, id26 0x14DC10, id28 0x14DB40,
  id43 0x14DB20, id45 0x14DB60, id48 0x14DB50;
- id51 0x14CB80, id52 0x14CBF0, id53 0x14CBD0, id54 0x14CBE0
  (page 0x14C000).

This is the same Qualcomm serializer/registry library whose 32-bit
variant appears in IFAA (dispatcher 0x2710, descriptors around
0x1A2A4). Decoding the descriptor contents (after factory init) or the
factor 0xE2C would explain both TAs' wire formats. Next iteration:
disassemble 0xE2C and the factory path at 0x14DAD0.

## Factory path: the serializer is TEE-runtime-provided

0xE2C (lazy descriptor factory) does:

```
ldr x8,[0x14DAD8]   ; object/context pointer supplied at runtime
ldr x9,[0x14DAD0]   ; factory function pointer supplied at runtime
mov x0,x8
mov w1,#0
add x2,sp,#8        ; arg block {w0=type id, 4}
mov w3,#0x1001      ; format/selector
blr x9
```

The two globals 0x14DAD0/0x14DAD8 are written by the trampoline 0xE00,
which receives them as arguments from the TEE app callback 0x740
(built from the request struct bytes at +16..31). So the serializer/
object factory is supplied by the TEE runtime, not implemented in the
TA image; the TA's type registry only stores descriptor objects and
calls back into that runtime factory (selector 0x1001).

Consequence: the wire format of the shared serializer (mdtp and the
32-bit IFAA variant) cannot be recovered from the TA image alone -
the implementation lives in TEE runtime code that is not in /firmware
(the TA callback receives the function pointers at load/entry time).
The IFAA dynamic route (oracle-guided probing) remains the only way
to infer the format, or a TEE runtime image would need to be obtained.

Next: pivot from static schema recovery to the IFAA dynamic oracle
(cmd8/cmd5 liveness) with structured TLV guesses, or another thread.

## Update 2026-12-05: entry/init confirmed, callback/descriptor anchored

Disassembled mdtp.b02 as AArch64 (llvm-objcopy rename .data->.text, then
llvm-objdump):

- Entry VA 0: `cmp x0,#2; cmp x1,#1; bl 0x130000; bl 0x690` (QSEE start).
- 0x84: pool-base getter (`adrp 0x130000; add #0xcf8` = 0x130CF8), as noted.
- 0x690 (init) fills the app descriptor at **0x14DA30**: stores the callback
  `0x740` at +0x8, runtime values at +0x10/+0x18/+0x20/+0x28/+0x30/+0x38/
  +0x40/+0x48/+0x50/+0x58/+0x60/+0x68, then returns. The descriptor and the
  callback are exactly the objects in the earlier triage note.
- Callback 0x740: checks `w1` against a small range (w1+0xFFFF0002 vs 2),
  requires the type word `w3 == 0x1101`, and `[x19+8] == 8` before parsing the
  request buffer; the body reads bytes at x19+0x10/x11/x12/x14 and packs them
  (`bfi`). This is the 0x1101 request parser identified earlier.

So the framework/dispatch layout is now fully anchored; remaining work is the
semantic audit of the 0x1101 parser and the type registry (0xECC/table
0x1030) against crafted request buffers. Note that this TA is unrelated to
the boot-time `bbss_insecure` BSI tag; the EDL/Pico HWI route remains the
primary unlock path.
