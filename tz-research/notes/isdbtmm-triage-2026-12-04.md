# isdbtmm TA triage (2026-12-04)

Loadable from a root client (start_app rc=0). Image:
- code PT_LOAD: file 0x3000, VA 0, size 0x12555 (b02, 75093 B), **ARM**
  (not Thumb; the thunk area decodes as ARM);
- data: file 0x15560, VA 0x13000, size 33392 (b03);
- RW/R segments VA 0x3D000/0x3E000/0x3F000.

## Entry / thunks

- VA 0 is a startup stub: `cmp r0,#2; cmp r1,#1; ... bl 0x10600; blx 0xc88`
  (framework/libc-style prologue, same shape as fpctzapp/alipay).
- 0x10688..0x10790 is an import thunk table: each stub is
  `ldr r12,[pc,#4]; add r12,pc,r12; bx r12` with a negative
  PC-relative literal (calls into the QSEE runtime library).

## Handler strings (VA, all inside the code segment)

```
0x10a41 "isdbtmm_cmd_handler" (func name in format)
0x10a58 "Unknown command\n"
0x10aa1 "Illegal cmd/rsp buffer sizes for cmd=%X"
0x10e1b "Isdbtmm_SfsRead FAILED! invalid command parameters"
0x10ece "Isdbtmm_Sfswrite FAILED! invalid command parameters"
0x111ef "Path len invalid"
```

## Safety warning

Strings show version/RPMB logic: `version_Init_Rpmb_Partition`,
`version_Protect_And_Write_Rpmb_File`, `version_Read_And_Verify_Rpmb_File`,
`version_Delete_Entry_Version`, etc. **Do not blind-fuzz this TA** -
unknown commands could touch RPMB version/rollback state. Only
structure-aware commands after the dispatcher is mapped.

## Anchoring status

Same problem as securemm: no absolute dword pointers in any segment and
no ARM ADR/literal-pool references to the strings. Both TAs share the
QSEE logging scheme (format/ID table). Next: follow the VA-0 startup
call graph (0xc88, 0x10600) to the app init/handler registration, or
locate the `Illegal cmd/rsp buffer sizes` comparison to find the
dispatcher's command-count bound.

## Init function and logging/config struct (0xc88, Thumb)

The VA-0 ARM stub calls `blx 0xc88`, a Thumb init function:

- loads a global struct base (literal @0xd18 + pc) into r4;
- fills r4+0x10,0x14,... with pointers taken from globals
  (`ldr rX,[pc,#imm]; add rX,pc; ldr rY,[rX]; str rY,[r4,#off]`) and
  with results of three calls (`bl` 0x...1832/1812/2082);
- returns `r4+8`.

This is the same table-driven logging/config mechanism seen in
securemm: the strings are reached through this struct/registry, not
by direct ADR/literal references. Next: resolve the literals at
0xd18+ (0x0001263a, 0x0000c41e, ...) and the globals they point to;
that should reveal the app registry entries (and likely the command
dispatch table) for structure-aware probes.

## Init literals resolved (0xc88 builder)

Computed targets (Thumb add-pc idiom):
- struct base `r4 = 0x132CE` (data segment);
- `[r4+16] = 0xd3b` - a Thumb function pointer (0xd3a|1);
- `[r4+24] = *(u32*)0x3D0BA`, `[r4+48] = *(u32*)0x3D092`,
  `[r4+56] = *(u32*)0x3D01E`, `[r4+64] = *(u32*)0x3D02C`,
  `[r4+72] = *(u32*)0x3D024`, `[r4+104] = *(u32*)0x3D018`
  (globals in the RW segment at VA 0x3D000);
- `[r4+88] = 0x130B0` (data pointer, BSS zeros at rest);
- `[r4+96] = 36`, `[r4+112] = 4`; three fields from call results.

RW segment 0x3D000 holds table-like u32 values: 0x3E000, 0x160F4,
0x19AE0, 0x19BE0, 0x130AC, ... and packed globals such as
0x01002511, 0x50F40001, 0x07D00001. Masking the high byte of
0x01002511 gives 0x12510|1 (a Thumb pointer inside the code); these
look like tag|offset relocation/metadata entries, i.e. the QSEE TA
runtime metadata rather than a command table.

Next: decode the packed-pointer/tag scheme (likely loader metadata) or
pivot to mdtp/keymaster; the isdbtmm dispatcher strings are reached
through this runtime registry, not through static string pointers.
