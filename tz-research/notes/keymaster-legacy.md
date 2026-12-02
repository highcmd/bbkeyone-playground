# Keymaster legacy handlers — disassembly, validation and fuzz templates

Target: `artifacts/extracted/keymaster_dev.elf` (ARM32 Thumb-2, stripped, no section
headers). Static analysis only; no device access, no artifact modification.

Tooling: capstone 5.0.9 via `PYTHONPATH`/`sys.path` to
`tools/pylibs`, with a purpose-built linear-sweep disassembler that advances by the
decoded instruction size and selects ARM/Thumb per region (scripts under
`/tmp/km-re/`). All code in this document is Thumb-2 unless explicitly noted.

## 0. Address mapping used

`PT_LOAD` (file_off, vaddr, filesz):

| file_off | vaddr | filesz | perms |
|---|---|---|---|
| 0x3000 | 0x0 | 0x2d079 | R+X |
| 0x30080 | 0x2e000 | 0x4824 | RW |
| 0x34f00 | 0x6b000 | 0x10c | RW (PIC pointer-slot table) |
| 0x35f00 | 0x6c000 | 0x58 | RW |
| 0x36f00 | 0x6d000 | 0x3d8 | RW |

* Executable code: `file = vaddr + 0x3000`.
* The 0x6b000 segment is a PIC pointer table: slot `0x6b0XX` holds the
  *address* of a global (0x31xxx) or function (0x2xxxx / 0x1exxx).
  Code does `ldr rX,[pc,#imm]; add rX,pc; ldr/str ...,[rX]`.
* Calibrated PC convention for that idiom (verified on 0x9a6/0x9aa, 0x784/0x78a,
  0x938/0x93e): literal base = `Align(instr+4,4)`, and the `add rX,pc`
  base = `addr(add)+4` **without** 4-byte alignment. Using align-down here gives
  addresses 2 bytes low; all slot resolutions below use the calibrated form.
* The stack protector global is at `0x2e25c`, initial value `0xdeaddead`
  (slot `0x6b024`); every function compares the saved copy and calls
  `0x1cb6c` (stack-fail) on mismatch.

## 1. TA-visible send-buffer ABI (important correction to earlier notes)

The dispatcher `0x978(r0=send_buf, r1=send_len, r2=rsp_buf, r3=rsp_len)` reads
the command id as `*(u32*)r0` (`0x9c8: ldr r0,[r6]`) and bounds-checks
`r1 > 3` and `r3 > 3` (`0x994`, `0x980`). The QSEECom wrapper chain
`0x6b074 -> 0x21718 -> 0x216fc -> 0x978` passes the same buffer through.

For **legacy commands 0x101..0x113, 0x1001..0x1004, 0x10001..0x10005 the
command parameters are inline in this same buffer at +4, +8, +0xc, ...**.
Direct evidence:

* `0x2c5c` (0x102) does `ldrb r5,[r8,#4]!` on `r8 = arg0` and assembles a u32
  from bytes +4..+7, then `0xdf20` requires it to be `0x20` (KM_ALGORITHM_AES).
* `0x1810` (0x108) assembles `L = u32@+4`, `N = u32@+8`.
* `0x2118` (0x109) requires `u32@+4 != 0` and `u32@+8 != 0`.

So the HLOS-side `{cmd;user_ptr;len}` description in the task brief is the
kernel/QSEECom request, not a TA-level pointer field. The TA never dereferences
a pointer stored at +4 for the legacy commands. The exception is 0x202/0x203,
which explicitly interpret `+4` as a *shared RPMB buffer address* and `+8` as
its length (as established in `ta-survey.md` section 1.4).

## 2. Dispatcher and ID -> name table

Dispatcher `0x978`:

```
0x9a6  if (*(u8*)0x31468 == 0) -> 0xa08 "KM not initialized" -> status -1000 (0xFFFFFC18)
0x9c8  cmd = *(u32*)send_buf
       cmd > 0x10000 : 0x10001..0x10005 -> 0x19628
       cmd > 0x1000  : 0x1001..0x1004   -> tbb 0xa72 (table 0xa76)
       cmd > 0x100   : 0x101..0x113     -> tbh 0xaa4 (table 0xaa8)
       cmd >= 0x200  : 0x200..0x207     -> tbb 0xb52 (table 0xb56)
       1..4          -> 0x1745c
0x9b4  log "cmd_id=%s" via name lookup 0x14e44
```

`0x14e44` walks a **35-entry table at VA 0x30244, stride 0x68**
(first u32 of each entry is the numeric command id, name string at +4).
The table is the authoritative ID map (extracted in full):

| id | name | handler |
|---|---|---|
| 0x101 | KEYMASTER_GET_SUPPORTED_ALGORITHMS | 0x2b3c |
| 0x102 | KEYMASTER_GET_SUPPORTED_BLOCK_MODES | 0x2c5c |
| 0x103 | KEYMASTER_GET_SUPPORTED_PADDING_MODES | 0x2db0 |
| 0x104 | KEYMASTER_GET_SUPPORTED_DIGESTS | 0x2f04 |
| 0x105 | KEYMASTER_GET_SUPPORTED_IMPORT_FORMATS | 0x3058 |
| 0x106 | KEYMASTER_GET_SUPPORTED_EXPORT_FORMATS | 0x3190 |
| 0x107 | KEYMASTER_ADD_RNG_ENTROPY | tbh -> **0xafa (bare return, no log/status)** |
| 0x108 | KEYMASTER_GENERATE_KEY | 0x1810 |
| 0x109 | KEYMASTER_GET_KEY_CHARACTERISTICS | 0x2118 |
| 0x10a | (unassigned) | tbh -> 0xae8 invalid-cmd log |
| 0x10b | KEYMASTER_IMPORT_KEY | 0x12edc |
| 0x10c | KEYMASTER_EXPORT_KEY | 0x138f8 |
| 0x10d | KEYMASTER_DELETE_KEY | 0x5a78 (0x77c-gated) |
| 0x10e | KEYMASTER_DELETE_ALL_KEYS | 0x5d30 (0x77c-gated) |
| 0x10f | KEYMASTER_BEGIN | 0x4b9c |
| 0x110 | (unassigned) | tbh -> 0xae8 invalid-cmd log |
| 0x111 | KEYMASTER_UPDATE | 0x3fd8 |
| 0x112 | KEYMASTER_FINISH | 0x34c8 |
| 0x113 | KEYMASTER_ABORT | 0x32c8 |
| 0x200 | KEYMASTER_GET_VERSION | inline 0xb5e |
| 0x201 | KEYMASTER_SET_ROT | 0x12a18 (fuse-gated) |
| 0x202 | KEYMASTER_READ_KM_DEVICE_STATE | 0x12658 (fuse-gated) |
| 0x203 | KEYMASTER_WRITE_KM_DEVICE_STATE | 0x12838 (fuse-gated) |
| 0x204 | KEYMASTER_MILESTONE_CALL | 0x15684 |
| 0x205 | KEYMASTER_GET_AUTH_TOKEN_KEY | 0x1571c |
| 0x206 | KEYMASTER_SECURE_WRITE_PROTECT | 0x12c80 (fuse-gated) |
| 0x207 | KEYMASTER_SET_VERSION | inline 0xc4c |
| 0x1001 | GK_ENROLL | 0x11068 (0x77c-gated) |
| 0x1002 | GK_VERIFY | 0x11d34 (0x77c-gated) |
| 0x1003 | GK_DELETE_USER | 0x123c8 (0x77c-gated) |
| 0x1004 | GK_DELETE_ALL_USERS | 0x12448 (0x77c-gated) |
| 0x10001 | KEYMASTER_SOTER_GENERATE_ATTK | 0x19628 (range handler) |
| 0x10002 | KEYMASTER_SOTER_VERIFY_ATTK | 0x19628 |
| 0x10003 | KEYMASTER_SOTER_EXPORT_ATTK_PUBLIC | 0x19628 |
| 0x10004 | KEYMASTER_SOTER_GET_DEVICE_ID | 0x19628 |
| 0x10005 | KEYMASTER_SOTER_EXPORT_SOTER | 0x19628 |
| 0xffffffff| KEYMASTER_INVALID | name only |

**Which commands call 0x77c** (verified in every tbh/tbb stub): 0x102? no;
the only legacy stubs that call it are **0x10d (0xdb4) and 0x10e (0xdd2)**.
It is also called by 0x200 (0xb5e), 0x202 (0xbc6), 0x203 (0xbe2), 0x205 (0xc10),
0x206 (0xc2e), and 0x1001..0x1004 (0xa7a/0xafe/0xb1a/0xb36).
0x101, 0x102..0x106, 0x108, 0x109, 0x10b, 0x10c, 0x10f, 0x111, 0x112, 0x113
do **not** call 0x77c (stubs at 0xace, 0xd24, 0xd34, 0xd44, 0xd54, 0xd64,
0xd74, 0xd84, 0xd94, 0xda4, 0xdf0, 0xe00, 0xe10, 0xe20 branch straight to
their handlers).

## 3. 0x77c — full disassembly and semantics

### 3.1 Listing (Thumb-2, 0x77c..0x948; literal pool 0x94c..0x977)

```
0000077c: 2de9f047  push.w {r4,r5,r6,r7,r8,sb,sl,lr}
00000780: 03af      add    r7,sp,#0xc
00000782: 84b0      sub    sp,#0x10
00000784: dff8c491  ldr.w  sb,[pc,#0x1c4]      ; -> 0x6a896
00000788: 0025      movs   r5,#0
0000078a: f944      add    sb,pc               ; sb = 0x6b024 (slot -> 0x2e25c)
0000078c: d9f80010  ldr.w  r1,[sb]             ; r1 = 0x2e25c
00000790: dff8bca1  ldr.w  sl,[pc,#0x1bc]      ; -> 0x6a920
00000794: 1446      mov    r4,r2               ; r4 = rsp_buf
00000796: 0b68      ldr    r3,[r1]             ; canary value
00000798: fa44      add    sl,pc               ; sl = 0x6b0bc (slot -> 0x31451)
0000079a: 0646      mov    r6,r0               ; r6 = cmd_buf
0000079c: 0393      str    r3,[sp,#0xc]        ; save canary
0000079e: 8df80050  strb.w r5,[sp]             ; local out-byte = 0
000007a2: daf800c0  ldr.w  ip,[sl]             ; ip = 0x31451
000007a6: 9cf80010  ldrb.w r1,[ip]             ; latch byte
000007aa: 0029      cmp    r1,#0
000007ac: 40f0a980 bne.w  0x902               ; if latched -> return 0
000007b0: 6846      mov    r0,sp
000007b2: 15f047fe  bl     0x16444             ; km_query_rpmb_enablement(&local)
000007b6: 8046      mov    r8,r0
000007b8: b8f1000f  cmp.w  r8,#0
000007bc: 19d0      beq    0x7f2
000007be: 6549      ldr    r1,[pc,#0x194]      ; fmt "km_query_rpmb_enablement() failed=%ld!"
000007c0: 4246      mov    r2,r8
000007c2: 7944      add    r1,pc
000007c4: 0820      movs   r0,#8
000007c6: 1cf095fd  bl     0x1d2f4             ; log(level 8)
000007ca: 3068      ldr    r0,[r6]             ; cmd id
000007cc: 40f20112  movw   r2,#0x101
000007d0: b2eb500f  cmp.w  r2,r0,lsr #1        ; (cmd>>1)==0x101 ? (cmd==0x202/0x203)
000007d4: 33d1      bne    0x83e
000007d6: 04f8088f  strb   r8,[r4,#8]!         ; status at rsp+8
000007da: 4fea1863  lsr.w  r3,r8,#0x18
000007de: 4fea184c  lsr.w  ip,r8,#0x10
000007e2: 4fea1825  lsr.w  r5,r8,#8
000007e6: e370      strb   r3,[r4,#3]
000007e8: 84f802c0  strb.w ip,[r4,#2]
000007ec: 6570      strb   r5,[r4,#1]
000007ee: 4546      mov    r5,r8
000007f0: 87e0      b      0x902
000007f2: 9df80020  ldrb.w r2,[sp]             ; rpmb_enabled flag
000007f6: 002a      cmp    r2,#0
000007f8: 00f07f80  beq.w  0x8fa               ; not enabled -> pass/latch
000007fc: 01a8      add    r0,sp,#4
000007fe: 1cf0e7fa  bl     0x1cdd0             ; qsee_get_secure_state(&local[4])
00000802: 8046      mov    r8,r0
00000804: b8f1000f  cmp.w  r8,#0
00000808: 27d0      beq    0x85a
0000080a: 5349      ldr    r1,[pc,#0x14c]      ; fmt "qsee_get_secure_state() failed=%ld!"
0000080c: 4246      mov    r2,r8
0000080e: 7944      add    r1,pc
00000810: 0820      movs   r0,#8
00000812: 1cf06ffd  bl     0x1d2f4
00000816: 3268      ldr    r2,[r6]
00000818: 40f20113  movw   r3,#0x101
0000081c: b3eb520f  cmp.w  r3,r2,lsr #1
00000820: 37d1      bne    0x892
00000822: 04f8088f  strb   r8,[r4,#8]!
00000826: 4fea186c  lsr.w  ip,r8,#0x18
0000082a: 4fea1845  lsr.w  r5,r8,#0x10
0000082e: 4fea1821  lsr.w  r1,r8,#8
00000832: 84f803c0  strb.w ip,[r4,#3]
00000836: a570      strb   r5,[r4,#2]
00000838: 4546      mov    r5,r8
0000083a: 6170      strb   r1,[r4,#1]
0000083c: 61e0      b      0x902
0000083e: 4fea1861  lsr.w  r1,r8,#0x18         ; (non-0x202/0x203 error layout)
00000842: 4fea184a  lsr.w  sl,r8,#0x10
00000846: 4fea1820  lsr.w  r0,r8,#8
0000084a: 84f80080  strb.w r8,[r4]             ; status at rsp+0
0000084e: 4546      mov    r5,r8
00000850: e170      strb   r1,[r4,#3]
00000852: 84f802a0  strb.w sl,[r4,#2]
00000856: 6070      strb   r0,[r4,#1]
00000858: 53e0      b      0x902
0000085a: dff80081  ldr.w  r8,[pc,#0x100]      ; -> 0x6a7b4
0000085e: 404b      ldr    r3,[pc,#0x100]      ; -> 0x6a872
00000860: f844      add    r8,pc               ; r8 = 0x6b018 (slot -> 0x2eea8)
00000862: d8f80000  ldr.w  r0,[r8]             ; r0 = 0x2eea8
00000866: 7b44      add    r3,pc               ; r3 = 0x6b0dc (slot -> 0x31440)
00000868: 1a68      ldr    r2,[r3]             ; r2 = 0x31440 (output buffer)
0000086a: 0021      movs   r1,#0
0000086c: 0068      ldr    r0,[r0]             ; r0 = *(0x2eea8) = 3 (enum)
0000086e: 4ff00008  mov.w  r8,#0
00000872: 1ef057fa  bl     0x1ed24             ; rpmb_provisioned_query(op=3,0,buf)
00000876: d0b1      cbz    r0,0x8ae
00000878: 3a49      ldr    r1,[pc,#0xe8]       ; fmt "QSEE_STOR_RPMB_NOT_PROVISIONED"
0000087a: 0820      movs   r0,#8
0000087c: 7944      add    r1,pc
0000087e: 1cf039fd  bl     0x1d2f4
00000882: dff8e4c0  ldr.w  ip,[pc,#0xe4]       ; -> 0x6a7d6
00000886: fc44      add    ip,pc               ; ip = 0x6b060 (slot -> 0x31450)
00000888: dcf80060  ldr.w  r6,[ip]             ; r6 = 0x31450
0000088c: 86f80080  strb.w r8,[r6]             ; *0x31450 = 0
00000890: 33e0      b      0x8fa               ; latch + return 0
00000892: 4fea186a  lsr.w  sl,r8,#0x18
00000896: 4fea1840  lsr.w  r0,r8,#0x10
0000089a: 4fea1822  lsr.w  r2,r8,#8
0000089e: 84f80080  strb.w r8,[r4]
000008a2: 4546      mov    r5,r8
000008a4: 84f803a0  strb.w sl,[r4,#3]
000008a8: a070      strb   r0,[r4,#2]
000008aa: 6270      strb   r2,[r4,#1]
000008ac: 29e0      b      0x902
000008ae: 14f069fd  bl     0x15384             ; km_open_partition()
000008b2: 8046      mov    r8,r0
000008b4: b8f1000f  cmp.w  r8,#0
000008b8: 18d0      beq    0x8ec
000008ba: 2c49      ldr    r1,[pc,#0xb0]       ; fmt "km_open_partition() failed=%ld!"
000008bc: 4246      mov    r2,r8
000008be: 7944      add    r1,pc
000008c0: 0820      movs   r0,#8
000008c2: 1cf017fd  bl     0x1d2f4
000008c6: 3568      ldr    r5,[r6]
000008c8: 40f20111  movw   r1,#0x101
000008cc: b1eb550f  cmp.w  r1,r5,lsr #1
000008d0: 26d1      bne    0x920
000008d2: 04f8088f  strb   r8,[r4,#8]!
000008d6..000008e8  store status bytes at rsp+8..+0xb
000008ea: 25e0      b      0x938
000008ec: dff88480  ldr.w  r8,[pc,#0x84]       ; -> 0x6a76a
000008f0: 0120      movs   r0,#1
000008f2: f844      add    r8,pc               ; r8 = 0x6b060 (slot -> 0x31450)
000008f4: d8f80010  ldr.w  r1,[r8]             ; r1 = 0x31450
000008f8: 0870      strb   r0,[r1]             ; *0x31450 = 1
000008fa: daf80030  ldr.w  r3,[sl]             ; r3 = 0x31451
000008fe: 0122      movs   r2,#1
00000900: 1a70      strb   r2,[r3]             ; *0x31451 = 1   (latch)
00000902: d9f800c0  ldr.w  ip,[sb]             ; canary slot
00000906: dcf80030  ldr.w  r3,[ip]
0000090a: ddf80c90  ldr.w  sb,[sp,#0xc]
0000090e: b3eb090c  subs.w ip,r3,sb
00000912: 03d1      bne    0x91c
00000914: 2846      mov    r0,r5               ; return r5 (0 or status)
00000916: 04b0      add    sp,#0x10
00000918: bde8f087  pop.w  {r4,r5,r6,r7,r8,sb,sl,pc}
0000091c: 1cf026f9  bl     0x1cb6c             ; stack-smash handler
00000920: 4fea1863  lsr.w  r3,r8,#0x18
...
00000938: 0d49      ldr    r1,[pc,#0x34]       ; -> 0x6b014 (slot -> 0x31468)
0000093a: 4ff0000a  mov.w  sl,#0
0000093e: 7944      add    r1,pc
00000940: 0a68      ldr    r2,[r1]             ; r2 = 0x31468
00000942: 4546      mov    r5,r8
00000944: 82f800a0  strb.w sl,[r2]             ; *0x31468 = 0  (clear KM-init)
00000948: dbe7      b      0x902
```

### 3.2 What 0x77c actually does (address-level)

It does **not** parse the payload. It is a storage/secure-state bring-up gate:

1. `0x7a2-0x7ac`: if latch byte `*0x31451 != 0`, return 0 immediately.
2. `0x7b0-0x7bc`: `km_query_rpmb_enablement(&byte at sp)` via veneer
   `0x16444 -> b.w 0x20788 -> syscall 0xFFFFFF87` (mvn #0x78). On error: log
   `"km_query_rpmb_enablement() failed=%ld!"` (0x24f8e) and return the error.
3. `0x7f2-0x7fa`: if RPMB is **not enabled** (`sp[0]==0`), set `*0x31451=1`
   (0x8fa) and return 0. No secure-state or partition work.
4. `0x7fc-0x812`: `qsee_get_secure_state(&sp[4])` via `0x1cdd0 ->
   syscall 0xFFFFFFB6` (mvn #0x4a). On error: log
   `"qsee_get_secure_state() failed=%ld!"` (0x24fbb), write status, and
   **clear `*0x31468 = 0`** at 0x938-0x944 (KM no longer "initialized").
5. `0x85a-0x876`: RPMB provisioning query `0x1ed24(op=*(u32*)0x2eea8 (=3),
   arg=0, buf=0x31440)`. `0x1ed24` dispatches on `op==3` to `0x204e4`, which
   issues syscall `0xFFFFFFDD` (mvn #0x22 = 0x22->0xFFFFFFDD) with
   (r1=3, r2=0, r3=0x31440) and stack zeros.
   * return != 0: log `"QSEE_STOR_RPMB_NOT_PROVISIONED"` (0x24fe5), set
     `*0x31450 = 0` (0x882-0x88c), latch `*0x31451 = 1`, return 0.
6. `0x8ae-0x8f8`: `km_open_partition()` (0x15384; uses magic `0x4B4D5441`
   = "ATMK" and the QSEE storage API). On error: log
   `"km_open_partition() failed=%ld!"` (0x2500a), write status, clear
   `*0x31468 = 0`, return the error. On success: `*0x31450 = 1`.
7. Every success/no-op exit sets `*0x31451 = 1` (0x8fa) and returns 0.

Global/flag summary:

| global | slot | written by | meaning |
|---|---|---|---|
| 0x31451 | 0x6b0bc | only 0x77c (0x8fa) | one-shot latch: gate already satisfied |
| 0x31450 | 0x6b060 | 0x77c (0 and 1); read by storage helpers 0x15xxx/0x5fxx | storage ready |
| 0x31468 | 0x6b014 | 0x708 (init, =1), 0x758 (shutdown, =0), 0x77c error paths (=0), read by 0x978 | KM initialized |
| 0x3148c | 0x6b0f8 | 0x8c4c only | auth-token-key/provider byte |

An exhaustive PIC-slot scan of the executable segment found the **only**
reference to `0x31451` is 0x77c itself (load 0x790, read 0x7a6, write 0x8fa);
nothing in this image clears it. Therefore, in a given TA instance the first
0x77c invocation performs the checks and all later gated commands short-circuit.
The error paths (qsee_get_secure_state failure, km_open_partition failure) are
the only ways 0x77c can clear `0x31468`, i.e. cause subsequent commands to
return -1000 until re-init.

### 3.3 Response-offset rule discovered here

In the error paths the validator chooses where to write the status by testing
`(cmd_id >> 1) == 0x101`, i.e. cmd_id == 0x202 or 0x203:
`status -> rsp+8` for those two, `status -> rsp+0` for every other command.
This is **not** a payload-version check; the earlier note's
"version 0x202/0x203" reading was a misattribution of this response-layout
selection. (The validator never reads `cmd_buf+4` or any payload byte.)

## 4. Shared helper inventory (relevant to the legacy handlers)

| VA | role | evidence |
|---|---|---|
| 0x148b4(ptr, type) | initialise/validate a keymaster param context; type 0..5 selects 0x14788/0x146b8/0x147fc/0x14844; error -41 | strings at 0x2xxxx; 0x14926 `mvn #0x28` |
| 0x1450c(tag) | returns 1 iff `(tag & 0xE0000000) == 0x80000000` (blob/value tag) | 0x1450c-0x1451a |
| 0x10868(params, count, 0, 0, ctx, 0, -1) | main serialized-param parser; iterates 12-byte entries, invokes per-type vtable in ctx | 0x10868, called from 0x1810 (0x1b66) and IMPORT/others |
| 0xdf20 / 0xdfac / 0xe0d8 / ... | "get supported X(alg, purpose, out)"; alg==0x20 (AES) or 1/3 accepted per variant; bad alg -> -4, bad purpose -> -2 | 0xdf20 etc. |
| 0x1425c / 0x1429c / 0x142dc | 64-bit operation-handle lookup in a fixed 20-entry RAM table (safe linear compare, no index) | 0x1425c-0x14294 |
| 0x156dc(&flag) | fuse-1 gate: syscall via `0x1e748(1,&flag,1)`; returns -11 on syscall failure, else 0 and flag | 0x156dc-0x15710 |
| 0x15570(part, buf, len, off) | **persistent storage write**: validates part<3, len 512-aligned, off+len/512 <= partition sectors, then syscall 0x1ee0c | 0x15570-0x15650 |
| 0x15a78() | allocate 0x3000 zero buffer, write it to KM storage partition 2 (`0x15570(2,buf,0x3000,0)`) | 0x15a78-0x15af8 |
| 0x143b4() | clear RAM operation-handle table (up to 0x14 entries) | 0x143b4-0x1443c |
| 0x1d2f4(level, fmt, ...) | logging | used everywhere |

KM tag table is at VA 0x2f0cc (43 entries, stride 0x68, u32 tag then name).
The 12-byte serialized parameter entry used by GENERATE/IMPORT is
`{ u32 tag; u32 value_or_blob_offset; u32 blob_len; }`:

* blob tags (`tag & 0xE0000000 == 0x80000000`: APPLICATION_ID 0x90000259,
  APPLICATION_DATA 0x900002bc, ROOT_OF_TRUST 0x900002c0, ASSOCIATED_DATA
  0x900003e8, NONCE 0x900003e9, AUTH_TOKEN 0x900003ea, SOTER blob tags)
  use `value_or_blob_offset` (relative to the parameter-table base) plus
  `blob_len`;
* non-blob tags (enum/uint/ulong/bool/date) use `value_or_blob_offset` as the
  inline value and ignore `blob_len`.

## 5. Legacy handlers 0x101..0x113

Common conventions below: `cmd_buf` = dispatcher arg0, `cmd_len`/`rsp_len` =
arg1/arg3. All statuses are written little-endian at `rsp+0` unless stated.
A failed length check returns **-21 (0xFFFFFFEB, KM_ERROR_INVALID_INPUT_LENGTH)**
and writes it into `rsp[0]` only when `rsp_len >= 4`; otherwise it returns -21
without touching the response.

### 5.1 GET_SUPPORTED_* (0x101..0x106)

Request: `{ u32 cmd; u32 alg; [u32 purpose]; }`

| cmd | handler | required len | fields read | calls |
|---|---|---|---|---|
| 0x101 | 0x2b3c | cmd>=4, rsp>=0xc | none | 0x148b4(sp,4), 0xdef0 |
| 0x102 | 0x2c5c | cmd>=0xc, rsp>=0xc | alg=u32@4, purpose=u32@8 | 0x148b4(sp,4), 0xdf20(alg,purpose,sp) |
| 0x103 | 0x2db0 | cmd>=0xc, rsp>=0xc | alg=u32@4, purpose=u32@8 | 0xdfac |
| 0x104 | 0x2f04 | cmd>=0xc, rsp>=0xc | alg=u32@4, purpose=u32@8 | 0xe0d8 |
| 0x105 | 0x3058 | cmd>=8, rsp>=0xc | alg=u32@4 | 0x148b4(sp,4), then format query |
| 0x106 | 0x3190 | cmd>=8, rsp>=0xc | alg=u32@4 | same |

Response: `{ s32 status @0; u32 count @4; u32 items[count] @8 }`.
`count` is taken from local `[sp+0x50]`; if `count > rsp_len-8` the handler
returns **-29 (KM_ERROR_INSUFFICIENT_BUFFER_SPACE)** and stores the required
count at rsp+4 anyway (0x2bf4-0x2c1c).

Statuses: alg not accepted -> **-4 (KM_ERROR_UNSUPPORTED_ALGORITHM)**; purpose
> 1 -> **-2 (KM_ERROR_UNSUPPORTED_PURPOSE)**; too-short cmd/rsp -> -21;
response too small -> -29. No attacker data is copied into TZ memory; the
handlers only read two scalar fields.

### 5.2 0x108 GENERATE_KEY (0x1810)

Length checks: `cmd_len >= 0xc` and `rsp_len >= 0x20` (0x1840-0x184c).

Header (all little-endian, inline):

```
+0x00 u32 cmd = 0x108
+0x04 u32 L   offset to the parameter table (must be > 0xb)
+0x08 u32 N   number of 12-byte parameter entries (must be > 0)
+0x0c .. L-1  embedded blob area (not dereferenced by this handler;
              likely SOTER/key-material input; content unused here)
+0(L)  N * 12 bytes of {tag, value_or_off, len}
+0(L+N*12) .. cmd_len-1   value bytes for blob tags, addressed by
              value_or_off relative to L; value_or_off must be >= N*12
```

Checks in order (all with overflow guards):

* `L != 0`, `N != 0` else -21 (0x189e-0x18b0).
* `cmd_len != 0xc` (0x18ba) else -29: there must be room beyond the header.
* `cmd_buf + L` must not wrap; `L > 0xb`; `cmd_len >= L` (0x18c0-0x1934).
* `UINT_MAX / N > 0xb` (N*12 cannot overflow); `cmd_len - L >= N*12`
  (0x1936-0x1960).
* per-entry loop 0x19ec-0x1a9a: for blob tags, `off >= N*12`, `off+len`
  within the value area, values monotonically advance without overlap;
  failures -> -29.
* then the serialized params are re-parsed by 0x10868 (0x1b66), 0x8b04
  (0x1bcc), 0x17ac (0x1c32), 0x61b4 (0x1c38? calls at 0x1c98), 0x60bc,
  0x1aee8 and 0x1af7c - these are the "validate_keymaster_key_param",
  "keymaster_old_validate", indirect-list validators named by the strings at
  0x2837e/0x28689/0x28bb3/0x28ce6/0x28e4c/0x28e8a.

Memory-safety posture: the offset/length pairs are attacker-controlled but are
checked with explicit wrap tests (`cmn.w`/`mvn; cmp`) and a running cursor.
This is the deepest parser in the legacy set and the most valuable fuzz target;
subtle arithmetic or vtable dispatch errors are plausible even though the
obvious checks are present.

### 5.3 0x109 GET_KEY_CHARACTERISTICS (0x2118)

Length: `cmd_len >= 0x1c` (28), `rsp_len >= 0x18` (24) (0x214e-0x215a).

Header `{ cmd; u32 @4; u32 @8; u32 @0xc; u32 @0x10; ... }`; `u32@4 != 0` and
`u32@8 != 0` are required (0x21a2, 0x21c2). The handler then reads `@0xc` and
`@0x10` and performs pointer+0x1c overflow checks (0x21c8) and offset/length
checks (0x22b0-0x2314: requires an offset field > 0x1b, `cmd+off` no-wrap,
length within input; failures `-29`/`-4`). It validates a key blob plus a
parameter set. Exact semantics of @4/@8 (offset/length versus two lengths) is
**inferred** from the arithmetic; the hard requirements (@4,@8 nonzero,
cmd>=0x1c) are verified.

### 5.4 0x10b IMPORT_KEY (0x12edc)

Length: `cmd_len >= 0x18` (24), `rsp_len >= 0x20` (32) (0x12f0c-0x12f12).

Header:

```
+0x00 u32 cmd = 0x10b
+0x04 u32 (read later; semantics not fully traced)
+0x08 u32 L   offset to param table (> 0x17, <= cmd_len)
+0x0c u32 N   param count (> 0, N*12 <= cmd_len - L)
+0x10 u32 (read later)
+0x14 u32 (read later)
+0x18 .. L-1  key-material blob region (expected; used by downstream validators)
+0(L)  N*12 param entries, same {tag,value/off,len} format as 0x108
```

Checks are structurally identical to GENERATE_KEY but based at 0x18:
`L,N != 0` else -21; `cmd_len == 0x18` -> -29; wrap/`L>0x17`/`cmd_len>=L`;
`UINT_MAX/N>0xb`; `cmd_len-L >= N*12`; then the same per-entry blob-value
checks (0x13006-0x131ac) and the same 0x10868-family parsers.

### 5.5 0x10c EXPORT_KEY (0x138f8)

Length: `cmd_len >= 0x20` (32), `rsp_len >= 0x18` (24) (0x13922-0x1392e).

Calls `0x13d2c(cmd,cmd_len,rsp,rsp_len)` first (key-blob validator). Then reads
`u32@+8` and compares with **0x644** (0x139c0-0x139ce): if equal it logs and
re-runs 0x13d2c; otherwise it initialises a param context
`0x148b4(sp+0x14, type=2)` and continues the key-blob/parameter validation.
Then `0x18218(cmd)` is called for the actual export (0x139f0-0x139f4).
Attacker-controlled fields are the key-blob bytes and parameter table; the
early magic/length checks are the reachable surface.

### 5.6 0x10d DELETE_KEY (0x5a78) and 0x10e DELETE_ALL_KEYS (0x5d30)

Both are **0x77c-gated** in their stubs (0xdb4/0xdd2) before the handler runs.

DELETE_KEY: `cmd_len >= 0xc`, `rsp_len >= 4`. Reads `A = u32@+4`,
`B = u32@+8`; both must be nonzero (0x5af6, 0x5b14). Then requires no-wrap
`cmd_buf+A`, `A > 0xb`, `A <= cmd_len`, and `A-0xc + B` no-wrap
(0x5b18-0x5ba4). The blob is at `cmd+0xc` with length `A-0xc`; `B` is an
additional length used by the validator (inferred). It then looks up a RAM
operation handle (0x1425c) and returns. No persistent write was found in this
handler.

DELETE_ALL_KEYS: `cmd_len >= 4`, `rsp_len >= 4`. Calls `0x15a78()` then
`0x143b4()`. `0x15a78` **allocates 0x3000 bytes, zeroes them, and writes them
to persistent KM storage partition index 2** via
`0x15570(part=2, buf, len=0x3000, off=0)` (0x15ab4-0x15abc). This is a
destructive RPMB-backed write reachable with a 4-byte request, gated only by
0x77c (not by the fuse-1 gate). Any lock/flag state is checked inside 0x15a78
(byte `*0x31450` at 0x15a7c: if zero, it returns 0 without writing).

### 5.7 BEGIN (0x10f), UPDATE (0x111), FINISH (0x112), ABORT (0x113)

| cmd | handler | cmd_len | rsp_len | fields | statuses |
|---|---|---|---|---|---|
| 0x10f | 0x4b9c | >=0x18 | >=0x1c | `@8 != 0`, `@0xc != 0`; operation type 6 at sp+0x2c; key blob + params | -21, -29, param/blob errors |
| 0x111 | 0x3fd8 | >=0x1c | >=0x14 | 8-byte op handle at +4/+8; inline data `[0xc, cmd_len)`; handle must be nonzero | -21; invalid handle -> lookup fail |
| 0x112 | 0x34c8 | >=0x1c | >=0x10 | 8-byte op handle at +4/+8; inline data `[0xc, cmd_len)` | -21; -28 on bad handle |
| 0x113 | 0x32c8 | >=0xc | >=4 | 8-byte op handle at +4/+8 | -21; handle 0 -> **-28** (0x3374 path) |

The operation handle is a 64-bit value compared linearly against a 20-entry
RAM table by `0x1425c`; there is no attacker-controlled index, so handle
fuzzing only yields lookup failures (-28), not OOB. UPDATE/FINISH/ABORT copy
the inline data only through the operation object; the interesting memory
safety surface is in BEGIN/UPDATE parameter and blob handling, not in the
handle lookup.

### 5.8 0x107, 0x10a, 0x110 (invalid / unassigned)

* 0x107 (ADD_RNG_ENTROPY) tbh entry is `0x0029` -> **0xafa**, the dispatcher's
  bare epilogue: no log, no status write, return value ignored by the wrapper.
  The HLOS response buffer is left unchanged.
* 0x10a and 0x110 tbh entries are `0x0020` -> **0xae8**, which logs
  `"KM::Invalid.cmd Id =%s"` via 0x14e44 and returns without a status write.

## 6. Gatekeeper 0x1001..0x1004 and SOTER 0x10001..0x10005

All four GK commands are 0x77c-gated before the handler.

| cmd | handler | cmd_len | rsp_len | fields read | downstream |
|---|---|---|---|---|---|
| 0x1001 GK_ENROLL | 0x11068 | >=0x20 | >=0xc | u32@0x18 != 0; u32@0x1c; more GK blob fields | gatekeeper enroll/verify logic |
| 0x1002 GK_VERIFY | 0x11d34 | >=0x20 | >=0xc | u32@0x10 != 0; u32@0x14; more | gatekeeper verify logic |
| 0x1003 GK_DELETE_USER | 0x123c8 | >=8 | >=4 | u32@+4 = user id; calls 0x15f50(user_id) | status at rsp[0] |
| 0x1004 GK_DELETE_ALL_USERS | 0x12448 | >=4 | >=4 | none; calls 0x16054() | status at rsp[0] |

SOTER range handler `0x19628` (dispatched for 0x10001..0x10005):

1. calls `0x1aee8(&ctx)` to obtain the SOTER capability/context;
2. if `ctx[0] == 0` it logs and returns **-1000 (0xFFFFFC18,
   KM_ERROR_UNKNOWN_ERROR)** with status at `rsp[0]` (0x19674-0x196b0);
3. otherwise it checks `cmd_len >= 4`, validates `cmd-0x10001 <= 4`, and
   `tbb`s to sub-handlers (0x196d4).

So the observed -1000 for 0x10001..0x10005 is most likely the SOTER handler's
"capability context unavailable" result (the probe had no valid SOTER state),
not the dispatcher's "KM not initialized" path; both produce the same constant.

## 7. Concrete payload templates

All multi-byte fields are little-endian. "cmd_len" is the send-buffer length
(pass to QSEECom); "rsp_len" the receive-buffer length. For legacy commands the
send buffer is the request itself (word0 = TA cmd id, fields inline).

### T1 - GET_SUPPORTED_ALGORITHMS (0x101)
```
u32 cmd = 0x101
cmd_len = 4, rsp_len >= 0xc
expect: rsp = { 0 ; count ; items... }   (observed {0,0x10,...} on the unit)
malformed: cmd_len 0..3 -> dispatcher invalid path, no status write
```

### T2 - GET_SUPPORTED_BLOCK_MODES / PADDING_MODES / DIGESTS (0x102/0x103/0x104)
```
u32 cmd   = 0x102 | 0x103 | 0x104
u32 alg   = 0x20 (AES) | 1 (RSA) | 3 (EC), per-handler mask
u32 purpose = 0 | 1
cmd_len = 0xc, rsp_len >= 0xc
expect alg=0x20,purpose<=1: { 0 ; count ; u32 modes... }
alg=0 -> rsp[0] = 0xfffffffc (-4); purpose>1 -> 0xfffffffe (-2)
cmd_len<0xc or rsp_len<0xc -> 0xffffffeb (-21)
zeroed request (alg=0) reproduces the observed -4.
```

### T3 - GET_SUPPORTED_IMPORT/EXPORT_FORMATS (0x105/0x106)
```
u32 cmd = 0x105 | 0x106
u32 alg = 0x20 | 1 | 3
cmd_len = 8, rsp_len >= 0xc
expect: { 0 ; count ; u32 formats... }; alg=0 -> -4
```

### T4 - GENERATE_KEY (0x108) - structural minimum
```
offset  value
0x00    0x00000108            cmd
0x04    0x0000000c            L  (params start; >0xb, <=cmd_len)
0x08    0x00000001            N  (count; >0)
0x0c    0x20000001            tag KM_TAG_PURPOSE        \
0x10    0x00000001            value (SIGN for purpose 1)  } one 12-byte param
0x14    0x00000000            len                         /
cmd_len = 0x18, rsp_len >= 0x20 (use 0x40+)
```
This passes all structural framing and enters the keymaster param parser; it
will fail later on semantic grounds (missing ALGORITHM/KEY_SIZE/PURPOSE set).
Add tags from the table at 0x2f0cc to drive deeper:
`KM_TAG_ALGORITHM=0x10000002` (value e.g. 0x20), `KM_TAG_KEY_SIZE=0x30000003`
(value 128/256), `KM_TAG_PURPOSE=0x20000001` (value mask of
ENCRYPT/DECRYPT/SIGN/VERIFY). To exercise blob values use e.g.
`KM_TAG_APPLICATION_ID=0x90000259` with `value_or_off = N*12` and
`blob_len = k`, followed by k bytes after the parameter table, cmd_len
increased accordingly.
Malformed: L=0/N=0 -> -21; cmd_len==0xc -> -29; L<=0xb -> -29; L>cmd_len ->
-29; N*12 > cmd_len-L -> -29; blob off < N*12 or overlapping -> -29.

### T5 - GET_KEY_CHARACTERISTICS (0x109) - structural minimum
```
0x00 0x00000109
0x04 nonzero            (required)
0x08 nonzero            (required)
0x0c field c            (read; likely params offset/count)
0x10 field d            (read)
0x14..0x1b zero padding to header length
cmd_len = 0x1c, rsp_len >= 0x18
```
Fields @4/@8 must be nonzero to avoid the early error branch. Exact
offset/length semantics are partially inferred; vary @4/@8 around 0x1c..0x30
and @c/@10 independently in the first fuzz round.

### T6 - IMPORT_KEY (0x10b) - structural minimum
```
0x00 0x0000010b
0x04 0x00000000            (read later; start at 0)
0x08 0x00000018            L: params start (>0x17, <=cmd_len)
0x0c 0x00000001            N: count (>0)
0x10 0x00000000
0x14 0x00000000
0x18 0x20000001 0x00000000 0x00000000   ; one param (tag,value,len=0)
cmd_len = 0x24, rsp_len >= 0x20
```
Malformed: @8==0 or @c==0 -> -21; cmd_len==0x18 -> -29; L<=0x17 -> -29;
L>cmd_len -> -29; N*12 > cmd_len-L -> -29.

### T7 - BEGIN (0x10f)
```
0x00 0x0000010f
0x04 u32 (purpose/alg field - read downstream)
0x08 nonzero   (required)
0x0c nonzero   (required)
... key blob / params ...
cmd_len >= 0x18, rsp_len >= 0x1c
```

### T8 - UPDATE (0x111) / FINISH (0x112)
```
0x00 0x00000111 | 0x00000112
0x04 u32 handle_lo  (64-bit operation handle; nonzero)
0x08 u32 handle_hi
0x0c ... inline input data, length cmd_len-0xc
UPDATE: cmd_len >= 0x1c, rsp_len >= 0x14
FINISH: cmd_len >= 0x1c, rsp_len >= 0x10
For a random/zero handle the lookup fails (no crash); to reach the crypto
path a live handle from a successful BEGIN is required.
```

### T9 - ABORT (0x113)
```
0x00 0x00000113
0x04 u32 handle_lo
0x08 u32 handle_hi
cmd_len = 0xc, rsp_len >= 4
zero/invalid handle -> rsp[0] = 0xffffffe4 (-28)   [observed]
```

### T10 - DELETE_KEY (0x10d)  (0x77c-gated)
```
0x00 0x0000010d
0x04 A (key-blob end offset; >0xb, <=cmd_len)
0x08 B (nonzero; second length/version)
0x0c .. A-1  blob bytes
cmd_len = A (>= 0x10), rsp_len >= 4
```
### T11 - DELETE_ALL_KEYS (0x10e)  (0x77c-gated, DESTRUCTIVE)
```
0x00 0x0000010e
cmd_len = 4, rsp_len >= 4
If 0x77c passes and *0x31450 != 0, writes 0x3000 zero bytes to KM storage
partition 2. Do not send on a device whose keys you want to keep.
```

### T12 - GK (0x1001..0x1004)
```
0x1001 ENROLL:    cmd_len >= 0x20, rsp >= 0xc; u32@0x18 != 0, u32@0x1c read
0x1002 VERIFY:    cmd_len >= 0x20, rsp >= 0xc; u32@0x10 != 0, u32@0x14 read
0x1003 DEL_USER:  { 0x1003, user_id }            cmd_len 8,  rsp >= 4
0x1004 DEL_ALL:   { 0x1004 }                     cmd_len 4,  rsp >= 4
```

### T13 - SOTER (0x10001..0x10005)
```
{ u32 cmd } with cmd_len >= 4, rsp >= 4 (sub-handler may require more)
On this image, without a valid SOTER capability context the handler returns
rsp[0] = 0xfffffc18 (-1000) immediately.
```

## 8. Ranked fuzzing candidates

Ranked by (reaches a parser with minimal framing) x (depth) x (lack of gate):

1. **0x108 GENERATE_KEY (0x1810)** - ungated; deep 12-byte param/value parser,
   then five downstream validators. Structural framing is simple (L, N) and
   fully mapped. Best target for arithmetic/offset bugs.
2. **0x10b IMPORT_KEY (0x12edc)** - ungated; same parser as (1) plus a key-blob
   region and a larger header; likely shares code paths but different field
   base, so bugs unique to the +0x18 layout are plausible.
3. **0x109 GET_KEY_CHARACTERISTICS (0x2118)** - ungated; only three easy
   preconditions (cmd_len>=0x1c, rsp>=0x18, two nonzero words), then key-blob
   and param validation. Header semantics only partly mapped, so seed corpus
   should vary all four header words.
4. **0x10c EXPORT_KEY (0x138f8)** - ungated; key-blob validator plus param
   context; magic 0x644 branch is an easy coverage discriminator.
5. **0x10f BEGIN (0x4b9c)** - ungated; key-blob+params for cryptographic
   operation setup; two nonzero header words required.
6. **0x111 UPDATE / 0x112 FINISH (0x3fd8/0x34c8)** - ungated; inline data is
   passed to crypto code, but reaching it needs a valid 64-bit handle, so seed
   with handles captured from BEGIN.
7. **0x101..0x106 GET_SUPPORTED_*** - shallow but trivial to drive; best used
   to probe algorithm/purpose handling and response-size logic (count/copy),
   not as a memory-corruption target.
8. **0x1001/0x1002 GK_ENROLL/VERIFY** - ungated, cmd_len>=0x20; likely deep
   gatekeeper crypto but the field map is only partially recovered.
9. **0x10d DELETE_KEY** - 0x77c-gated; key-blob validation behind the storage
   gate; fuzz only after establishing the gate state.
10. **0x113 ABORT** - only handle lookup; low value.
11. **0x10001..0x10005 SOTER** - returns -1000 without a capability context;
    low value on this image.
12. **0x10e DELETE_ALL_KEYS** - not a fuzz target: destructive persistent
    write, 4-byte request, gate is only the storage bring-up.

## 9. Status-code map and explanation of the observed runtime results

`mvn #imm` = `~imm` = `-(imm+1)`. Constants seen in these paths:

| value | origin | likely keymaster meaning |
|---|---|---|
| 0xfffffffe (-2) | mvn #1 (0xdf8c etc.) | KM_ERROR_UNSUPPORTED_PURPOSE |
| 0xfffffffc (-4) | mvn #3 (0xdf7a, 0xe02a) | KM_ERROR_UNSUPPORTED_ALGORITHM |
| 0xfffffff1 (-15) | mvn #0xe (0x1287c, 0x1269c) | fuse-1 gate failed (vendor status) |
| 0xffffffeb (-21) | mvn #0x14 (all handlers) | KM_ERROR_INVALID_INPUT_LENGTH |
| 0xffffffe4 (-28) | handle-lookup failure (0x3374) | KM_ERROR_INVALID_OPERATION_HANDLE |
| 0xffffffe3 (-29) | mvn #0x1c | KM_ERROR_INSUFFICIENT_BUFFER_SPACE |
| 0xffffffda (-38) | mvn #0x25 | KM_ERROR_INVALID_ARGUMENT (0x202/0x203 length failure returns this without writing rsp; 0x61f0 and 0x15570 also use it) |
| 0xffffffd9 (-39) | mvn #0x26 | KM_ERROR_UNSUPPORTED_TAG |
| 0xffffffd7 (-41) | mvn #0x28 (0x14926) | KM_ERROR_MEMORY_ALLOCATION_FAILED |
| 0xfffffc18 (-1000) | 0x19692/0x196a8; dispatcher 0xa20 | KM_ERROR_UNKNOWN_ERROR |
| 0xfffffff5 (-11) | mvn #0xa (0x15702) | fuse helper syscall failure |
| 0xfffffff2 (-14) | mvn #0xd (0x1561c) | storage writer failure |
| 0xfffffff8 (-8) | mvn #7 (0x1564c) | storage writer failure |

Observed runtime results, mapped:

* **0x101 -> {0,0x10,...}**: GET_SUPPORTED_ALGORITHMS; status 0, count and list
  copied to rsp+4/+8.
* **0x102/0x103/0x104/0x105/0x106 -> -4**: the zeroed request has algorithm
  = u32@+4 = 0; `0xdf20`/`0xdfac`/... reject it with -4
  (KM_ERROR_UNSUPPORTED_ALGORITHM). Not a gate or length failure.
* **0x108/0x109/0x10b/0x10c/0x111/0x112 -> -21**: initial length/field checks.
  Either the probe response buffer was below the handler requirement
  (0x108: rsp>=0x20; 0x109: rsp>=0x18; 0x10b: rsp>=0x20) or the request was
  below the cmd_len requirement (0x10c: cmd>=0x20; 0x111/0x112: cmd>=0x1c),
  or the zeroed header field was rejected (0x108 L=@4=0; 0x109 @4=0).
* **0x113 -> -28**: zero 64-bit operation handle; 0x32c8 reaches the
  invalid-handle path.
* **0x201/0x206 -> -15 and 0x202/0x203 -> -15 at rsp+8**: 0x77c ran
  successfully first (so the storage environment was healthy and the latch was
  set), then the handler's fuse-1 gate `0x156dc` failed and the handler wrote
  -15 at rsp+8 for the 0x202/0x203 layout. This confirms the gate ordering is
  validator -> fuse gate.
* **0x1001/0x1002 -> -21**: cmd_len 16 < 0x20 required by GK_ENROLL/VERIFY.
* **0x10001..0x10005 -> -1000**: SOTER handler capability context is zero
  (0x19674-0x1969c); an alternative/indistinguishable source is the
  dispatcher's "KM not initialized" path, but the handler-level path is
  directly present and is the likely one.
* **0x200 -> {0,1,0,1,0xa,...}**: inline GET_VERSION writes exactly
  `{status=0, 1, 0, 1, 0xa}` (verified store-by-store at 0xb6e-0xbb2:
  u32@+4=1, u32@+8=0, u32@+0xc=1, u32@+0x10=0xa).
* **0x204/0x205/0x207 -> zero status**: all three return success paths
  without writing an error; 0x207 requires cmd_len>=0x18/rsp_len>=4 and writes
  status 0.
* **0x107 (not probed)**: tbh sends it to 0xafa, which returns without writing
  any status; expect an unchanged response buffer / no error log.

## 10. Persistent-storage check (task item 5)

* **0x207 SET_VERSION**: inline in the dispatcher (0xc4c-0xd20). It reads five
  u32s at cmd+4/+8/+0xc/+0x10/+0x14 and stores them to RAM globals
  0x31474/0x31478/0x3146c/0x31470/0x31464 through slots
  0x6b040/0x6b0ec/0x6b09c/0x6b034/0x6b0b0. It writes only `rsp[0..3]=0`.
  A slot scan shows only these writes plus one reader of 0x3146c at 0xb99a
  (RSA size/digest path). **Nothing persistent; no fuse or storage context.**
* **Legacy handlers**: the only path to the persistent storage writer 0x15570
  inside the legacy command set is 0x10e DELETE_ALL_KEYS ->
  0x15a78 -> `0x15570(2, zero_buf, 0x3000, 0)`. A whole-text call scan shows
  0x15a78's only caller is 0x5d66 (in 0x5d30). Other 0x15570 callers
  (0x1297e for 0x203, and 0x15c44/0x15e2a/0x15eee/0x1601a/0x160b2/0x16272/
  0x16402 in the storage-management sub-system) are not reachable from the
  legacy handlers.
* **0x10d DELETE_KEY** performs no persistent write in the traced path; it
  validates a key blob and resolves a RAM operation handle.
* Everything else (GENERATE/IMPORT/EXPORT/GET_CHAR/BEGIN/UPDATE/FINISH/ABORT,
  GK commands, SOTER) writes only TA RAM structures, the operation table, and
  response buffers.
* The only persistent operations in the image are the fuse-gated 0x201/0x202/
  0x203/0x206 storage paths (0x15570 writer for 0x203; the 0x202 reader; the
  write-protect config for 0x206) and the un-fuse-gated 0x10e DELETE_ALL_KEYS
  wipe.

## 11. Explicit inferences / unresolved areas

* The exact meaning of IMPORT_KEY's +4, +0x10 and +0x14 words and of
  GET_KEY_CHARACTERISTICS' +4/+8/+0xc/+0x10 (offset vs length, and which pair
  bounds the key blob) is inferred from the arithmetic at 0x13006-0x131ac and
  0x22b0-0x2314; the hard requirements and the parameter-table format are
  verified.
* EXPORT_KEY's magic 0x644 at +8 and its re-run branch are verified; what the
  0x13d2c validator exactly requires was not fully decompiled.
* BEGIN/UPDATE/FINISH downstream crypto is not decompiled; only the framing,
  handle lookup and length checks are documented.
* The 0x77c storage syscalls (0xFFFFFF87, 0xFFFFFFB6, 0xFFFFFFDD) are mapped to
  the strings logged on their failure paths; their exact kernel semantics are
  inferred from those strings and the surrounding logic.
* Function extents were determined by linear sweep and call-target analysis;
  the code disassembles cleanly in all examined regions. The raw disassembly at
  0x94a-0x977 and 0xe30-0xe54 is literal-pool data, not code.

## 12. Follow-up: requests that reach the key parser, handler state and status map

### 12.1 GENERATE_KEY (0x108): tag validation and a supported AES request

The tag validator is `0xfa44` (`km_algorithm_generate_key_parse_tags`), called
from `0x10868` at 0x108de. It walks the 12-byte param entries and partitions
the tag space by range, then checks each tag:

* range partition at 0xfb38-0xfb7c and 0xfc5a-0xfd1a:
  `<0x20000000` -> ALGORITHM only; `0x20000001..0x30000002` -> PURPOSE /
  BLOCK_MODE / DIGEST / PADDING (tbh at 0xfc74, table 0xfc78); `0x30000003`
  -> KEY_SIZE; `0x30000008` -> MIN_MAC_LENGTH; `0x500000c8` ->
  RSA_PUBLIC_EXPONENT; `0x70000007` -> CALLER_NONCE.
* ALGORITHM (0x10000002), value at entry+4: accepted set is
  **{1 (RSA), 3 (EC), 0x20 (AES), 0x80 (HMAC)}** (0xfb9e-0xfbc6 mask
  `0x80000005` plus 0xfd58 `cmp #0x80`; anything else logs
  `"Unsupported alg:%u"` (0x297ce) and returns **-24** at 0x101de).
* PURPOSE (0x20000001), value at entry+4: 0..3 accepted (0xfcae
  `cmp r2,#3; bhi "Unsupported purpose"` -> -24 at 0x10648). This TA uses a
  0-based purpose index, not the AOSP bitmask: **0=ENCRYPT, 1=DECRYPT,
  2=SIGN, 3=VERIFY** (inferred; consistent with 0xdf20 which requires purpose
  <=1 for AES block modes, and 0xe0d8 which requires purpose in {2,3} for
  EC/HMAC digests). PURPOSE is repeatable (count limit 5; duplicate errors at
  0x105e8 are for count overflow, not repetition).
* KEY_SIZE (0x30000003): for the symmetric branch the accepted values are
  **0x80/0xc0/0x100 = 128/192/256 bits** (0x1018c-0x1019a). A disallowed size
  logs `"Key size not allowed: %u"` and returns **-6** (0x101ae `mvn #5`).
* BLOCK_MODE (0x20000004): accepted **{1,2,3,0x20}** (ECB/CBC/CTR/GCM;
  mask 0x80000007 at 0xfddc-0xfdf0); up to 5 mode values (0xfdaa).
* PADDING (0x20000006): accepted **{1,2,3,4,5,0x40}** (0xfea2-0xfeee;
  0x40 = PKCS7). Anything else -> `"Unsupported pad:%u"` **-24**.
* DIGEST (0x20000005): accepted values are those where `(1<<v) & 0x6a`
  (v <= 6), i.e. **{1,3,5,6}** (0xfe3a-0xfe48). The supported-digest lists
  themselves live in loader-initialized RW pointers (slot 0x6b078 -> 0x314d0,
  which is 0 in the file); enumerate the exact digest/padding mapping at
  runtime with GET_SUPPORTED_DIGESTS/PADDING_MODES if an RSA/EC/HMAC key is
  needed.
* MIN_MAC_LENGTH (0x30000008): required when the mode is GCM; accepted range
  **0x60..0x80 bits** (0x103da-0x103f6); missing/invalid -> `"Min MAC length
  not provided"` (0x29a23) / `"Min MAC length Invalid: %u"` (0x29a45).
* RSA_PUBLIC_EXPONENT (0x500000c8) is stored as a 5-byte bignum from the
  param value area (0xfc00-0xfc54).

A concrete AES-128-CBC-PKCS7 request that passes this validator and reaches
key generation (`L = 0x0c`, `N = 6`, request length `0x54`; all entries
`{tag, value, len}`, len unused for non-blob tags):

```
0x00  0x00000108                 cmd
0x04  0x0000000c                 L (params start)
0x08  0x00000006                 N (6 params)
0x0c  0x20000001 0x00000000 0    PURPOSE = 0 (ENCRYPT)
0x18  0x20000001 0x00000001 0    PURPOSE = 1 (DECRYPT)
0x24  0x10000002 0x00000020 0    ALGORITHM = 0x20 (AES)
0x30  0x30000003 0x00000080 0    KEY_SIZE = 128 bits
0x3c  0x20000004 0x00000002 0    BLOCK_MODE = 2 (CBC)
0x48  0x20000006 0x00000040 0    PADDING = 0x40 (PKCS7)
cmd_len = 0x54 ; use rsp_len >= 0x400 first
expected: rsp[0] = 0 on success
```
If the response buffer is too small the handler returns **-29** and writes the
**required total length at rsp[4]** (0x1e1c-0x1e36: `cmp required,rsp_len;
bls proceed`, else store 0xFFFFFFE3 at rsp[0] and `required` at rsp[4]).
That feedback lets a fuzzer learn the size in one round.

Success response layout (0x1eb2-0x207c):
* `rsp[0..3]` = 0 status;
* `rsp[4..7]` = total key-blob length (sum of the component lengths);
* `rsp[8..]` = key-blob container: a 0x20-byte header. Verified pieces:
  `rsp[8]=0x20`, `rsp[0xc]=(ctx_base+0x120)`, `rsp[0x10]=(ctx_base+0x140)`,
  `rsp[0x14]=X`, `rsp[0x18]=X+(ctx_base+0x120)+0x20`, `rsp[0x1c]=Y`;
  the payload/key material begins at `rsp+0x20`. `rsp[8..0x1f]` field labels
  beyond the two buffer offsets are inferred.
* Generation failure inside 0x10868 returns its status verbatim (see 12.3).

### 12.2 IMPORT_KEY (0x10b): request header and the real key-material fields

At the success path (0x13262-0x1333e) the handler assembles five header words
and calls the shared key routine with a mode selector:

```
+0x00  cmd = 0x10b
+0x04  W    third stack argument to 0x10868 (import selector/format; passed
            as [sp+8] at 0x132e8)
+0x08  L    params offset          ; r0 = cmd + L  (0x1333a)
+0x0c  N    param count            ; r1 = N        (0x13322-0x13336)
+0x10  K    key-material offset    ; r2 = cmd + K  (0x13314)
+0x14  M    key-material size      ; r3 = M        (0x1331a)
stack: [ctx, 1, W]                 ; mode=1 selects the import branch in 0x10868
```
The import handler itself requires `cmd_len >= 0x18`, `L > 0x17`,
`L <= cmd_len`, `N > 0`, `N*12 <= cmd_len - L` (0x12f0c-0x130ba), and zero
values for L/N are rejected. `0x10868` in import mode additionally requires
`cmd+K != 0 && M != 0` (0x10942-0x10950). **No range check of K/M against
cmd_len is visible in the handler or at the top of 0x10868 before the
algorithm backend is invoked**
(K is used as `cmd+K` and M as a size). This is the highest-value
memory-safety lead: put K at/near the end of the buffer and vary M.

Minimal structural request (params at 0x28, a 0x10-byte key material at 0x18):
```
0x00 0x0000010b
0x04 0x00000000        W (probe 0/1/alg)
0x08 0x00000028        L
0x0c 0x00000001        N
0x10 0x00000018        K
0x14 0x00000010        M
0x18 ..0x27            key material (16 bytes, attacker data)
0x28 0x10000002 0x00000020 0   one ALGORITHM=AES param
cmd_len = 0x34, rsp_len >= 0x400
```
Expected outcomes: a structurally valid request whose key material is invalid
should return the algorithm backend's parse error (not -21/-29 and normally
not -5). **-5 is produced only by the tag validator** (0x101c6, `"Invalid
Alg:%u"`), so if the next round still sees -5 the params are wrong, not the
blob. Malformed framing (L<=0x17, L>cmd_len, N*12 > cmd_len-L, K/M=0) gives
-29/-21 before any blob parsing.

Correction: the legacy "old key blob" parser `0x17e3c` is **not** used by
IMPORT_KEY. Its only caller is 0x526a (a legacy BEGIN path). It expects
`u32@+4` in {2,3} (0x17e94-0x17e9a), a key-material offset at `u32@+8`
(0x17e9c), a 0x644-byte region, and the derived material to start with magic
`0x4B4D4B42` ("BKMK" on the wire) at 0x17ecc-0x17ed8; magic/version failures
log `"Invalid Magic Number for old Key Blob 0x%x"`/`"Invalid Old Key Blob"`
and return -1000 (0x17f64). Treat that as a separate legacy-blob target.

### 12.3 Status map for the observed set

| status | exact site / label | meaning |
|---|---|---|
| -5 (0xfffffffb) | 0x101c6, `"Invalid Alg:%u"` (0x29b6a), reached from 0x10156 when `header.alg != 0x20` after the dispatch at 0xff0a-0xff24 | only `mvn #4` in the image. In practice this is the **missing/zero ALGORITHM tag** case: an absent ALGORITHM leaves alg=0, the post-loop dispatch (alg is neither 1 nor 3, and not >0x7f) falls to 0x10156 and fails `cmp r2,#0x20`. An explicitly invalid alg value is instead rejected earlier with -24 (0x101ce). Useful discriminator: seeing -5 means the tag framing was fine but ALGORITHM was absent/zero, not a length problem |
| -21 (0xffffffeb) | entry checks, e.g. 0x18b6 (gen), 0x12f26 (import), 0x216c (0x109), 0x13940 (0x10c), 0x3502/0x4014 (finish/update), 0x123e6/0x12466 (GK) | `KM_ERROR_INVALID_INPUT_LENGTH`: cmd_len/rsp_len or required header field missing |
| -24 (0xffffffe8) | 0x101de `"Unsupported alg:%u"`; 0x10656 `"Unsupported purpose:%u"`; 0x10472 `"Unsupported mode:%u"`; 0xff02 `"Unsupported pad:%u"`; duplicate-tag logs (0x102f6/0x10448/0x10490/0x104dc) | parameter/tag rejected by the tag validator (vendor use; not standard KEY_NOT_YET_VALID). Note: unsupported digest uses **-12** (0x10488 `mvn #0xb`), and some min-MAC errors use -59 (0x10502) |
| -28 (0xffffffe4) | ABORT 0x33ee, FINISH 0x3ba0, UPDATE 0x468e, after 0x1425c returns 0 | invalid/expired operation handle, or op not in active state |
| -29 (0xffffffe3) | 0x18b6/0x12f80-family (cmd_len == header size), per-entry value checks 0x19xx/0x13xx, and response-size check 0x1e20-0x1e36 | insufficient input or insufficient output; on the output path `rsp[4]` = required length |
| -1000 (0xfffffc18) | 0x19692/0x196a8 (SOTER ctx null); 0x1602c (GK_DELETE_USER storage/write failure); dispatcher 0xa20 (KM not initialized) | unknown error / unavailable subsystem |

Note the runtime 0x1003 -> -1000 is explained by `0x15f50` returning -1000 at
0x1602c when its RPMB delete/write path fails (it writes partition 1 through
0x15570; an allocation failure also lands at 0x1602c). 0x1004 succeeds because
0x16054 performs the delete-all and returns 0.

### 12.4 BEGIN (0x10f) operation state and follow-up UPDATE/FINISH

Operation creation is `0x14120` (also its twin 0x141a8), called from the
algorithm begin handler at 0x550c:
* it scans the 20-entry RAM operation table at `0x31080+0x1c8`, stride 0x18,
  for an entry whose 8-byte handle is zero (0x14136-0x14150);
* it fills the handle with 8 PRNG bytes via `0x16bec(handle,8)` (0x1415a);
* it stores `{u64 handle @0; u32 @8 = r6; u32 @0xc = r5; void *ctx @0x10 = r4}`
  (0x14162-0x1416a) and returns the handle in r0:r1;
* the begin handler writes the 8-byte handle to the response at
  **rsp+0x10..rsp+0x17**, zeroes rsp[0xc..0xf], writes status 0 at rsp[0..3],
  and stores the handle into the operation context at +0x38
  (0x5512-0x5582). BEGIN requires cmd_len>=0x18 and rsp_len>=0x1c.
* handle lifetime is RAM-only: lookups use 0x1425c (safe linear compare over
  the 20 entries, returns entry+0x10 context or 0); 0x143b4 clears the table
  on DELETE_ALL_KEYS; FINISH/ABORT clear their entry. A TA restart invalidates
  every handle.

Follow-up UPDATE (0x111) / FINISH (0x112) / ABORT (0x113):
* request carries the 8-byte handle at **cmd+4..cmd+0xb** (confirmed for ABORT
  0x3310-0x3342; the same handle is passed to 0x1425c at UPDATE 0x4528 and
  FINISH 0x3a40);
* 0x1425c returning 0 -> `"Invalid operation_handle: %llu"` and **-28**
  (0x468e / 0x3ba0 / 0x33ee);
* a live entry must also have state byte `[ctx+0x48] == 1`
  (0x4534-0x453a, 0x3a4e-0x3a54); otherwise a different error path;
* UPDATE: cmd_len>=0x1c, rsp_len>=0x14; FINISH: cmd_len>=0x1c, rsp_len>=0x10.
  After the handle, FINISH reads u32 fields at cmd+0xc/+0x10/+0x14/+0x18
  (input/signature buffer descriptors; exact roles partially inferred) and
  passes them to `0x18c0c`.

So: capture the 8 bytes at BEGIN rsp+0x10, place them verbatim at request
+4..+0xb in UPDATE/FINISH/ABORT, keep the operation active in the same TA
instance, and the handlers reach their input parsers.

### 12.5 Deepest attacker-controlled parsing/copy paths, ranked

1. **IMPORT_KEY key-material descriptor**: `K=@0x10`, `M=@0x14` -> `cmd+K`,
   size M, handed to the algorithm backend from 0x10868/0x109e6 with no
   visible in-handler bound. Best candidate for OOB read/logic bugs; vary K,
   M and boundary values (0, 1, 0x1000, near cmd_len, wrapping).
2. **GENERATE/IMPORT serialized params**: 12-byte `{tag, value/off, len}`
   entries; blob-tag offsets/lengths validated against the value area
   (0x19ec-0x1a9a, 0x13104-0x131ac) then copied by the backend into
   0x1000/0x200/0x100-byte scratch buffers. The explicit overflow checks are
   present, but the parser is the largest state machine.
3. **GET_KEY_CHARACTERISTICS (0x109)**: key blob + params with only three
   easy preconditions; the blob/param offset fields are the attack surface.
4. **EXPORT_KEY (0x10c)**: key-blob validator 0x13d2c and param context
   (0x148b4 type 2); the 0x644 size constant and the u32@+8 branch are
   coverage anchors.
5. **Legacy old-key-blob path (0x17e3c, via BEGIN 0x526a)**: version/magic/
   offset fields, 0x644-byte working set; deep parser with its own magic
   checks.
6. **BEGIN (0x10f)** keyblob/params and indirect-list validation
   (0x25e4c), then operation-context setup.
7. **UPDATE/FINISH** inline data into crypto contexts (needs a live handle),
   including the descriptor fields at +0xc/+0x10/+0x14/+0x18.
8. **DELETE_ALL_KEYS (0x10e)**: persistent 0x3000-byte zero write to KM
   storage partition 2; impact target, not memory-safety.

Enumeration tip for the next round: the supported digest/padding/mode tables
are loader-initialized (e.g. slot 0x6b078 -> 0x314d0 is zero in the file), so
run GET_SUPPORTED_BLOCK_MODES/PADDING_MODES/DIGESTS (0x102/0x103/0x104) with
alg=0x20/1/3/0x80 and purpose=0/1/2/3 in one session to read the exact enum
values before building RSA/EC/HMAC generate requests.

## 13. Round-2 follow-up: IMPORT validation, key-material format, BEGIN/UPDATE/FINISH

### 13.1 Why 0x10b returned -24 for every K/M and IMPORT's accepted param set

The -24 is generated by the shared tag validator, not by the K/M pointer. With
ALGORITHM=0x20 and no PURPOSE/KEY_SIZE params, the AES post-check at
0x1015a-0x10170 does:

```
ldr.w ip,[sp,#0x34]    ; key-size count
orrs.w r2, ip, r1      ; r1 = mode (0=gen, 1=import); nonzero for import,
                       ; so this test alone can pass
cmp r3,#0              ; r3 = sb = params pointer (nonzero)
itt ne
ldr r0,[sp,#0x28]      ; required-tag count local
cmp r0,#0
beq.w 0x10418          ; zero -> "Provided param error key_size_count:%u
                       ;   purpose_count:%u mode_count:%u" (0x29904)
...
0x10440 mvn r0,#0x17   ; -24
```

With only ALGORITHM, the count local at [sp+0x28] stays zero (no PURPOSE /
KEY_SIZE / mode tags were seen), so 0x10418 is taken and -24 is returned
before the K/M pointer is ever used.

So IMPORT accepts the **same key-parameter set as GENERATE**: PURPOSE
(values 0..3; 0/1 for AES), ALGORITHM, KEY_SIZE (128/192/256 for symmetric),
and for AES the required BLOCK_MODE {1,2,3,0x20} and PADDING
{1..5,0x40}. ALGORITHM alone is insufficient (purpose_count=key_size_count=0).

`+0x04` (the W word) is **not** a path selector: the import path is fixed by
the call site (stack arg [sp+4]=1 at 0x132e6; 0x10868 checks it at 0x1093c).
W is passed as the first argument to the algorithm import backend
(0x109a4: `ldr r0,[r7,#0x20]`). The per-algorithm table is statically
populated at VA 0x326f8 (4 entries x 0x20: alg at +0, function pointers at
+4/+8/+0xc/+0x10/+0x14/+0x18/+0x1c; entry for AES=0x20 is at 0x32738,
import backend = 0x32738+0x18 -> 0xade4 after clearing the Thumb bit).

### 13.2 The exact key-material format (AES backend 0xade4)

AES import (`0xade4`) is **raw key bytes, not a keyblob**:

* `cmp r5,#3; bne ...` at 0xadf4: the W word (+0x04) must be **3**, otherwise
  `"Unsupported key format"` and return **-17** (0xae58 `mvn #0x10`).
* key size comes from the parsed KEY_SIZE tag (`[ctx+0x68]`, bits). If absent,
  it is derived from M*8 and must be one of 0x80/0xc0/0x100 (0xae60-0xae76),
  else **-6**; if present, **M must equal key_size/8** (0xae04
  `cmp r4, ip, lsr #3`) otherwise **-33** (0xae30 `mvn #0x20`).
* the destination/available-length check at 0xae7c-0xaeb6: if the output
  length is smaller than key bytes it stores the required size and returns
  **-21**; otherwise `0x144d4(dst, keybytes, src=cmd+K, M)` copies the raw key.
* no header, magic, version or length field is expected inside the M bytes.

Therefore a 0x108-generated 0x3c8-byte keyblob is **not an import format**.
It can be "imported" only by pointing K at 16/24/32 bytes of it with M
matching KEY_SIZE, in which case those bytes become a raw AES key — it does
not round-trip the generated key.

Top executable template (AES-128 raw import):
```
0x00 0x0000010b
0x04 0x00000003        W = 3  (raw key format)
0x08 0x00000028        L = params offset
0x0c 0x00000006        N = 6 params
0x10 0x00000018        K = key-material offset (16 raw bytes at 0x18)
0x14 0x00000010        M = 16 (= KEY_SIZE/8)
0x18 ..0x27            16 raw key bytes (attacker data)
0x28 0x20000001 0 0        PURPOSE=ENCRYPT
0x34 0x20000001 1 0        PURPOSE=DECRYPT
0x40 0x10000002 0x20 0     ALGORITHM=AES
0x4c 0x30000003 0x80 0     KEY_SIZE=128
0x58 0x20000004 0x02 0     BLOCK_MODE=CBC
0x64 0x20000006 0x40 0     PADDING=PKCS7
cmd_len = 0x70, rsp_len >= 0x400
```
Expected: status 0 on success (the import writes a keyblob like generate; if
rsp[0]=-29 read the required size at rsp[4]). Error discrimination:
-17 = wrong W; -33 = M vs KEY_SIZE mismatch; -6 = key size not
128/192/256; -21 = output length too small or a missing header word; -5 =
ALGORITHM absent; -24 = a required param (PURPOSE/KEY_SIZE/MODE/PAD) missing.

### 13.3 BEGIN (0x10f) handle location and UPDATE/FINISH flow

The generated 0x108 response you observed ({0, 0x3c8, 0x20, 0x350}) confirms
the section-12 layout: total keyblob length 0x3c8 at rsp[4], container at
rsp[8] (u32@8=0x20, u32@0xc=0x350).

BEGIN header: cmd_len>=0x18 and rsp_len>=0x1c (0x4bcc), and **four u32 fields
at +8, +0xc, +0x10, +0x14 must all be nonzero** (0x4c04-0x4c8c). The handler
logs the +8/+0xc pair as `keyblob.key_material/key_material_size` (0x2589e at
0x4cf4) and the +0x10/+0x14 pair as `params/params_count` (0x26127 at 0x4d2a);
the post-check arithmetic at 0x4dc8-0x4f20 uses them as offsets/lengths into
the request (`r3 > 0x17`, cmd+r3 no-wrap, lengths <= cmd_len-0x18). Exact
assignment of each word to a role is inferred; the four-nonzero requirement
and the bounds arithmetic are verified.

Important: the early field-zero failure path (0x4cb6 -> 0x4d46 -> 0x4dac)
returns -21 in r0 but **does not write the response**. A `resp[0]=0` from a
BEGIN probe is therefore ambiguous; check `rsp[0x10..0x17]` for a nonzero
handle. On success the algorithm begin handler (call site 0x550c) creates the
operation via 0x14120 and writes the 8-byte PRNG handle to
**rsp+0x10..rsp+0x17** (status 0 at rsp[0], rsp[0xc..0xf]=0); the same handle
is stored at operation-context+0x38.

UPDATE/FINISH/ABORT: the 8-byte handle goes at **cmd+4..cmd+0xb** (verified for
ABORT at 0x3310-0x3342; the identical 8-byte assembly feeds 0x1425c at UPDATE
0x4510-0x4528 and FINISH 0x3a06-0x3a40, inferred to use the same +4 offset —
confirm with a distinctive handle and the `Invalid operation_handle: %llu`
log). 0x1425c is a safe linear scan of the 20-entry table; a miss or an
inactive operation ([ctx+0x48]!=1) gives **-28**.

Valid handle flow:
1. Send BEGIN with a real keyblob: use the 0x3c8-byte blob from the 0x108
   response (rsp+8..rsp+8+0x3c8-1) as `keyblob.key_material`, set the matching
   size, and supply a params table (same tag encoding; for a BEGIN the desired
   operation params such as ALGORITHM/BLOCK_MODE/PADDING/DIGEST). The four
   header words must be nonzero. Read the handle from rsp+0x10.
2. UPDATE (0x111): cmd_len>=0x1c, rsp_len>=0x14; cmd+4..+0xb = handle;
   descriptor words at +0xc, +0x10, +0x14 (and +0x18 read by FINISH) describe
   the input buffer. With a live handle the handler proceeds past 0x4528 into
   the operation context; invalid descriptors are rejected with a normal
   status rather than -28.
3. FINISH (0x112): cmd_len>=0x1c, rsp_len>=0x10; same handle at +4..+0xb; the
   handler reads u32 descriptors at +0xc/+0x10/+0x14/+0x18 (0x3a58-0x3b40) and
   calls 0x18c0c with the operation context. Zeros are acceptable as a first
   probe to observe which descriptor check fires; then vary each word.
4. The operation stays valid until FINISH/ABORT or 0x143b4 (DELETE_ALL); a TA
   restart invalidates it.

Minimal UPDATE probe (handle from BEGIN; descriptor roles inferred):
```
0x00 0x00000111
0x04 <handle_lo from rsp+0x10>
0x08 <handle_hi from rsp+0x14>
0x0c 0x00000020   descriptor 1 (offset/length)
0x10 0x00000010   descriptor 2
0x14 0x00000000
0x18 0x00000000
cmd_len=0x1c, rsp_len>=0x14
```
FINISH is identical with cmd=0x112 and rsp_len>=0x10.

### 13.4 Updated ranking of reachable memory-safety-relevant paths

1. **IMPORT key material (AES/raw and RSA/EC/HMAC backends)** — now reachable
   with the 13.2 template. The AES copy is length-checked against KEY_SIZE/8,
   but K is not range-checked (`cmd+K` with M from the header); test K near
   cmd_len and K with high bits set for wrap/over-read behaviour. For RSA/EC
   the backend parsers (0xc465/0xda9d etc. in the 0x326f8 table) process DER
   key material and are the deepest remaining parsers; enumerate W values.
2. **UPDATE/FINISH crypto data** — reachable with a live handle; the
   descriptors at +0xc/+0x10/+0x14/+0x18 feed the cipher/hash contexts.
3. **EXPORT_KEY (0x10c)** validator 0x13d2c + params; 0x644-byte working set.
4. **GET_KEY_CHARACTERISTICS (0x109)** blob + params.
5. **Legacy old-key-blob path 0x17e3c** (BEGIN 0x526a; version {2,3} at +4,
   magic 0x4B4D4B42 after derivation).
6. **GENERATE param/value parser** (already exercised successfully).
7. **DELETE_ALL_KEYS** persistent wipe (impact, not memory safety).

Top template for the next round is the AES-128 raw import in 13.2: it reaches
a per-algorithm backend for the first time and, by varying W and the
ALGORITHM tag, dispatches into the other import parsers at entry+0x18 of the
0x326f8 table: **RSA=0xc465, EC=0xda9d, HMAC=0x10f3d** (0xc464/0xda9c/0x10f3c
after clearing the Thumb bit; AES=0xade5 -> 0xade4). Entry+4 is the generate
backend (RSA=0xaf3d, EC=0xc9f9, AES=0x9985, HMAC=0x10be1).

## 14. Round-3 follow-up: backend formats, DIGEST encoding, BEGIN fields

### 14.1 Import backend status map (all verified at the call sites)

Each backend receives `(W=format, K=cmd+K, M=size, dst, out_len_ptr, ctx)`.

| backend | W required | wrong-W status | key-material check | status |
|---|---|---|---|---|
| AES 0xade4 | 3 (0xadf4) | -17 (0xae58 mvn #0x10) | M == KEY_SIZE/8 (0xae04) | -33 (0xae30 mvn #0x20) |
| HMAC 0x10f3c | 3 (0x10f4c) | -17 (0x10fb0 mvn #0x10) | M == KEY_SIZE/8 (0x10f5c) | -33 (0x10f88 mvn #0x20) |
| RSA 0xc464 | 1 (0xc49e) | -18 (0xc496 mvn #0x11) | ASN.1 parse (0xc4be), then size match | **-44** (0xc4d0 mvn #0x2b) |
| EC 0xda9c | 1 (0xdad4) | -18 (0xdad0 mvn #0x11) | struct fields + curve ID (0xdade-0xdc9c) | **-33** (0xdc9e mvn #0x20) |

AES/HMAC also return -6 (0xaede/0x10fb8 region, mvn #5) if the derived key
size is not 128/192/256, and -21 if the output buffer is too small.

### 14.2 RSA import (W=1): ASN.1/DER parser, -44 is a parse failure

`0xc4b6-0xc4d4`: the backend calls `0x16fd0(K, (u16)M, &local[0x48])`; a
nonzero return logs and returns **-44** (0xc4d0). Only the low 16 bits of M
are passed (`uxth r1,r8` at 0xc4aa). `0x16fd0` is a one-instruction veneer
(`b.w 0x1d850`) to the ASN.1 parser at 0x1d850 (that parser was not
decompiled). On success the RSA backend reads a u16 from the parse result at
local+0x0a (0xc502) and compares it with the parsed KEY_SIZE/8; a mismatch
also returns -44 (0xc510-0xc534). It then builds an output of
`0x18 + 3*keybytes` at dst (0xc550-0xc5a0) and returns -21 if the caller's
output length is smaller.

Structure (inferred from the standard RSA PKCS#1 layout and the backend's
key-size read; ASN.1 parser 0x1d850 not decompiled):
`SEQUENCE { INTEGER version; INTEGER n; INTEGER e;
INTEGER d; INTEGER p; INTEGER q; INTEGER dp; INTEGER dq; INTEGER qinv }`
(the classic PKCS#1 RSAPrivateKey wrapped by the parser). W=1 matches the
standard `keymaster_key_format_t` value for PKCS8 (X509=0, PKCS8=1, RAW=3),
so the outer form is most likely a PKCS#8 PrivateKeyInfo containing
rsaEncryption + the RSAPrivateKey OCTET STRING (inference; the address-level
fact is that 0x16fd0 is an ASN.1 parser invoked only for W=1). Minimal probe
skeleton (fill with real 1024-bit values so the modulus is 0x80 bytes and
KEY_SIZE=0x400):

```
30 82 02 5b                                   ; PrivateKeyInfo SEQUENCE
   02 01 00                                   ; version
   30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00
   04 82 02 46                                ; OCTET STRING
      30 82 02 42                             ; RSAPrivateKey
         02 01 00                             ; version
         02 82 01 01 00 <128-byte n>          ; modulus (1024-bit)
         02 03 01 00 01                       ; e=65537
         02 82 01 00 <128-byte d>
         02 41 <64-byte p> 02 41 <64-byte q>
         02 41 <dp> 02 41 <dq> 02 41 <qinv>
```
If the ASN.1 layout is right, -44 changes to a key-size/consistency error
(-44 with the mismatch log, or a later semantic status); filler bytes always
fail at 0x16fd0.

### 14.3 EC import (W=1): vendor key-blob struct, not ASN.1

`0xda9c` treats K as a serialized structure:

```
+0x00 u32 curve_id        must match one of 4 entries (table read at
                          0xdc5c-0xdc9c, entries stride 0x20, ID at +0x18
                          of the loader-provided base)
+0x04 u32 off1            offset of component 1
+0x08 u32 len1  \
+0x0c u32 off2   } len1 == len2 == len3 are required (0xdadc-0xdae6)
+0x10 u32 len2   }
+0x14 u32 off3   }
+0x18 u32 len3  /
+0x1c .. data             3 * len bytes
M must equal 0x1c + 3*len (0xdcee-0xdcf8); the offsets/lengths are
range-checked against M and each other (0xdaee-0xdc5c).
```
Any structural failure (unequal lengths, offsets out of range, curve ID not
in the table) returns **-33** (0xdc9e). A key-size mismatch after a successful
curve match returns -44 (0xdce0). Minimal template (P-256 example, L=32,
M=0x7c, KEY_SIZE=0x100):
```
00: curve_id            (sweep the 4 supported IDs)
04: 0x1c  08: 0x20      off1, len1
0c: 0x3c  10: 0x20      off2, len2
14: 0x5c  18: 0x20      off3, len3
1c..7b: 96 bytes of component data
```
The 4 curve IDs are read through a loader-initialized pointer
(slot 0x6b0b8 -> 0x3279c, whose file value points into string data and is
therefore treated as relocated/not final — inference), so enumerate them at
runtime (P-256/P-384/P-521 and one more). Note M=0x209 does not satisfy
0x1c+3L for integer L (0x1ed is not divisible by 3, and even the smallest
P-521 L=66 gives M=0xe2), so it can never pass the 0xdcf8 check; use M=0x7c
(L=32/P-256), 0xac (L=48/P-384) or 0xe2 (L=66/P-521).
The field roles (+4/+0xc/+0x14 = offsets, +8/+0x10/+0x18 = lengths) are
inferred; the equal-length and M=0x1c+3L checks are verified.

### 14.4 DIGEST (tag 0x20000005)

Confirmed from the tag table (0x2f2d4: 0x20000005 = KM_TAG_DIGEST). The value
is a **single scalar enum**, not bit flags: the validator does
`cmp r2,#6` and tests `(1 << value) & 0x6a` at 0xfe3a-0xfe48, accepting
**{1,3,5,6}** generically (values >6 -> 0x1047a `"Unsupported digest:%u"`,
return -12 at 0x10488; hence 0x20 -> -12). Value 1 passes that mask but then
the HMAC-specific post-check logs `"Add tag to key blob failed:%u"` (0x25198
at 0x10054/0x1008a) and returns **-24** (0x1006c/0x100a0). So for HMAC the
usable digest set is narrower than the generic mask; the post-check
recognizes specific digests and requires exactly one, returning -12 if the
set is empty/ambiguous. Exact HMAC-safe values must be enumerated at runtime
(the branch's own comparisons at 0xfff4/0xfffe are the authority; do not use 1
or values >6). For HMAC import use W=3, purpose 2/3, KEY_SIZE 0x80/0x100,
M=KEY_SIZE/8, and a DIGEST value from the runtime-accepted subset.

### 14.5 BEGIN (0x10f): header roles and the -33 wall

The two log statements resolve the field roles (verified by the argument
assembly at 0x4cc2-0x4d04 and 0x4d08-0x4d42):

```
+0x04  u32  (not logged here; used as a key-size/format word later)
+0x08  u32  keyblob.key_material        must be nonzero
+0x0c  u32  keyblob.key_material_size   must be nonzero
+0x10  u32  params                      must be nonzero
+0x14  u32  params_count                must be nonzero
cmd_len >= 0x18, rsp_len >= 0x1c
```
`0x4cb6` logs these values and, if any is zero, returns -21 in r0 **without
writing the response** (hence the earlier `resp[0]=0` ambiguity). After the
nonzero checks, `0x4dc8` sets the params base to `cmd+0x18`, validates
`offset > 0x17`, `cmd+offset` no-wrap, and that the offset/length pairs fit in
`cmd_len-0x18` (0x4dc8-0x4f20); failures log "Integer Overflow/Underflow" and
return without a status write.

The round-3 -33 is therefore not a framing error: it comes from a downstream
keyblob validator after the header parses. The only -33 (`mvn #0x20`) sites in
the image outside the import backends are the `0x8f9a/0x902c/0x90e2/0x9250/
0x92d0/0x9330` cluster (INVALID_KEY_BLOB) and 0x1a1d6/0x1a1ea/0x1c462.. ; the
exact callee reached from BEGIN was not pinned (inference). The generated
0x3c8-byte container is being rejected as a BEGIN keyblob. Concrete probe
matrix to find the accepted wrapping (each is one request):
1. `keyblob.key_material = 0x18` (inline blob), `keyblob.key_material_size =
   0x3c8`; params at `0x18+0x3c8`, N=3 (your round-3 shape) -> -33. Vary the
   size next: try `0x3c0` (subtract the 8-byte response prefix) and `0x3a8`
   (subtract the 0x20-byte blob header), because the validator may want the
   key-material part only.
2. Keep the blob inline but set `+0x04` to the blob's internal size word
   (the generated container has u32@8=0x20 and u32@0xc=0x350); try `+0x04` =
   0x20, 0x350, 0x3c8.
3. Ensure params are *outside* the keyblob and 4-byte aligned; include
   PURPOSE (0/1) in addition to ALG/MODE/PAD, since BEGIN's operation setup
   validates purposes.
4. If still -33, the response container is not directly consumable: copy the
   *inner* keyblob at the offset the container advertises (0x20-byte header)
   and use its own length field (0x350) as keyball.key_material_size.

Verified target remains: on success the handle is at **rsp+0x10..0x17**
(8 bytes LE), status 0 at rsp[0], rsp[0xc..0xf]=0; the handle is also at
operation-context+0x38 and is created by 0x14120 (20-entry RAM table at
0x31080+0x1c8, PRNG via 0x16bec). UPDATE/FINISH use the same 8 bytes at
cmd+4..+0xb; a lookup miss or inactive op is -28.

### 14.6 Ranking update

1. EC import struct parser (0xda9c) — 7-word header with attacker-controlled
   offsets/lengths and a curve-ID table; the first structurally valid EC blob
   (14.3) should reach the bounds checks and the curve table. Highest value.
2. RSA ASN.1/PKCS#8 parser (0x16fd0 -> 0x1d850) — deep DER parser; a valid
   PKCS#8 RSAPrivateKey reaches the internal parser and key-size logic.
3. AES/HMAC raw import (0xade4/0x10f3c) — length-checked raw copy; the only
   open variable is K's range (cmd+K with M up to 0x20).
4. BEGIN keyblob validation (0x4b9c + the -33 validator cluster) — find the
   correct container wrapping to obtain live handles for UPDATE/FINISH.
5. UPDATE/FINISH crypto data, EXPORT validator, GET_CHARACTERISTICS blob.

## 13.1 Runtime round 3: 0x10b valid-param K/M sweep (2026-11-23 21:18)

With section 13's valid AES-128 import template (W=3, six params,
KEY_SIZE=128, raw key bytes at 0x18), the 72-pair K/M sweep behaved:

* Exact template (K=0x18, M=0x10): status 0 — AES key imported.
* M=0x10 with K in {0, 0x18, 0x34, 0x40, 0x100, 0x1000, 0x80000000}:
  status 0 for all. K is not range-checked; the copy reads 16 bytes from
  `cmd+K`, including the wrapped address `K=0x80000000`, and imports them
  as the key (TZ out-of-bounds read feeding an import).
* M in {0,8,0x18,0x20,0x40,0x1000,0xffffffff}: mostly -33 (0xffffffdf) and
  -32 (0xffffffe0) key-size rejections. At K=0x80000000, M=0x18/0x20 were
  also accepted (status 0) — the length check is not the simple
  `M == KEY_SIZE/8` inferred statically.
* K=0x80000000, M=0x20: `rc=-1 errno=EAGAIN`, then every subsequent send
  failed and the client's liveness probe saw the TA dead. Kernel log:
  `scm_call failed: func id 0x70000006 ... 0xffffffffffffffa6`,
  `QSEECOM: __qseecom_send_cmd: scm_call() failed with err: -22
  (app_id = 65537)`, then `0xffffffffffffffed`. app_id 65537 is the
  keymaster instance: **the TA faulted/crashed on the wild K/M copy**.
  The phone stayed up (a qsee3 child was later stuck in D on a journal
  commit; qseecomd looped), and a reboot restores the TA.

Impact: first confirmed TA memory-safety fault from HLOS via the legacy
command surface (currently DoS of the keymaster; no code execution yet).
The OOB import at K=0x80000000/M=16 is an info-flow primitive (TZ memory
bytes become an AES key) but the returned keyblob is encrypted by the TA,
so direct exfiltration needs an additional oracle.

Follow-ups: (a) map which K/M combinations fault vs succeed, one fault per
boot; (b) drive ALGORITHM=1/3/0x80 (RSA/EC/HMAC) with W variants to reach
the DER parsers, where M may not be key-size-constrained; (c) test whether
the imported key can be exercised/exported to leak its bytes.

## 16. Round-5/6: the exact source of BEGIN's -33

### 16.1 BEGIN's keyblob call graph (verified)

A full scan of `bl/b.w/blx` in 0x4b9c-0x5320 gives exactly these targets:
`0x7ea8, 0x90f8, 0xde7c, 0x144d4, 0x1450c, 0x146a0, 0x148b4, 0x17e3c,
0x1cb6c, 0x1d2f4, 0x230a8`. Two are keyblob paths:

* **0x17e3c** - the legacy "old key blob" parser (magic 0x4B4D4B42,
  version {2,3} at blob+4, key material at blob+u32[blob+8], 0x644-byte
  working set). Its failures are **-2** (version, 0x17f3c) and **-1000**
  (magic/crypto, 0x17f64) - it cannot produce the observed -33.
* **0x90f8** - the new/encrypted keyblob path. This is where the -33 comes
  from.

### 16.2 The -33 is a decrypt/HMAC-verification failure, not a header check

`0x90f8(capability=1, ...)` calls `0x91c4` (0x9128), which:

1. allocates `[r7+0x14]` bytes (size from the caller);
2. calls `0x16b44(op=4, ptr, size, ...)` at 0x91f6 - decrypt/verify of the
   keyblob with a caller-provided (ptr,size);
3. calls `0x144d8(buffer, ptr, size)` at 0x9238 - compares an HMAC/tag;
4. any failure logs and returns **-33** at **0x9250** (`mvn #0x20`).

The companion `0x9280` (called after a successful 0x91c4) does the
crypto-init via `0x1699c`/`0x169f0` and returns **-33** at 0x92d0/0x9330 on
init failure. There is **no magic or version comparison** in this path: the
blob header is consumed by the crypto routine, and the only structural checks
are "can this (ptr,size) be decrypted and does its HMAC match".

This matches all ten round-5/6 shapes: the request framing is accepted, the
new-blob path runs, and authentication of the supplied byte range fails.

Note: the 0x8xxx "cluster" (-33 at 0x8f9a/0x902c/0x90e2) is a keyblob
**builder** (`0x8efc` writes header fields +0=0x20, +8=2, +0xc=0x40 and a
0x10-byte PRNG field, then calls 0x1699c), not an input validator; BEGIN does
not call 0x8e30/0x8efc. Do not use its fields as an alternative magic.

### 16.3 Why the generate blob is rejected, and what to vary

The 0x108 response is `{0; 0x3c8; blob@rsp+8}` with blob+0=0x20,
blob+4=0x350. That blob was produced by the same build and is authenticated
over a length chosen by the serializer. Passing it inline with a guessed
length changes the HMAC input and always yields -33. The two remaining
degrees of freedom are:

* **size**: the authenticated length, not necessarily 0x3c8/0x3c0/0x350.
  The generate response reports 0x3c8 as the *total* keyblob length; the
  serializer's HMAC length is an internal field (0x8efc suggests a 0x10-byte
  PRNG/tag inside a 0x20-byte header). Try the size the response's internal
  header advertises (0x350) plus the 0x20 header (0x370), and 0x3c8-0x20.
* **pointer semantics**: the fields at +8/+0xc and +0x10/+0x14 are logged
  as `%llu`; if they are 64-bit *physical/virtual addresses* of a separate
  shared buffer (the same model as 0x203's RPMB buffer) rather than inline
  request offsets, an inline offset makes the crypto routine read the wrong
  bytes and fail. This is the most likely explanation for the size matrix
  failing uniformly (**inference**).

Probe matrix (one request each, watch rsp[0] and rsp+0x10):
1. inline blob at 0x18, size = 0x370; params at 0x388, N=3.
2. inline blob at 0x18, size = 0x3a8 (0x3c8-0x20); params at 0x3c0.
3. include the 8-byte response prefix at 0x18 (0x00000000, 0x000003c8,
   then the blob) and size 0x3d0.
4. keyblob.key_material as a registered shared-buffer address (nonzero,
   page-aligned, containing the exact blob), size = the response's 0x3c8;
   params then inline at 0x18.
5. set the unused +4 word to 0x20, 0x2, 0x40 (the builder's header constants)
   with the best size from 1-3.

Until one of these authenticates, rsp+0x10 stays 0 and rsp[0] stays
0xffffffdf.

### 16.4 Alternative object path

If none of the above works, the object BEGIN requires is the **authenticated
keyblob produced by the serialize/generate pair in the same TA instance,
delivered in the pointer/size form that 0x91c4 expects** - not a plain copy of
the response container. A practical alternative is 0x10b IMPORT with a valid
raw key (W=3, M=KEY_SIZE/8), which runs the import backend and returns a
keyblob through the same pipeline; that response blob (or the one from 0x108)
is the only reachable source of such an object. The old-blob parser 0x17e3c
is a separate path and returns -2/-1000, so it is not what the AES blob hits.

## 17. Round-7: the authenticated blob, response fields and the post-auth -24

### 17.1 0x108 response field map (verified against 0x1ec8-0x207c and the dump)

The generate handler writes the response header through the byte stores at
0x1ec8-0x1f80; the round-5 dump matches:

| resp off | value | source in code | meaning (verified/inferred) |
|---|---|---|---|
| +0x04 | 0x3c8 | sum computed at 0x2038 | total keyblob length (also the required size on -29) |
| +0x08 | 0x20 | 0x1ec8 | blob **start offset** in the response |
| +0x0c | 0x350 | r6 = A+0x120 (A=0x230) | blob **length** |
| +0x10 | 0x370 | A+0x140 | blob **end offset** (=0x20+0x350) |
| +0x14 | 0x6c | X = [sp+0x40] | first component length (inner header/key-material size; inferred) |
| +0x18 | 0x3dc | X + 0x350 + 0x20 | aggregate end offset (0x6c+0x370) |
| +0x1c | 0x0c | Y = [sp+0x58] | second component length/version (inferred) |
| +0x20..0x3f | 32 high-entropy bytes | payload copy at 0x1f74 starts at +0x20 | first 32 bytes of the authenticated blob (IV/nonce/tag; see below) |
| +0x40.. | 20 00 00 00 / 0 / 2 / 0x40 / 0 / 0x10 / 0 / 0 / 0x10 | inner structure | blob+0x20 cipher/hash descriptor; constants 2, 0x40, 0x10 match builder 0x8efc |

The authenticated region is **response[0x20 .. 0x370), length 0x350** - proven
by the round-6 matrix: only `{ptr=cmd+0x18 (copied from response+0x20),
size=0x350}` moves the status from -33 to -24. The blob therefore **starts at
response+0x20 and includes the 32-byte field**; response+0x40 is blob+0x20, an
inner header, not the blob start. Whether the 32 bytes are an HMAC tag or an
IV/nonce is inference: 0x91c4 calls `0x16b44(op=4)` then compares with
`0x144d8`, and builder 0x8efc PRNGs a 0x10-byte field, so an IV/salt is at
least as likely as a tag; the 0x350 range is authenticated as a whole either
way. The encrypted key material follows the inner header inside that range.

### 17.2 The -24 after successful authentication

At the BEGIN call site 0x5814: `r0 = [ctx]`, `bl 0xe460(ctx)`. `0xe460`
does `alg = *ctx; h = 0xde4c(alg); if (!h) { log; return -24 }` at
0xe46e-0xe4a2. `0xe5a4` repeats the same pattern and returns -24 at 0xe610.
So the -24 is **algorithm-handler lookup failure: the context's alg word is 0
or not in {1,3,0x20,0x80}** - i.e., the params did not populate the
operation context's ALGORITHM, or the unwrapped blob's alg was not accepted.
A third -24 at 0xe594 comes from 0xe4bc when an ASSOCIATED_DATA tag
(0x900003e8) is present but ctx alg/mode are not both 0x20; the round-6
params do not contain ASSOCIATED_DATA, so this is not the hit.

Other -24 sites in the image (0x1786, 0x8072, 0x10b5c, 0x15a1e, 0x15c9c) are
in command handlers/subsystems outside the BEGIN call chain (0x4b9c-0x5320);
the reachable BEGIN ones are 0xe4a2/0xe594/0xe610.

So: authentication of [cmd+0x18, 0x350) succeeded; the subsequent failure is
that `*ctx` (alg) is not a known algorithm when the params/keyblob are
validated. The unvaried `+0x04` word is the prime suspect (it was varied only
with wrong blobs): set it to the key size/format (try 0x80, 0x20) and include
the full matching param set so ALGORITHM is stored.

### 17.3 Header widths and the exact tuple

Instruction-by-instruction at 0x4cc2-0x4d42: each `%llu` argument is built
from **one 32-bit value assembled from four bytes** (e.g. 0x4cc6-0x4cf0
builds u32@+8 into r2; 0x4cd4-0x4cfe builds u32@+0xc into r3; the same is
repeated for +0x10/+0x14). They are printed as %llu but are **32-bit fields**,
not one 64-bit value. The header is 0x18 bytes; +0x18 is not a field (it is
where the params base is placed in the alternate path, 0x4dc8).

Exact tuple reaching the new-blob path (confirmed by the -33 -> -24 change):
```
keyblob_ptr  = cmd + u32[+0x08]     (32-bit offset; you used 0x18)
keyblob_len  = u32[+0x0c]           (32-bit; must be 0x350)
params_ptr   = cmd + u32[+0x10]     (32-bit offset; inferred from the
                                     "cmd->params" log at 0x4d2a)
params_count = u32[+0x14]           (32-bit)
```
All four must be nonzero (0x4c04-0x4c8c); a zero returns -21 without writing
the response.

### 17.4 Byte-exact BEGIN request for the observed blob

```
+0x00  0x0000010f                 cmd
+0x04  0x00000080                 key-size/format word (try 0x80; see 17.2)
+0x08  0x00000018                 blob offset in the request
+0x0c  0x00000350                 blob length
+0x10  0x00000368                 params offset (= 0x18 + 0x350)
+0x14  0x00000006                 params count (full AES set)
+0x18 .. 0x367                    blob = response[0x20 .. 0x370) verbatim
+0x368 params (12 bytes each):
   {0x20000001, 0x00000000, 0}    PURPOSE=ENCRYPT
   {0x20000001, 0x00000001, 0}    PURPOSE=DECRYPT
   {0x10000002, 0x00000020, 0}    ALGORITHM=AES
   {0x30000003, 0x00000080, 0}    KEY_SIZE=128
   {0x20000004, 0x00000002, 0}    BLOCK_MODE=CBC
   {0x20000006, 0x00000040, 0}    PADDING=PKCS7
cmd_len = 0x368 + 72 = 0x3b0 ; rsp_len >= 0x40
expect: rsp[0]=0 and an 8-byte handle at rsp+0x10..0x17
```
If it still returns -24, the ctx alg is not being populated: vary +0x04 over
{0x80,0x20,0x00} with this exact blob (the only missing experiment), and try
moving the params (e.g. 4-byte alignment / different +0x10) or adding
KM_TAG_KEY_SIZE/PURPOSE if one was dropped. The blob bytes themselves are
correct: 0x350 bytes from response+0x20 is the only range that authenticates.

## 18. Round-8: bounds-check simulation and the ctx-algorithm problem

### 18.1 Exact 0x4dc8-0x4f1e trace for both layouts

Register state entering 0x4dc8 (from 0x4c04-0x4c96): `r3 = u32[+8]`,
`ip = u32[+0xc]`, `fp = u32[+0x10]`, `r8 = u32[+0x14]`, `r1 = cmd_len-0x18`,
`r5 = cmd`, `sl = cmd_len`. All four header words were already required
nonzero at 0x4c22/0x4c44/0x4c66/0x4c88.

| check | explicit (+8=0x18,+c=0x350,+10=0x368,N=3,len=0x38c) | params-first N=3 (+8=0x3c,+c=0x350,+10=0x18,len=0x38c) |
|---|---|---|
| 0x4dcc `cmd <= ~r3` | ~0x18 -> pass | ~0x3c -> pass |
| 0x4de8 `sb=cmd+r3` | 0x18 | 0x3c |
| 0x4dec `r3 > 0x17` | 0x18>0x17 pass | 0x3c>0x17 pass |
| 0x4e04 `r2=r3-0x18` | 0 | 0x24 |
| 0x4e0c `r2 <= ~ip` | 0 <= ~0x350 pass | 0x24 <= ~0x350 pass |
| 0x4e1c `lr=ip+r2` | 0x350 | 0x374 |
| 0x4e20 `r1 >= lr` | 0x374>=0x350 pass (slack 0x24) | 0x374>=0x374 pass (equality) |
| 0x4e38 `r1=lr-slack` | 0x24 | 0 |
| 0x4e3e `cmd+r3 <= ~ip` | pass | pass |
| 0x4efe `r3=r3+ip` | 0x368 | 0x38c |
| 0x4f04 `cmd <= ~fp` | ~0x368 -> pass | ~0x18 -> pass |

N=4 (koff=0x48, len=0x398): r2=0x30, lr=0x380, r1=0x380 -> equality pass.
N=6 (koff=0x60, len=0x3b0): r2=0x48, lr=0x398, r1=0x398 -> equality pass.
So **both layouts pass every check through 0x4f1e**; the parameters-first
status 0 is not caused by these bounds checks. The one asymmetry is that the
explicit layout leaves 0x24 bytes of slack after the blob while params-first
has zero slack and puts params before the blob.

The params-region validation continues at 0x4f1e onward (not dissected here):
it uses `fp=+0x10` and `r8=+0x14` and the pointer `cmd+(koff+size)`. A failure
there returns through the logging/epilogue path that does **not** write the
status (the same class as the 0x4cb6 field-zero path), which is the most
likely explanation of `rsp=0` with no handle for the params-first layout
(**inference**). It is not a genuine success: the success path at 0x5504-0x5582
calls 0x14120 and, if the returned handle is zero, branches to the 0x59a2
error path; a real success always writes a nonzero handle at rsp+0x10.
Recommended confirmation: pre-fill the receive buffer with 0xA5 and scan all
offsets; if nothing changed, it was a no-write return.

### 18.2 Params application and the ctx algorithm word

BEGIN's call graph (0x4b9c-0x5320) contains 0x1450c (tag classifier),
0x146a0/0x148b4 (context allocate/cleanup), 0x230a8 (memset), 0x144d4
(copy), and the blob paths 0x90f8/0x17e3c. The serialized param entry is the
same **12-byte `{u32 tag; u32 value_or_blob_offset; u32 blob_len}`** used by
GENERATE/IMPORT; the loop stride is 12 and the count comes from u32[+0x14].
With the current templates ALGORITHM (tag 0x10000002, value 0x20) is well
formed, so if the params application ran, ctx would hold 0x20.

`0xe460(ctx)` reads `alg = *ctx` and `0xde4c(alg)`; zero/unknown -> -24 at
0xe4a2. The most consistent explanation of (A) - correct blob authentication,
correct 12-byte params, all +4 values, yet alg=0 - is that **the operation
context's algorithm is populated from the decrypted keyblob, not from the
request params**. The authenticated blob's inner header begins at blob+0x20
(response+0x40) with `0x20, 0, 2, 0x40, 0, 0x10, ...`; its first word 0x20 is
exactly KM_ALGORITHM_AES, and the next fields look like mode/pad/length
(2 = CBC, 0x40 = PKCS7, 0x10 = key length). That inner header is the natural
source of ctx->alg. If the un-wrapper is handed a (ptr,size) that includes
the 32-byte prefix, auth succeeds, but if its inner-header offset/length is
derived from the outer response fields (+0x14=0x6c, +0x1c=0xc) rather than a
fixed blob+0x20, a mis-framed range can authenticate yet leave ctx->alg zero
(**inference**).

### 18.3 Concrete next probes

1. Params-first, nonzero-fill response: params at 0x18, blob at
   koff=0x18+12N, +8=koff, +0xc=0x350, +0x10=0x18, +0x14=N, cmd_len=koff+0x350.
   Fill rsp with 0xA5 and scan 0x00..0x20 for writes. If nothing changed, the
   later params-region check (0x4f1e) rejected the ordering.
2. Explicit (blob first), which is the only shape that authenticates and
   reaches 0xe460, with the 6-param generate-matching set and +4 = 0x80:
   if it still gives -24, the alg is not taken from params.
3. Test the inner-header hypothesis: keep the authenticated range
   response[0x20..0x370) but rotate the outer header fields that describe the
   inner components (set +0x14/+0x18/+0x1c to the values of the response's own
   header: 0x6c/0x3dc/0xc) so the un-wrapper's derived inner offset points at
   blob+0x20. These are request words +0x14.., not the blob, and are
   currently derived internally, so this may require presenting the blob with
   a 0x20-byte shift (ptr=response+0x40, size=0x330) for the *init* call while
   the auth range is the full 0x350 - probe both orders.
4. If neither yields a handle, BEGIN cannot consume a 0x108 blob directly in
   this build; the operation handle would have to come from a blob produced
   with the internal header as the first object (the serializer's
   0x8efc/0x1699c pipeline), which the reachable generate/import commands do
   not expose separately.

## 19. The legacy old-keyblob path (0x17e3c) and how BEGIN reaches it

### 19.1 Control flow at 0x526a (verified)

```
0x5244  bl 0x90f8          ; NEW-blob path (capability 0x8c1c(1) + decrypt/HMAC)
0x5248  sb = ret
0x524a  cmp sb,0
0x524e  beq 0x528e         ; new path success -> shared op setup
0x5250..0x5264  log, b 0x4d5e   ; new path failure -> error path (NOT 0x5266)
0x5266  add r1,sp,#0x30
0x5268  mov r0,r5          ; r0 = cmd buffer
0x526a  bl 0x17e3c         ; OLD-blob path
0x526e  sb = ret
0x5270  cmp sb,0
0x5274  beq 0x53a4         ; old path success -> continue at 0x53a4
0x5278..0x528c  log, b 0x4d64   ; old path failure -> error path
```

Verified negative: **0x526a is not a fallback after 0x90f8 fails** - the
0x90f8 failure branch is 0x5264 `b 0x4d5e` (unconditional), so execution
cannot fall through to 0x5266. The two blocks are alternatives selected by an
earlier branch (before 0x5244). The selector branch itself was outside the
captured dump and was not decompiled; the natural candidate is the blob
version/type word (the old parser requires u32[blob+4] in {2,3}; the new blob
starts with 0x20), i.e. a version/type test on the blob header rather than a
capability check (0x8c1c is called inside 0x90f8, not before the fork) -
**inference**. Params are not an obvious selector.

### 19.2 Inside 0x17e3c (verified from 0x17e3c-0x17f64)

Signature: `0x17e3c(blob_ptr, &descriptor)` where descriptor holds
`{dst_ptr, dst_len}` (BEGIN passes `sp+0x30` at 0x5266).

```
0x17e5a  version = u32[blob+4]
0x17e94  if ((version & ~1) != 2) -> log, return -2   (0x17f3c)
0x17e9c  off = u32[blob+8]
0x17eb2  ldm r4,{r0,r1}   ; r0/r1 = dst_ptr,dst_len from the descriptor
0x17eba  r3 = 0x644
0x17ebe  r2 = blob + off
0x17ec2  bl 0x144d4       ; copy/derive (dst, dst_len, blob+off, 0x644)
0x17ec6  r4 = [descriptor] ; destination pointer
0x17ecc  if (u32[dst] != 0x4B4D4B42) -> log, return -1000 (0x17f64)
          (0x17f48 -> 0x17f64; 0x17f42 also -> -1000 on null dst)
```
So:
* **u32[blob+8] is an attacker-controlled offset added to the blob base**
  (`blob + off`), used as the source of a **fixed 0x644-byte (1604-byte)
  copy/derive**. There is **no bounds check on `off`** in 0x17e3c - it is not
  compared with the request length or the blob size (overflow/wrap is not
  guarded either). The destination descriptor is supplied by the caller
  (BEGIN's stack +0x30), so the copy length is fixed by the parser, not by
  the request.
* Version is validated once, at blob+4 ({2,3}); the magic 0x4B4D4B42 is
  checked on the **derived destination**, i.e. the source at blob+off must
  already begin with that magic (0x144d4 is a copy, not a decrypt in the
  paths examined).
* Failure statuses: version -> **-2**; null/magic/crypto -> **-1000**.

### 19.3 Success path and handle

If version and magic pass, 0x17e3c continues with 0x17ff8(0)/0x17ff8(1),
0x213b0(op=2, ...) and a 0x144d8 comparison (HMAC/key derivation), then
returns 0. BEGIN takes the `beq 0x53a4` branch. The old parser itself does not
create an operation or a handle; 0x53a4 is the old-path continuation that
joins the shared operation setup. Whether it reaches the 0x14120 handle
creation and writes rsp+0x10 is not proven statically here (inference: it is
the same setup; the 0x528e new-path continuation is the analogue).

### 19.4 Probe request and expected statuses

To target 0x17e3c, the old-path selector (unknown, see 19.1) must be hit. Try
the blob at +8 with:

```
blob+0x00  candidate type word: 0, 1, 2, or 0x4B4D4B42 (selector probe)
blob+0x04  0x00000002            version 2 (or 3)
blob+0x08  chosen offset O       (e.g. 0x10, 0x20; points inside the request)
blob+O     0x4B4D4B42            magic (first word of the 0x644-byte source)
```
Header: +8 = blob offset, +0xc = blob region size (large enough for O+0x644,
otherwise the 0x644 copy reads past the request), +0x10/+0x14 = params
(as usual), +4 = probe values. Use a large cmd_len (e.g. 0x1000) with O=0x20
so the 0x644 source fits.

Expected:
* (a) blob+4 not in {2,3} -> **-2** (0xfffffffe).
* (b) version ok, magic mismatch at a benign in-bounds offset -> **-1000**
  (0xfffffc18) after the 0x644 copy.
* (c) O large/out-of-bounds -> the 0x644 source read leaves the request; no
  bounds check exists, so expect either a read of adjacent shared memory
  (magic check then fails with -1000) or a TA fault/transport error (the same
  class as the K/M OOB import fault). No clean status is guaranteed.

Reachability caveat: if the old/new selector is a TA-internal flag or a blob
type that a 0x10f request cannot set (the selector branch was not captured),
0x17e3c is unreachable from HLOS BEGIN and every request takes 0x90f8. In that
case the -33/-24 results are all from the new path, as observed.

## 20. Byte-array tags and the NONCE hypothesis for BEGIN's -24

### 20.1 KM_BYTES tags in the tag table

The tag table base is 0x2f0cc (43 entries, stride 0x68; 0x2f2d4 is the
KM_TAG_DIGEST entry). The blob/byte tags (hi bits == 0x80000000/0x90000000)
and their exact numeric values:

| tag | name |
|---|---|
| 0x90000259 | KM_TAG_APPLICATION_ID |
| 0x900002bc | KM_TAG_APPLICATION_DATA |
| 0x900002c0 | KM_TAG_ROOT_OF_TRUST |
| 0x900003e8 | KM_TAG_ASSOCIATED_DATA |
| **0x900003e9** | **KM_TAG_NONCE** (the NONCE/IV tag) |
| 0x900003ea | KM_TAG_AUTH_TOKEN |
| 0x90002afb | KM_TAG_SOTER_AUTO_SIGNED_COMMON_KEY_WHEN_GET_PUBLIC_KEY |
| 0x90002b00 | KM_TAG_SOTER_AUTO_SIGNED_COMMON_KEY_WHEN_GET_PUBLIC_KEY_BLOB |

0xa00001f6 KM_TAG_USER_SECURE_ID is KM_LONG_REP (repeated ulong), not a byte
array. KM_TAG_CALLER_NONCE is 0x70000007 (bool), distinct from NONCE.

### 20.2 Byte-array entry encoding

The 12-byte entry is `{u32 tag; u32 value_or_blob_offset; u32 blob_len}`.
`0x1450c` returns 1 exactly when `(tag & 0xE0000000) == 0x80000000`, i.e. for
the 0x9000xxxx tags above. In the verified GENERATE/IMPORT per-entry loop
(0x19ec-0x1a9a and 0x13104-0x131ac) the value pointer is computed as:

```
ptr = cmd + L + entry.offset      ; 0x1a3c-0x1a40: add r0,entry[4],L;
                                   ;             add r2,cmd,r0
```
where `L` is the params-table start (`+0x08` in GENERATE/IMPORT). The offset
is therefore **relative to the params base, not to the cmd start**, and the
value bytes live after the params table (the code requires
`offset >= N*12`). Length is `entry.blob_len`; `0x144d4(dst,dst_len,src,
src_len)` is the copy routine used to move them into the working buffer
(e.g. 0xc5ae for RSA). For BEGIN the same shared machinery applies with
`L = u32[+0x10]` (params offset) - inference, since BEGIN's params loop was
not fully decompiled, but the entry stride (12), classifier (0x1450c) and
copier (0x144d4) are the same library code.

So a 16-byte NONCE is `{0x900003e9, off, 0x10}` with the 16 bytes at
`cmd + poff + off` (off relative to the params base), not `cmd+off`.

### 20.3 Which path returns -24, and could a missing NONCE cause it

The verified -24 sites reachable from BEGIN are the algorithm-handler lookup
failures in 0xe460 (0xe4a2) and 0xe5a4 (0xe610): `alg=*ctx; 0xde4c(alg); if
zero return -24`. A missing/rejected parameter does not itself return -24 from
these sites; it can only produce -24 indirectly if the params application
rejects the set **before writing ctx->alg**, leaving the context's algorithm
word zero for 0xe460 to read. The NONCE-specific checks in the validator
region are `"Invalid nonce size: %u"` (0x2958c), `"KM_TAG_NONCE repeated."`
(0x2912d) and `"KM_TAG_CALLER_NONCE repeated."` (0x2988e); whether a *missing*
NONCE aborts before the alg store is not proven statically (**inference**).
For AES-CBC an IV is normally supplied at BEGIN (or CALLER_NONCE governs it),
so including NONCE is the right next experiment.

### 20.4 Minimal AES-CBC-PKCS7 BEGIN params

Tags (order irrelevant to the parser; keep PURPOSE first):
```
{0x20000001, 0, 0}        PURPOSE = 0 (ENCRYPT)
{0x10000002, 0x20, 0}     ALGORITHM = AES
{0x30000003, 0x80, 0}     KEY_SIZE = 128
{0x20000004, 2, 0}        BLOCK_MODE = CBC
{0x20000006, 0x40, 0}     PADDING = PKCS7
{0x900003e9, off, 0x10}   NONCE = 16-byte IV at cmd+poff+off
```
Put the 16 IV bytes in the value area after the 6-entry table; `off` is
relative to the params base and must be >= 6*12. Keep the authenticated blob
(0x350 bytes from the 0x108 response +0x20) and the explicit blob-first
framing. Expected on success: status 0 and an 8-byte handle at
rsp+0x10..0x17. Expected if NONCE is missing/wrong size: the nonce-size
validator path (likely -24 or -21, not a handle); an unrecognized tag value
(not 0x900003e9) is skipped as an unknown tag or rejected as unsupported
(-24), so runtime -24 after adding a nonce distinguishes "nonce not applied"
from "alg still zero".

## 21. The ctx word read by 0xe460: evidence boundary

### 21.1 What is verified about the ctx pointer/value

* At the call site 0x5810-0x5814: `r1 = [sp+0x28]; r0 = [r1]; bl 0xe460`, so
  `ctx = [sp+0x28]` and **`*ctx` is the first word of the operation context
  structure**.
* `[sp+0x28]` is stored at 0x529e from `[sp+0x84]` (0x5294: `ldr r3,[sp,#0x84];
  0x529e: str r3,[sp,#0x28]`) inside the keyblob-success continuation at
  0x528e. `[sp+0x84]` is a pointer produced by the earlier keyblob/params
  setup (the same pointer is used at 0x4d? and 0x54?).
* `0xe460` does `alg = *ctx; h = 0xde4c(alg); if (!h) return -24` at
  0xe4a2; `0xe5a4` repeats it with -24 at 0xe610.

The exact store instruction that writes `*ctx` was **not located** in the
captured disassembly ranges (0x4b9c-0x5320 stops at the call site; the
0x528e-0x5814 continuation was not fully dumped). Therefore the remaining
question - whether `*ctx` comes from the request params, the unwrapped blob,
or is never written on our path - is **unresolved statically**. The runtime
fact that every authenticating shape (including a well-formed ALGORITHM and
NONCE) still yields -24 is consistent with `*ctx` never being written on the
reachable path, but that is not proven.

### 21.2 All -24 sites reachable from BEGIN

| site | condition | log |
|---|---|---|
| 0xe4a2 | 0xe460: `0xde4c(*ctx)==0` | algorithm-handler lookup failure |
| 0xe610 | 0xe5a4 -> 0xe4bc then `0xde4c(*ctx)==0` | algorithm-handler lookup failure |
| 0xe594 | 0xe4bc: ASSOCIATED_DATA (0x900003e8) present and ctx alg/mode not both 0x20 | associated-data validation |

Other -24 sites in the image (0x1786, 0x8072, 0x10b5c, 0x15a1e, 0x15c9c) are
outside the BEGIN call chain. The params application can return its own
statuses, but the -24 we observe is unambiguously the 0xe4a2 alg-lookup
return (the same value as `mvn #0x17`; no params-only -24 site was found on
this path).

### 21.3 0xde4c

`0xde4c(r0=alg)` scans four 0x20-byte entries at the static table base
0x326f8 (first dword of each entry is the key):

| key | entry base | entry+4 (gen) | entry+0x14 | entry+0x18 (import) |
|---|---|---|---|---|
| 1 (RSA) | 0x326f8 | 0xaf3c | 0xc411 | 0xc464 |
| 3 (EC) | 0x32718 | 0xc9f8 | 0xda81 | 0xda9c |
| 0x20 (AES) | 0x32738 | 0x9984 | 0xa8f1 | 0xade4 |
| 0x80 (HMAC) | 0x32758 | 0x10be0 | 0x10f0d | 0x10f3c |

It is indexed by the **KM_ALGORITHM enum**, not an internal operation enum,
and returns the entry base (or 0). 0xe460 calls `[entry+0x14]`, the
per-algorithm context validator.

### 21.4 Conclusions and next static step

If `*ctx` is param-written, the writer would be the ALGORITHM tag handler and
the value would be 0x20; no ordering/purpose precondition is visible that
would zero it. If it is blob-written, the natural source is the decrypted
inner header at `auth_ptr+0x20` (first word 0x20 = AES). Because neither
matches the runtime, the most likely explanation is that `*ctx` is written by
a continuation between 0x528e and 0x5814 that our request does not satisfy
(e.g. it copies the alg from a blob header/metadata field the serializer
emits, or it requires a type/flag we cannot set). Plainly: on the current
static evidence we cannot yet demonstrate a reachable nonzero `*ctx` for a
0x108/0x10b blob. The decisive next step is to dump 0x528e-0x5814 and locate
stores to `[ctx]`/`[ctx+4]`; that range was not covered here.

## 22. The 0x528e-0x5840 continuation: ctx stores and calls

### 22.1 Stores to the [sp+0x28]/[sp+0x84] object (verified addresses)

| addr | store | source |
|---|---|---|
| 0x5290 | [sp+0x8c] = 0x50 | constant (internal buffer size) |
| 0x5294/0x529e | [sp+0x28] = [sp+0x84] | ctx pointer |
| 0x52a0 | strd r0,r1,[ctx+0x40] | [fp+0x128], [fp+0x12c] |
| 0x52ce | call 0xde7c | alg/type predicate from request bytes |
| 0x52d2 | [sp+0x20] = ret(0xde7c) | |
| 0x52e8 | ctx+0x30 = [sp+0x20] | 0xde7c return |
| 0x52fa | call 0x7ea8(r1=ret) | params/context application |
| 0x53ac | **ctx[0] = ctx+0x50** | old-path branch (0x53a4) |
| 0x53b2 | ctx+4 = 0x50 | constant |
| 0x53bc | [sp+0x28] = ctx | |
| 0x5410 | call 0x18ca4 | request/params pointer application |
| 0x5452/0x5454 | ctx+0x28 / ctx+0x2c | [sp+0x84]+[sp+0x8c], size |
| 0x5458 | call 0x1b478 | |
| 0x547c/0x5480/0x548a | ctx+0x24 / ctx+0xc / ctx+8 | size arithmetic |
| 0x54f0 | call 0x7d90 | |
| 0x550c | call 0x14120 | creates the operation handle |
| 0x5522-0x5548 | response rsp+0x10..0x17 = handle | 0x14120 return |
| 0x5568 | strd handle,[ctx+0x38] | 0x14120 return |
| 0x5572 | ctx+0x48 = 1 | constant (active flag) |
| 0x55f0 | call 0xf48 | |
| 0x5618/0x561e | [sp+0x28] = ctx (alias) | |
| 0x562c | **ctx+4 = [sp+0x8c]** | size |
| 0x5638 | **ctx[0] = [sp+0x84]+[sp+0x8c]** | base+size (derived pointer) |
| 0x56ac | call 0xf948 | |
| 0x576c/0x576e/0x5774 | ctx+0x14 / ctx+0x1c / ctx+0x18 | size arithmetic |
| 0x57c0 | call 0x6170 | |
| 0x5812 | `ldr r0,[r1]` (r1=ctx) | loads the word 0xe460 reads |
| 0x5814 | call 0xe460(r0) | |

Crucial: on the reachable new path the first word of the [sp+0x28] object is
written as a **pointer** (`ctx[0] = [sp+0x84]+[sp+0x8c]`, 0x5638; old path
`ctx[0] = ctx+0x50`, 0x53ac), not as an algorithm constant. At 0x5812 the
code loads that word into r0 and calls 0xe460; 0xe460 then reads `[r0]` as
the algorithm. So the algorithm is the **first word of the buffer the
descriptor points at** (base+0x50 / ctx+0x50), i.e. an internal
key-op-request buffer filled by the calls listed above, not `*ctx` directly.
This is verified for the store/load addresses; the semantic label "key-op
request buffer" is an inference.

### 22.2 Calls between keyblob success and 0xe460

0xde7c (0x52ce), 0x7ea8 (0x52fa), 0x18ca4 (0x5410), 0x1b478 (0x5458),
0x7d90 (0x54f0), 0x14120 (0x550c, handle creation), 0xf48 (0x55f0),
0xf948 (0x56ac), 0x6170 (0x57c0); cleanup 0x61f0/0xf00/0x6164 at
0x57fe-0x580c. Arguments are pointers into the request/params and into the
decrypted/working buffers ([sp+0x84] base, [sp+0x8c] size/offset 0x50).

### 22.3 Where the alg word should come from

The internal buffer at `base+0x50` is filled by the decrypt output
(0x91c4/0x9280 run before 0x5244) and/or by the params application
(0x18ca4/0xf948/0xf48). If the decrypted blob's layout places the
key-op-request header at that offset, its first word should be 0x20 (AES).
If the params application writes it, the ALGORITHM tag handler must copy
0x20 there; no direct store from the tag table to ctx[0] was found, which
favours the decrypt-output source (**inference**). A zero there is exactly
what produces the observed -24.

The 0x109 GET_KEY_CHARACTERISTICS blob path was not decompiled in this
round; it is expected to use the same 0x8b04/0x17ac/0x61b4 validator family
and the same keyblob+params shape, making it a useful diagnostic once its
header fields are mapped.

## 24. HAL source: begin_old marshalling (keystore_msm8953.so)

### 24.1 begin_old 0x5278 (ARM64, verified from the disassembly)

Register/arg mapping at entry: x0=device, w1=format arg, x2=key_blob
struct {ptr@0, len@8}, x3=in_params set {array@0, count@8}, x4=out_params,
x5=op_handle out. Sequence:

```
0x52e0  memset(x26, 0, 0xa000)          ; x26 = send buffer ([x27+0x10] from dev+0x80)
0x52f0  w9 = 0x10f
0x52f4  x0 = x26+0x18
0x52f8  stp w9, w21, [x26]              ; cmd=0x10f at +0, w21 at +4
0x52fc  w14 = [x28+8]                   ; keyblob length
0x5300  str w14, [x26+0xc]              ; +0x0c = keyblob length (u32)
0x5304  ldp x2,x1, [x28]                ; src=keyblob ptr, len
0x530c  bl memcpy                       ; memcpy(cmd+0x18, keyblob_ptr, len)
0x5310  str w10=0x18, [x26+8]           ; +0x08 = 0x18 (keyblob offset)
0x532c  w8 = [x26+0xc]                  ; keyblob len
0x5330  w12 = w8 + 0x18                 ; params offset
0x5334  stp w12, w22, [x26+0x10]        ; +0x10 = 0x18+len ; +0x14 = param count
```

So the TA layout is exactly the one we used: +8 = keyblob offset (0x18),
+0xc = keyblob length, +0x10 = params offset, +0x14 = params count, keyblob
copied verbatim at +0x18, with **no prefix/strip/re-encode**. The key
difference: **+0x04 is the HAL's `keymaster_key_format_t` argument (w21)**,
stored verbatim, not a size or type we can guess. The TA consumes it (0xde7c /
operation-type); this is the prime missing precondition. Our +4 sweeps never
included the standard format values 1 (PKCS8) or 3 (RAW) with the correct
blob.

### 24.2 Params serialization (verified)

Source entries are 0x18 bytes (`keymaster_key_param_t`); destination entries
are 12 bytes, stride 0xc, starting at `cmd+params_offset`. Each iteration:

* tag at entry+0 (`stur w8,[x28,#-4]` after tag-type test);
* scalar cases write the value inline at entry+4 (1/4/8 bytes depending on
  tag type: 0x5410 byte, 0x53e0/0x53f0 word, 0x53d0/0x5400 dword/quad);
* KM_BYTES (case 0x5388) writes entry+4 = `count*12 + running_offset`
  (computed at 0x53bc-0x53c8: w17 = w9 + [sp+0x10], where [sp+0x10]=count*12),
  entry+8 = buffer length, and memcpy's the bytes to
  `cmd+params_offset+count*12+running_offset`. The offset is therefore
  **relative to the params base L, with the value area after the N*12 entries**
  - exactly as we encoded it (off=12N).

### 24.3 Response parsing

begin_old's send/response tail (after 0x5480) was not dumped in this round.
On the TA side the success response for 0x10f writes status 0 at rsp[0] and
the 8-byte handle at rsp+0x10; the HAL reads the handle into *x5 (op_handle)
on the non-error path (inference; the dump ends before the send_cmd call).

### 24.4 GENERATE/IMPORT response parsing

Not decompiled this round. Coherent inference from the TA header and the
working auth shape: generate_old reads the TA response header
{status@0, total@4, blob_offset@8=0x20, blob_len@0xc=0x350, ...}, stores the
keyblob as the slice **rsp+0x20, length 0x350**, and returns that to the
framework. This is exactly the range that authenticates, which explains why
our source-0x20/size-0x350 request was the only one to reach -24. The HAL does
not prepend the 8-byte status/length prefix nor the outer header; those are
response metadata only. Mark as inference until generate_old 0x3bc8 /
import_key_old 0x4530 are disassembled.

### 24.5 Exact TA-level BEGIN buffer begin_old builds for our blob

```
+0x00  0x0000010f
+0x04  <format arg w21>        ; try 0, 1 (PKCS8), 3 (RAW); currently untested 1/3
+0x08  0x00000018
+0x0c  0x00000350              ; keyblob length (u32; HAL truncates)
+0x10  0x00000368              ; 0x18 + 0x350
+0x14  N                       ; param count
+0x18 .. 0x367                 ; keyblob bytes verbatim (response[0x20..0x370))
+0x368 params: N x 12-byte entries; scalars inline at entry+4;
      KM_BYTES {tag, off, len} with off relative to 0x368 and value bytes at
      0x368 + N*12 + running_offset
total = 0x368 + N*12 + sum(byte lengths)
```
The framework param set for BEGIN (from the HAL's caller) would carry
PURPOSE/MODE/PAD/etc.; replicate those with the same serializer. The single
remaining unknown that the HAL resolves and we did not is the **+0x04 format
argument**; try 1 and 3 with this exact buffer.

## 25. generate_key_old response decoding (0x3d00-0x40c8)

### 25.1 Registers

Entry: x20 = out_key_blob* (arg2), x19 = out_characteristics** (arg3),
x23 = send buffer, x21 = params cursor during marshalling. After the send:
* x22 is the QSEECom receiver/context object; `[dev+0x48]` (x14/x17) is
  called around `[dev+0x30]` (x16) - init/cleanup vs send.
* 0x3d30 `x21 = [x22]`, 0x3d70 `x21 += w2`, then the code reads
  `[x21+8]`, `[x21+0xc]`, ... so **x21 becomes the TA receive-buffer base**,
  and the status word is at x21+0 (no +4 shift).
* x20 remains out_key_blob*; 0x3f00 x22 = malloc(len) keyblob destination.
* w19 is not the response loop counter at the keyblob stage; in the
  out-param decoder 0x4064 w19/w2 is the entry count.

### 25.2 Response-to-keyblob conversion (verified)

```
0x3ef0  w24 = [rb+0x0c]        ; keyblob length
0x3ef8  [out_blob+8] = w24     ; key_blob.len
0x3efc  bl malloc ; 0x3f00 x22 = ret
0x3f08  ldp w18,w3,[rb+8]      ; w18 = [rb+8] = blob offset, w3 = [rb+0xc] = len
0x3f14  x2 = rb + w18          ; source = rb + offset
0x3f18  bl memcpy(x0=x22, x1=len, x2=src)   ; keyblob bytes
0x3f1c  [out_blob+0] = x22     ; key_blob.data
```
So the framework keyblob is `malloc([rb+0xc])` filled from
`rb + [rb+8]`, and the struct is `{data@0, len@8}`.

### 25.3 Out-parameter tables

After the keyblob, the same header words describe two serialized param
tables, decoded by 0x4064 (a 12-byte-entry tag-type jump-table parser, the
mirror of the marshaller):

```
0x3fa0  ldp w10,w9,[rb+0x10]   ; w10=0x370 table1 off, w9=0x6c table1 bytes
0x3fb4  x0 = rb + 0x370 ; bl 0x4064(..., count=table1 entries)
0x4008  ldp w14,w12,[rb+0x18]  ; w14=0x3dc table2 off, w12=0xc table2 bytes
0x4020  x0 = rb + 0x3dc ; bl 0x4064(...)
```
0x6c/12 = 9 entries and 0xc/12 = 1 entry, matching the observed response.

### 25.4 Answer to the slice question

For the observed response `{0,0x3c8,0x20,0x350,0x370,0x6c,0x3dc,0xc,...}`,
the stored keyblob is **(a) rb[0x20 .. 0x370), length 0x350**:
w3/[rb+0xc]=0x350 is the length and w18/[rb+8]=0x20 is the source offset.
It is not rb[4..) or rb[0..). The receive buffer layout the HAL expects is
exactly the raw response we dumped (status at rb+0, total at rb+4, offset at
rb+8, length at rb+0xc, table offsets/lengths at rb+0x10..0x1c, keyblob at
rb+0x20, out-param tables after it). There is no HAL-added prefix and no +4
data shift.

### 25.5 Consequence for BEGIN

begin_old receives the framework keyblob = rb[0x20..0x370), length 0x350,
and copies it verbatim to cmd+0x18 with +8=0x18, +0xc=0x350. This is exactly
the range that authenticates. Therefore our blob slice and framing are
right, and the remaining BEGIN mismatch is the **+0x04 format argument**
passed by begin_old (section 24), not the keyblob bytes. The receive call is
`[dev+0x30]` (x16 at 0x3d50/0x3d78) with the receiver object and the send
buffer; `[dev+0x48]` (0x3d28/0x3d7c/0x3d8c) is the init/cleanup wrapper. The
TA fills the response buffer starting at its base with the status word.

## 26. Soft keymaster: what is passed to the HW (km1) begin

### 26.1 Symbols (libsoftkmdev.so, ARM64)

| address | size | symbol |
|---|---|---|
| 0x31f24 | 0x24 | `SoftKeymasterDevice::begin(keymaster2_device*, keymaster_purpose_t, keymaster_key_blob_t*, keymaster_key_param_set_t*, ...)` thunk |
| 0x307ac | 0x47c | `SoftKeymasterDevice::begin(keymaster1_device*, keymaster_purpose_t, keymaster_key_blob_t*, keymaster_key_param_set_t*, keymaster_key_param_set_t*, unsigned long*)` |
| 0x2d3dc | 0x280 | `SoftKeymasterContext::ParseKeyBlob(KeymasterKeyBlob const&, AuthorizationSet const&, KeymasterKeyBlob*, AuthorizationSet*, AuthorizationSet*)` |
| 0x2c598 | 0x2cc | `SoftKeymasterContext::CreateKeyBlob(...)` |

Critical mangling fact: the km1 begin signature carries an explicit
**keymaster_purpose_t** argument. This corrects section 24: begin_old's
+0x04 word is **purpose**, not a key format (our earlier inference). The
soft device passes the caller's km2 purpose straight through.

### 26.2 Visible chain

The km2 begin thunk (0x31f24) checks the device and jumps to 0x24ad0. The
body at 0x31f6c (sizeable, same shape) does:

```
0x31fb0  dev->[0x78]; ldrb [x8+0x3a8]   ; HW/soft enable flag; 0 -> -0x40
0x31fc4  zero [out_params] and [handle]
0x31fd8  x19 = [dev+0x268]              ; HW (km1) device pointer
0x31fe4  x0 = [dev+0x290]; x1 = key_blob; bl 0x249b0  ; soft/HW split test
0x31ff8  tbz w0,#0 -> 0x321a0           ; HW vs soft branch
0x32068  copy out_params/blobs to AuthorizationSet @sp+0x120+0x40 via 0x24880
0x32084  copy caller in_params to AuthorizationSet @sp+0x120+0x18 via 0x24880
0x3209c  ldp x1,x2,[key_blob]; x0=sp+0x120+0x68; bl 0x23dd0
         ; parse the soft blob into a HW blob + AuthorizationSet
```
The actual HW begin vtable call is beyond the captured range (the body
continues past 0x32100). What is verified: purpose stays in a register/x1;
the caller's in_params and out_params are copied into AuthorizationSets
(0x24880), and the soft blob is parsed by 0x23dd0.

### 26.3 ParseKeyBlob / CreateKeyBlob

Addresses are known (above) but the bodies were not decompiled in this
round. Inference consistent with the TA evidence: `CreateKeyBlob` wraps the
HW keyblob returned by generate into a soft blob carrying the stored
AuthorizationSet; `ParseKeyBlob` reverses it, returning the HW keyblob (which
for a TA-generated AES key is the TA response[rsp+0x20..0x370), 0x350 bytes)
plus the stored 9-entry parameter table. The HW begin then receives that HW
blob slice and a params set built from the stored key params merged with the
caller's operation params (e.g. the IV/NONCE). Mark as inference; the merge
site inside 0x23dd0/0x24ad0 was not reached.

### 26.4 Consequence and exact HW begin to emulate

For an AES-CBC encrypt/decrypt through this stack, the HW (TA) begin should
be:

```
+0x00 0x10f
+0x04 purpose            ; 0=ENCRYPT, 1=DECRYPT (km2 enum; from the caller)
+0x08 0x18
+0x0c 0x350
+0x10 0x368
+0x14 N
+0x18..0x367  HW keyblob = TA response[0x20..0x370) (0x350 bytes)
+0x368 params = stored key params (ALG=AES 0x20, MODE=CBC 2, PAD=PKCS7 0x40,
      KEY_SIZE=128, PURPOSE 0/1) merged with the caller's operation params
      (NONCE 0x900003e9, 16-byte IV); order follows the AuthorizationSet
      copy order (stored set from the blob, then caller additions)
```
The two corrections this source brings to our raw requests are: (1) +0x04
must be the **purpose** (retest 0 and 1 with the authenticated blob), and
(2) the param set is a **merge of the key's stored params and the caller's
operation params**, not only our hand-built subset. The exact merged order
still requires decompiling 0x23dd0/0x24ad0 (not done here; inference).

## 27. Session-open commands vs the 0xde7c selector

### 27.1 HAL open path (analysis boundary)

HwKmOpen 0x8024 and send_cmd 0xabb8 were **not decompiled** in this round
(budget). What can be stated from the TA side: there is no HLOS command that
initializes the TA. The "KM initialized" flag 0x31468 is set by the TA's own
init routine 0x708 and cleared by 0x758 (called by the QSEE app framework at
app start/stop), and the dispatcher accepts 0x108/0x10f as soon as the app is
loaded. Any HwKmOpen work is therefore QSEECom app start/open (and possibly a
version query), not a precondition for the builder. The open-command
hypothesis is unlikely to explain the -24; the remaining HAL functions should
still be checked for a version/set-version command (0x200/0x207) as a
follow-up.

### 27.2 0xde7c decompiled (verified)

```
0xde7c  r2 = r1 (B); r1 = r0 (A); r0 = 0
        if (!B) return 0
        if (![B] || ![B+0xc]) return 0
        if (![B+0x54] || ![B+0x60]) return 0
        v = *(u32*)( [B] + [B+8] + 0x14 )
        if (v == 1) { if (A == 0) return 1; return (A == 3); }
        if (v == 3) return (A == 3);
        return 0
```
At the BEGIN call site 0x52ce: r0 = A = a code assembled from request bytes;
r1 = B = `sp+0x30`, the parsed key/param context (buffer pointers at +0,
+0xc, +0x54, +0x60 and an offset at +8). The function compares the
request-supplied code A against a value v stored inside the parsed context.

Correction to section 23: the return is stored at ctx+0x30 (0x52e8) and
tested at 0x57ee-0x57f6, but **both branches reach 0x5810/0xe460** - the test
only decides whether to free ctx+8/+0x10/+0x18 first. It does **not** gate
the builder or the e460 call. So 0xde7c is not the builder switch; it is a
compatibility predicate whose result affects cleanup.

### 27.3 What influences the selector

From the disassembly, 0xde7c reads only A (request-derived code) and the
context B built earlier from the request/keyblob (fields at +0, +8, +0xc,
+0x54, +0x60 and the value at [B]+[B+8]+0x14). It reads **no global session
state**. Candidates for A are the +0x04 word or adjacent request bytes; v is
part of the parsed keyblob/param structure. Session state set by an earlier
TA command is therefore not the input.

### 27.4 Bottom line

The -24 remains the 0xe460 alg lookup on the internal key-op request word at
base+0x50. The HAL's device-open commands cannot set TA-internal state (the
TA init flag is internal), so the missing input is in the BEGIN request's
merged params/keyblob content that drives the builder, not a preceding
open/session command. If HwKmOpen 0x8024 or send_cmd 0xabb8 does issue a
version/set-version (0x200/0x207) that changes TA globals, that would be a
separate state effect, but neither is required for the dispatcher to accept
0x108/0x10f. The open-command hypothesis is therefore ranked low; the next
static step remains tracing the builder calls (0x18ca4/0x6170) that write
base+0x50.

## 28. Soft keyblob layout and the meaning of -33 for the real appblob

### 28.1 ParseKeyBlob 0x2d3dc (verified structure)

`ParseKeyBlob(this=x0, soft_blob=x1, set=x2, out_blob=x3, out_set1=x4, out_set2=x5)`:

```
0x2d460 bl 0x24500                     ; header/version check
0x2d480 bl 0x24590(soft_blob, ctx, out_blob, out_set1, out_set2)
0x2d488 cmn w25,#0x21                  ; -0x21 (-33) is the "no HW blob" marker
        b.ne error
0x2d4c4 bl 0x245a0                     ; parse soft blob
0x2d4dc bl 0x245b0(A); cmp x0,#0xc     ; one component is exactly 12 bytes
0x2d4ec bl 0x245b0(B); cmp x0,#0x10    ; another is exactly 16 bytes
0x2d520 bl 0x245c0(...,x3=0x77000+0x1f0,...)  ; reconstruct HW blob
0x2d58c bl 0x245d0                     ; fallback when w25 == -0x21
0x2d600 [this+0x38]->0x245e0 ; else [this+8]->0x245f0 ; else -0x21
```
The soft blob is parsed into components of exactly **12 and 16 bytes**; the HW
blob is (re)constructed by 0x245c0, not blind-copied. 0x245c0 and
CreateKeyBlob 0x2c598 were not decompiled this round (follow-up).

### 28.2 appblob.bin: 904 = 0x388 decomposition

```
0x000..0x027  0x28-byte soft header (03 04 ..., 0x20: 00..00 03 60)
0x028..0x377  0x350-byte HW blob = 0x20 entropy + TA inner header + ciphertext
0x378..0x387  0x10-byte trailer (the 16-byte component ParseKeyBlob checks)
```
0x28 + 0x350 + 0x10 = 0x388. This 0x350 range is exactly what authenticates,
and the 0x10 trailer matches `cmp #0x10`. The 12-byte component is most
likely a descriptor in the 0x28 header (words at 0x20) or the 12 bytes before
the blob. Inference: 0x245c0 combines the body with the 12-byte descriptor
and 16-byte trailer; at minimum the body is the TA blob.

### 28.3 At rest and the trailer

The HW blob body is present **verbatim** (the middle 0x350 bytes are the TA
blob), so the soft context does not re-encrypt it with a separate soft key.
The 0x10 trailer is the soft-layer integrity/param field (mac/hash or key
id); the 0x28 prefix holds version/magic and the 12-byte descriptor
(inference).

### 28.4 -33 with the real 0x350 slice

Two -33 sites exist on the new-blob path: 0x91c4 at **0x9250**
(decrypt/HMAC auth failure) and 0x9280 at **0x92d0/0x9330** (endpoint
crypto-init failure). Since file[0x28..0x378) is the authentic TA blob (same
bytes the working HAL key wraps), a -33 with that exact slice is more likely
the **0x9280 init failure after successful auth** than a wrong slice
(inference; statuses are indistinguishable). 0x9280 receives the
mode/pad/alg/key-size context and params; init fails if they conflict with
the inner header or are incomplete.

Safe params for AES-128 CBC against this inner header
(`0x20,0,2,0x40,...,0x10`): `{ALGORITHM=0x20, BLOCK_MODE=2, PADDING=0x40,
NONCE=16 bytes}`, optionally PURPOSE=0/1 and KEY_SIZE=0x80. Fatal: a
mode/pad/key-size different from the inner header, NONCE length != 16,
missing mode/pad, or a +0x04 purpose contradicting the key's stored purpose.

### 28.5 Bottom line

The real appblob's HW slice is almost certainly file[0x28..0x378) (0x350),
confirming the extraction. The remaining -33 is most likely the endpoint
init, so keep that slice and vary only the param set/purpose (start with the
safe set above). Decisive follow-ups: 0x245c0/0x245d0 (reconstruction) and
the 0x9280 input registers.

## 29. The 0x245a0/0xb0/0xc0/0xd0 helpers are PLT stubs

### 29.1 Verified disassembly

All four are 12-byte import thunks, not function bodies:

```
0x245a0  adrp x16,#0x74000 ; ldr x17,[x16,#0xbd0] ; add x16,x16,#0xbd0 ; br x17
0x245b0  ... [x16,#0xbd8] ...   ; component length helper
0x245c0  ... [x16,#0xbe0] ...   ; reconstruct HW blob
0x245d0  ... [x16,#0xbe8] ...   ; fallback
(0x24590 -> [0x74bc8], 0x245e0 -> 0x74bf0, 0x245f0 -> 0x74bf8)
```
Their bodies live in another library (GOT slots 0x74000+0xbc8..0xbf8),
resolved by the dynamic linker. The layout/reconstruction logic therefore
**cannot be determined from libsoftkmdev.so alone**; the next step is
`.rela.plt`/GOT symbol resolution (readelf -r) for those slots, then
decompiling the imported library (libkmmessages/libkmutils/softkeymaster).

### 29.2 What the call pattern still proves

`ParseKeyBlob` deserializes the soft blob (0x245a0), checks two components'
lengths (0x245b0 == 0xc and == 0x10), then calls 0x245c0 to produce the HW
blob. Because the raw file[0x28..0x378) slice fails auth while our own TA
blobs pass, and params cannot affect authentication, **the HW blob is not the
plain middle slice**: 0x245c0 transforms it (decrypt/unwrap, or rebuild with
the 12/16-byte components). The 0x28 header and 0x10 trailer participate in
that transform.

### 29.3 Exact bytes

Not statically derivable from appblob.bin alone. If 0x245c0 is a soft-layer
unwrap, it needs a key not stored in the soft blob (device/soft master key in
the daemon/library state, or the 12/16-byte components as IV/tag). The
reliable way to get the exact HW blob is a memory capture of ParseKeyBlob's
output `KeymasterKeyBlob` (x3) or of the QSEECom send buffer at
`begin_old+0x18` after ParseKeyBlob returns. If the unwrap reproduces a TA
blob, its inner header at +0x20 must equal the plaintext at file 0x48:
`20 00 00 00 00 00 00 00 02 00 00 00 40 00 00 00 00 00 00 00 10 00 00 00
00 00 00 00 00 00 00 00 10 00 00 00`. The first 32 bytes remain unknown
until the transform is resolved (the file's 0x28..0x47 field is the likely
soft IV/key material, not necessarily the HW blob prefix).

## 30. Auth-encrypted blob deserialization and AES-OCB decryption

### 30.1 DeserializeAuthEncryptedBlob 0x255e4 (verified head)

Args: x0=serialized blob view (data@0, len@8), x1..x5 output/context args.
```
0x2561c x8=[blob]; x9=[blob+8]; if (!x8 || !x9 || x9<1) error 0x258a8
0x2564c w10 = byte[x8]            ; version byte
0x25650 if (w10 != 0) error 0x2574c       ; version0 format only
0x25654..0x2566c call [x20]->[0x20](&cursor) ; deserialize an AuthorizationSet
0x25678 call 0x1bb70(x20); cmp #0xc        ; a component of exactly 12 bytes
```
So the format starts with a **version byte 0**, then a length-prefixed
AuthorizationSet, then a 12-byte component; the rest (second set, 16-byte
tag, ciphertext) continues after 0x25690 (not dumped). Note appblob.bin's
first byte is 0x03, not 0, so either the soft context adds a wrapper and the
version-0 blob starts later, or appblob is a different (version 3/4) envelope.
This is unresolved; the exact mapping needs the full function plus the soft
context's offset into the file.

### 30.2 OcbDecryptKey 0x2c1ac (verified head)

Args: x0/x1 key blob, x2/x3 and x4 ciphertext/plaintext or AAD, x5, x6, x7.
```
0x2c1dc x0=x23(arg5); bl 0x1bb70; cmp #0xc   -> arg5 length == 12 (nonce)
0x2c208 x0=x21(arg6); bl 0x1bb70; cmp #0x10  -> arg6 length == 16 (tag)
0x2c21c x0=0; bl 0x1c780                     -> allocate OCB context
0x2c22c.. call with (key, ..., nonce, tag, &ctx)
```
That is standard **AES-OCB (RFC 7253) with a 12-byte nonce and 16-byte tag**.
The key is an explicit KeymasterKeyBlob argument (not stored in the
ciphertext); AAD is built from the AuthorizationSet(s) (inference from the
adjacent serialize/deserialize logic).

### 30.3 Where the OCB key comes from

Not in libkmportable.so. OcbDecryptKey receives the key as an argument, and
ParseKeyBlob obtains it from the SoftKeymasterContext: the constructor
0x2e360 and CreateKeyBlob 0x2c598 hold/obtain the master KeymasterKeyBlob.
The key is therefore either a soft master key stored on disk (soft keymaster
provider path) or a value injected into the context at init. Its bytes/address
were not extracted this round; this is the blocking item for decrypting
appblob.bin. (Inference: it is not a hard-coded constant in libkmportable,
since the function takes it as a parameter.)

### 30.4 Decryption recipe for appblob.bin (pending the key)

Once the master key K is known:
```
nonce      = the 12-byte component checked by 0x245b0/0x1bb70
             (candidate range within the 0x28-byte soft header;
              e.g. 0x14..0x1f or 0x1a..0x25 - not yet pinned)
tag        = file[0x378..0x387] (16 bytes)
ciphertext = the body slice that the deserializer pairs with those fields
             (candidate file[0x48..0x377) after the plaintext inner header,
              or file[0x28..0x377); not yet pinned)
AAD        = serialized hardware/sw AuthorizationSets (version byte 0 prefix)
plaintext  = AES-OCB-Decrypt(K, nonce, ciphertext, AAD, tag)
```
The first byte of the version-0 serialized blob being 0 does not match
appblob[0], so appblob likely has an outer soft-context wrapper before the
OCB envelope; the offset must come from the soft context code (0x2e360 /
CreateKeyBlob), not from libkmportable alone.

Unable to run the decryption this round: the key bytes and the exact
nonce/ciphertext offsets are unresolved. Mark the key source (0x2e360) and
the remainder of DeserializeAuthEncryptedBlob (0x25690+) as the next static
targets.

## 31. Soft master key: where it is and what it is not

### 31.1 String survey (libsoftkmdev.so; addresses in .rodata)

The binary contains the AOSP soft-keymaster implementation and no literal
storage path for a master key:
* 0x684ce `"keystore"`, 0x684d7 `"OpenSSL-based SoftKeymaster HAL"`,
  0x68d36 `"SoftKeymaster"`.
* AOSP source markers: `system/keymaster/soft_keymaster_context.cpp` lines
  431/677/684/893/912 (`KM_TAG_ROLLBACK_RESISTANT not supported`,
  `Parsed an old keymaster1 software key`, `Parsed an old sofkeymaster key`,
  `Module "%s" accepted key`), and `soft_keymaster_device.cpp` lines 171/172/
  181/182/433...
* Vendor OpenSSL paths `vendor/bbry/security/keymaster/sbboringssl/*.c`.
There is **no "/data/...", "/persist/...", "master_key", or ".bin" path
literal** in this module. In AOSP terms this is `SoftKeymasterContext` with a
`software_key_path` argument: the path (if any) is supplied by the caller
(km3impl / HwKmOpen), not embedded here.

### 31.2 Where the OCB key comes from

OcbDecryptKey takes the key as an explicit KeymasterKeyBlob argument
(section 30). The value is held/obtained by SoftKeymasterContext
(constructor 0x2e360, CreateKeyBlob 0x2c598). The planned ctor/CreateKeyBlob
disassembly did not run in this round (the helper script aborted on the
missing `libsoftkeymasterdevice.so` path before reaching 0x2e360), so the
member offset and acquisition are **not yet pinned**.

Reasoning about the acquisition:
* a fresh in-memory RNG master key would not survive a reboot, but the test
  key does survive, so the master key is either persisted (a `software_key_path`
  file owned by the soft keymaster/keystore) or hardware/device-derived;
* the AOSP constructor takes the path/key blob from its caller; the caller is
  in km3impl/HwKmOpen (not analyzed), so the path literal, if any, should be
  searched there, not in libsoftkmdev;
* it is **not** a hard-coded constant in libkmportable (the portable function
  receives it as a parameter).

### 31.3 Envelope offsets (from section 30, unresolved point)

DeserializeAuthEncryptedBlob requires byte[0] == 0 (version 0), then a
length-prefixed AuthorizationSet, then a 12-byte component (nonce). appblob
starts with 0x03, so appblob is wrapped: an outer soft-blob version/header
(0x03 0x04 ...) precedes the version-0 auth-encrypted envelope. The offset of
the version-0 envelope inside appblob and the exact ciphertext/tag positions
need the rest of 0x25690+ and the soft-context offset. 0x10 trailer at
0x378 is the 16-byte tag candidate (OcbDecryptKey checks a 16-byte arg).

### 31.4 What to capture

If the master key is file-backed, a root-window agent must copy the soft
keymaster `software_key_path` file (path to be recovered from the
SoftKeymasterContext constructor's argument/callers: km3impl/HwKmOpen; search
those binaries for "/data" / "keymaster" / "keystore" strings). If instead it
is hardware/device-derived (TEE-bound), the key is unavailable to userspace
and appblob.bin cannot be decrypted offline; the only route is a memory
capture of the KeymasterKeyBlob argument at ParseKeyBlob's OcbDecryptKey call
(0x2d520 -> 0x245c0 path), which is what a root agent should dump.

Bottom line: the key is not in libkmportable and no path literal exists in
libsoftkmdev; the next static step is the SoftKeymasterContext ctor 0x2e360
and its callers for the `software_key_path`, plus the 0x25690+ envelope tail.

## 32. HwKmOpen 0x8024: the real TA surface at open

### 32.1 Verified flow (keystore_msm8953.so)

```
0x8054  "keymaster"                         ; app name literal
0x80ac  malloc(0x50)                        ; keymaster1_device handle
0x8104  malloc(0x168)                       ; device context
0x8118  property "sys.listeners.registered" = "true"
0x813c  w24 = 0x186a0 (100000)              ; timeout/retry
0x8194  "/firmware/image" ; 0x8198 "keymaster"
0x819c  w3 = 0xa000
0x81a4  blr [dev+0x20]                      ; QSEECom_start_app("keymaster",
                                            ;   "/firmware/image", 0xa000)
0x81e8  memset(sendbuf, 0, 0xa000)
0x81f8  w8 = 0x200 ; str w8,[sendbuf]       ; TA command 0x200 GET_VERSION
0x821c  ldr x14,[dev+0x30]; blr x14         ; send/recv with w2=4, w4=0x9ffc
0x82b0  ldr w3,[rsp] ; log "resp->status: %d"
0x82e0  ldr w9,[rsp]
```
So HwKmOpen sends exactly **one TA command: 0x200 (KEYMASTER_GET_VERSION)**,
as a 4-byte request `{u32 cmd=0x200}`, with a 0x9ffc-byte receive buffer, via
the device callback `[dev+0x30]` (the QSEECom send/recv wrapper). It parses
only `rsp[0]` (status) for logging. The TA app is started by
**QSEECom_start_app("keymaster", "/firmware/image", 0xa000)** through
`[dev+0x20]`. There is no 0x100/0x101/0x104/0x77c/master-key/session command.

### 32.2 Does HwKmOpen produce the OCB master key?

**No.** The only TA response consumed is the 0x200 status word; no key
material or state is read from it, and no key bytes are stored into the
device context. Therefore the OCB master key used by the soft keymaster is
**not** supplied by the TA at open. It comes from the soft keymaster itself
(SoftKeymasterContext: a `software_key_path` file or a generated/persisted
context key), consistent with the on-device finding that app AES operations
run entirely in the soft HAL with no 0x10f request.

### 32.3 Root-agent capture target

The master key must be captured from libsoftkeymasterdevice's context (the
KeymasterKeyBlob passed to OcbDecryptKey / SerializeAuthEncryptedBlob) or
from its backing file (`software_key_path`, supplied by the caller of
SoftKeymasterContext; no path literal exists in libsoftkmdev.so). Size is
likely 16 or 32 bytes (AES-OCB key), surrounded by the SoftKeymasterContext
members. The TA is not the source and cannot yield it.

### 32.4 TA surface actually exercised

* Open: `QSEECom_start_app("keymaster", "/firmware/image", 0xA000)` then
  TA 0x200 with 4 bytes (version/status).
* Hardware-backed key operations through this HAL path: the `*_old`
  commands (0x108 generate, 0x10b import, 0x10f begin, 0x111/0x112,
  0x10c/0x10d/0x10e) - but app AES keys created by the soft keymaster are
  operated on in-process and never reach 0x10f.
* No 0x77c (TA-internal), no 0x201-0x207 at open.

Inference: the real client exercises the TA only at app load and for
hardware-key-type operations; the soft master key and app key material live
in the HAL/soft-keymaster context and are the correct capture target.

## 33. GET_KEY_CHARACTERISTICS 0x109 and EXPORT_KEY 0x10c request layouts

### 33.1 0x109 handler 0x2118 (verified framing)

Minima: `cmd_len >= 0x1c` (0x214e-0x2152) and `rsp_len >= 0x18` (0x2158).
Header: 0x1c bytes. Fields (verified reads):
* +0x04 `off`: must be **> 0x1b** (0x22c4 `cmp r3,#0x1b; bgt`) and
  `cmd+off` must not wrap (0x22b0-0x22c2). This is the **blob offset**.
* +0x08 `size`: no-wrap checked with `(off-0x1c)` (0x22d6-0x22e0), then
  `(cmd_len-0x1c) >= ip + (off-0x1c)` (0x22ee-0x2306). This is the
  **blob size**; the blob must fit from `cmd+off`.
* +0x0c and +0x10: read and logged at 0x21dc-0x2228; by analogy with BEGIN
  they are the **params offset and params count** (inference), used after
  the blob checks.
* The handler requires `u32[+4] != 0` and `u32[+8] != 0` (0x21a2, 0x21c2).
Error: a failed length/offset check returns **-29** (`mvn #0x1c`, e.g.
0x2318). A structurally valid but wrong blob is rejected **-33** by the
blob validator (the 0x8b04/0x17ac/0x61b4 family).

Why the runtime variants hit -29: +4 was 0x18, which fails `off > 0x1b`
(0x18 = 24 <= 27), so the handler never reaches the blob. The one variant
with +4=0x350 passed the offset test but had size 0x18, so the blob/size
checks (and downstream blob validation) failed -> -33.

Corrected framing (puts the blob at 0x1c, after the 0x1c header):
```
+0x00 0x00000109
+0x04 0x0000001c        blob offset (>0x1b)
+0x08 0x00000350        blob size
+0x0c 0x0000036c        params offset (0x1c+0x350)
+0x10 N                 params count
+0x14..0x1b zero padding
+0x1c..0x36b  response[0x20..0x370) verbatim (0x350)
+0x36c 12-byte params entries (optional for a reach probe)
cmd_len = 0x36c + 12N ; rsp_len >= 0x40
```
Expected on a valid blob: status 0 at rsp[0] followed by the characteristics
TLV/param list (layout not mapped). No operation handle is required.

### 33.2 0x10c handler 0x138f8 (verified minima; inner layout partial)

Minima: `cmd_len >= 0x20` (0x13922), `rsp_len >= 0x18` (0x1392a).
Flow: calls `0x13d2c(cmd,cmd_len,rsp,rsp_len)` first; if it fails, returns
its status. It then reads `u32[+8]` and compares it with **0x644**
(0x139c0); the 0x644 value selects one path, the other logs
"This could be a new Key Blob" and re-runs 0x13d2c, then initializes
`0x148b4(sp+0x14,type=2)` and calls `0x18218(cmd)` for the export.

The runtime -29 comes from 0x13d2c's own framing checks, not from the
handler's minimum-length test (which returns -21). 0x13d2c was not
decompiled this round, so its exact field map is **inferred**: by analogy
with 0x109 it expects a blob offset/size pair in the header (+4/+8) with a
>=0x20 header and the blob fitting the request; the 0x644 compare at +8 is a
size/format special case. The variants (0x18,0x350)/(4,0x350)/(0x18,0x644)
all fail 0x13d2c's framing, hence -29.

Best-effort 0x10c template (mirror of 0x109; confirm 0x13d2c before use):
```
+0x00 0x0000010c
+0x04 0x00000020        blob offset (>=0x20 header)
+0x08 0x00000350        blob size (not 0x644)
+0x0c 0x00000370        params offset
+0x10 N                 params count
+0x14..0x1f zero padding to 0x20
+0x20..0x36f  response[0x20..0x370) verbatim
+0x370 12-byte params entries (export spec, e.g. APPLICATION_ID)
cmd_len = 0x370 + 12N ; rsp_len >= 0x40
```
Expected on success: status 0 and the exported key in the format selected
by the export params; -33 if 0x13d2c rejects the blob, -29 if its header
framing is wrong. No live operation handle is needed for either command.

### 33.3 Params serialization

Both handlers take the same 12-byte `{tag, value_or_off, blob_len}` entries
used elsewhere (same marshaller). 0x109 needs no operation tags for a reach
probe; 0x10c may need the export-format/APPLICATION_ID tags to select a
format. Inference: the params offset/count fields are +0xc/+0x10 in 0x109
and +0xc/+0x10 in 0x10c, matching the 0x109 logging pattern.

## 23. Writer of base+0x50 and the 0x109/0x10c oracles

### 23.1 The nine calls: destination arguments

From the section-22 trace, the calls split into three groups by argument
shape:

| call | args seen | likely role | writes base+0x50? |
|---|---|---|---|
| 0xde7c @0x52ce | r0 = request-derived alg/type, r1 = sp+0x30 | predicate; return stored at ctx+0x30 (0x52e8) | no (writes ctx+0x30) |
| 0x7ea8 @0x52fa | r1 = ret(0xde7c), r0 = sp+0x30 | selector/builder by key type | candidate |
| 0x18ca4 @0x5410 | r0 = cmd+offset, r1 = cmd-derived, r3 = sp+0x30 | params/keyblob application | candidate |
| 0x1b478 @0x5458 | r0 = sp+0x30, r1 = ctx | context finalize | candidate |
| 0x7d90 @0x54f0 | r0 = cmd+offset, r2 = sp+0x30 | parser | candidate |
| 0x14120 @0x550c | r2 = ctx | creates handle | no (handle only) |
| 0xf48 @0x55f0 | r0 = cmd+offset, r2 = sp+0x30 | parser | candidate |
| 0xf948 @0x56ac | r1 = cmd+offset, r3 = sp+0x30 | parser | candidate |
| 0x6170 @0x57c0 | r0 = cmd+offset | parser/finalizer | candidate |

The per-algorithm builder family (0x8efc/0x9984 ...) emits a header whose
first word is the algorithm (0x20 for AES, with +8=2, +0xc=0x40, +0x18=0x10).
That is exactly the shape expected at base+0x50. The most likely writer is
the builder reached through one of 0x18ca4/0x7d90/0xf948/0x6170 (all receive
`cmd+offset` plus `sp+0x30`), i.e. **option (c): a per-algorithm builder**,
not a direct copy of the request params. This is inference from the argument
shapes and the 0x8efc builder constants; the individual store instruction was
not isolated within the remaining budget.

### 23.2 Source of the first word and the failing precondition

If builder-supplied, the first word is the algorithm constant emitted by the
builder (0x20 for AES). The builder is selected by the request's operation
type/key type. `0xde7c` computes that type from request-derived bytes and
returns 0/1, stored at ctx+0x30 (0x52e8); the continuation tests it at
0x57ee-0x57f6. The **single most likely precondition our request fails** is
that this type/selector word is 0 (or is not the value that selects the
AES builder), so the builder is skipped or writes a different structure and
[base+0x50] stays zero. The untested axis is the +0x04 request word (varied
only with wrong blobs) and, secondarily, the exact bytes `0xde7c` reads to
compute its type. This is the concrete precondition to vary next.

### 23.3 Runtime oracle 0x109 GET_KEY_CHARACTERISTICS (0x2118)

Verified preconditions: `cmd_len >= 0x1c`, `rsp_len >= 0x18`;
`u32[+4] != 0` and `u32[+8] != 0`; the handler reads `+0xc`/`+0x10` and
performs offset/length checks (0x21c8-0x2314). It calls the
0x148b4/0x8b04/0x17ac/0x61b4 validator family, **not** the BEGIN
0x90f8/0xe460 path, so it can serve as an independent diagnostic: if our
authenticated blob is a valid keyblob for the params family, 0x109 should
return characteristics rather than the BEGIN -24.

Request shape to probe (fields beyond the verified constraints are inferred
and should be swept):
```
+0x00 0x00000109
+0x04 nonzero      (alg or keyblob type)
+0x08 nonzero      (blob offset/size)
+0x0c field c      (params offset/size)
+0x10 field d
+0x14 .. header padding to 0x1c
+0x1c ... blob / params
cmd_len >= 0x1c, rsp_len >= 0x40
```
Response: status at rsp[0]; on success a characteristics/param list follows
(exact TLV layout not mapped). Expect -33/-29/-21 if the blob/params framing
is wrong; a non-error status confirms the blob is valid outside BEGIN.

### 23.4 Runtime oracle 0x10c EXPORT_KEY (0x138f8)

Verified: `cmd_len >= 0x20`, `rsp_len >= 0x18`; calls
`0x13d2c(cmd,cmd_len,rsp,rsp_len)` first; then reads `u32[+8]`, compares it
with 0x644 (0x139c0), and on the non-0x644 path initializes
`0x148b4(sp+0x14, type=2)` and calls `0x18218(cmd)` (0x139f0-0x139f4).
0x13d2c is the keyblob validator; 0x18218 performs the export (exact
internals not decompiled).

Request shape:
```
+0x00 0x0000010c
+0x04 .. keyblob/param descriptors (sweep; at least cmd_len 0x20)
+0x08 keyblob size/type (0x644 is the special branch)
... blob bytes
cmd_len >= 0x20, rsp_len >= 0x40
```
Expected: -33 if 0x13d2c rejects the blob, -21/-29 for framing, and a
non-error/export response if accepted. This is the second independent check
of blob validity after 0x109.

### 23.5 Bottom line

The writer of the alg word is most likely the per-algorithm builder invoked
via the parser calls in 23.1, gated by the operation-type value computed by
0xde7c (ctx+0x30). Our request fails that gate (type 0 / wrong +0x04). The
0x109 and 0x10c handlers are independent blob oracles that bypass the BEGIN
alg gate; use them to confirm the authenticated blob and its params before
another BEGIN attempt. Exact request field roles for 0x109/0x10c remain
partially inferred; the next static step is to decompile 0x18ca4/0x6170 and
0x13d2c/0x18218, which were beyond this round's budget.

## 15. Runtime round 5 (2026-11-24 16:00): RSA PKCS#8 success, EC struct hang

- **RSA W=1 works with the PKCS#8 template**: 1024-bit (`mb=0x80`, it=4457) and
  2048-bit (`mb=0x100`, it=4713) imports returned status 0 and keyblobs of
  length 0x4ac and 0x5ac ({0, len, 0x20, 0x40...}). The bare PKCS#1 variant
  (rv=0) returned -44, so the backend expects the PKCS#8 wrapper (or at least
  accepted it). The 4096-bit template was skipped by an internal size cap
  (0x500), now raised to 0x800.
- **EC W=1 vendor struct hangs the TA**: the first EC send (P-256, L=32,
  curve_id 0, M=0x7c, fields {curve_id=0, offsets 0x1c/0x3c/0x5c, lengths
  0x20}) never returned; no RESP was written, the client blocked in the
  ioctl (the 3 s alarm did not break it), and the driver's 1200 s timeout
  killed the run (rc=124). The TA/device had to be rebooted. This is an
  uninterruptible hang primitive in the EC import path (curve 0/size first
  tested); it is not yet a code-exec primitive.
- Because the EC send sat before the chain/fault phases, the BEGIN chain
  (keyblob variants) still has not executed in a complete run.
- HMAC digest runtime: digest 3/5/6 -> -24 (post-check "Add tag to key blob
  failed"), 2/4 -> -58 (0xffffffc6), 0x20 -> -12 (unsupported digest).
- Client gating for the 24/7 driver: EC phase requires FUZZ_EC=1 (off by
  default so the hang cannot stall automated cycles); the K/M fault probe
  runs unless FUZZ_NOFAULT=1. A dedicated EC-hang session sets
  FUZZ_EC=1, FUZZ_NOFAULT=1.

## 34. Round 9: 0x109 accepted the authentic blob (runtime) + 0x13d2c read

### 34.1 0x109 runtime success and response TLV (iteration 155)

With the corrected framing (blob at +0x1c or +0x20, size 0x350, header
fields +0xc/+0x10 as before), `0x109` returned **status 0** and a real
serialized characteristics list (params ALG=AES/0x20, BLOCK_MODE=2,
PADDING=0x40 were the +0xc-relative entries):

```
resp+0x00 00 00 00 00 00 00 00 18 00 00 00 6c 00 00 00
resp+0x10 84 00 00 00 0c 00 00 00 01 00 00 20 00 00 00 00
resp+0x20 00 00 00 00 01 00 00 20 01 00 00 00 00 00 00 00
resp+0x30 02 00 00 10 20 00 00 00 ... (ALG=0x20)
resp+0x3c 03 00 00 30 80 00 00 00 ... (KEY_SIZE=0x80)
resp+0x48 04 00 00 20 02 00 00 00 ... (BLOCK_MODE=CBC)
resp+0x54 06 00 00 20 40 00 00 00 ... (PADDING=PKCS7)
resp+0x60 2d 01 00 10 00..        (tag 0x1000012d = 0)
resp+0x6c be 02 00 10 00..        (tag 0x100002be = 0)
resp+0x78 bf 02 00 70 00..        (tag 0x700002bf = 0)
resp+0x84 bd 02 00 60 10 00 f7 43 (tag 0x600002bd = 0x43f70010)
```

Header words: +8 = 0x18 (list start), +0xc = 0x6c, +0x10 = 0x84,
+0x14 = 0x0c. Ten 12-byte entries are present from +0x18 to +0x90.
Interpretation is still open: the list from +0x18 holds 9 entries up to
+0x84 (so +0x10 = list end) plus a tenth date entry at +0x84, while
+0x14 = 0x0c could be a count or the inner second-component length that
0x108 also reports. This is the first *writable* TA response we have seen
from the legacy operation family; it proves the blob authenticates and the
un-wrapper runs for 0x109.

0x10c stayed at **-32 (0xffffffe0)** for koff=0x20/0x24,size=0x350, and
-33 for size 0x644 (no such blob available). So the 0x10c validator is
passed and the failure is inside the export path.

### 34.2 0x13d2c (0x10c's blob validator) - high-confidence field map

Thumb decompile of device build 0x13d2c; called from the 0x10c handler at
0x13968/0x139e2. Reading of the validated fields:

* `u32[+4]` = blob **offset**, `u32[+8]` = blob **size**; either zero logs
  and returns **-21** (0x13e4c `mvn #0x14`).
* `cmd_len <= 0x1f` -> **-29** (0x13e68 `mvn #0x1c`).
* no-wrap check `cmd+off`; requires **off >= 0x20** (fails -29).
* no-wrap check plus `cmd_len >= off + size` (blob must fit; fails -29).
* `u32[+0x10]` = second offset `poff`, `u32[+0x14]` = its length `N`.
  Both zero -> skip straight to the tail (0x13f80/0x14002). If present:
  requires **poff >= off+size** (params after the blob) and
  `cmd_len >= poff + N - 0x20` (note the 0x20 slack; N is added as bytes,
  not multiplied by 12).
* `u32[+0x18]`/`u32[+0x1c]` = a third (offset,size) pair, same pattern.
* The tail (0x14020+) reads the third argument (r2) as a pointer to a
  descriptor, requires u32@+0xc and u32@+0x10 nonzero there, then writes a
  normalized 0x18 header to that object (+0xc = 0x18, +0xd..f = 0,
  +0x10 = len-0x18).

Consequence: for 0x10c the blob offset must be >= 0x20 (unlike 0x109's
0x1c), and params must sit after the blob. Our -32 request satisfies all of
these, so -32 is the export path's own rejection (0x18218 / new-blob path),
not a framing error.

### 34.3 New probes (passes 26/27, deployed in the night client)

* pass 26: 0x109 with the authentic blob and varied +0xc/+0x10/poff/N,
  including N=0, params-claimed-but-absent, poff inside the blob, huge N,
  and content dumps for every status-0 variant. Tells us whether 0x109
  parses the claimed params at all.
* pass 27: 0x109 blob offset/size arithmetic (off=0,0x1b,0x1c,0x20,
  0xffffff00,0xffffffff; size=0,1,0x34f,0x350,0x351,0x80000000,
  0xfffffff0,0xffffffff) with the authentic 0x350 bytes copied only where
  safe; targets the header math before the blob validator.

### 34.4 Pass gating (deployed 2026-11-26 02:10)

pass 26's in-bounds variants run every window; the out-of-range poff/count
variants and all of pass 27 wait for `/data/local/tmp/h109_on` (so a
deterministic TA hang cannot stall every night iteration). pass 28 (0x10c
small sizes: size in {0,1,0x10,0x100,0x11f,0x120,0x121,0x200,0x34f},
blob off 0x20) waits for `/data/local/tmp/h10c_on`. pass 28 targets the
0x10c handler's fixed 0x120-byte copy plus the unchecked `size-0x120`
underflow passed to 0x90f8 (size < 0x120).

### 34.5 Unexplored legacy dispatcher ranges (queued, gated)

The dispatcher (VA 0x978) routes `cmd 1..4` to 0x1745c and
`cmd 0x10001..0x10005` to 0x19628 (ta-survey section 1.1). Neither range
has ever been sent. fuzz_build now emits a bare `{cmd,0,0,..}` 0x20-byte
header for them and the per-command mutation loop covers 0x1..0x4 and
0x10001..0x10005, gated behind `/data/local/tmp/hleg_on` (unexplored
parsers can hang the TA; the gate keeps later phases alive).

Export-path call-graph facts (BL scan): 0x10c's handler calls 0x148b4
(ctx init, type 2), 0x144d4 (copy 0x120 blob bytes), 0x90f8 (blob
validate/decrypt; also used by BEGIN at 0x5244), 0xe58 (export builder;
only caller 0x13b4c) and 0x18ba8 (only caller 0x13cb8). The -32 status is
not produced by 0x90f8's own paths (those return -33/-41/-1000), so it
comes from 0xe58/0x18ba8 or a helper beneath them. 0xf48 (-32 initial
status) is reached only from BEGIN's 0x55f0, not from 0x10c.

### 34.6 blackber TA ID discovery (queued, gated)

Added a gated blackber sweep at the very end of the fuzz window: starts
`blackber` (fallback `blackberry`) via QSEECom with 65536 bytes, then sends
16-byte zeroed requests {cmd,0,0,0} for ids 0..0x20, 0x460..0x470,
0x7d0..0x7d8 and 0x1000..0x1008, logging rc/status and hexdumping any
nonzero response. Zero payload + 16-byte length keeps the 0x108-byte RPMB
write path and the fuse-write payload path out of reach (length checks
reject them); a live RPMB read handler would return data or status 0x6e.
Gate: /data/local/tmp/hbb_on. The TA is not shut down (BIDE owns it).
Source: ta-survey section 5 probes P12-P15 and section 6 ID lists.

### 34.7 Runtime: 0x109 ignores +0xc/+0x10 (7/7 variants status 0)

Pass 26 ran in iteration 157 (2026-11-26 02:26). All seven in-bounds
variants returned **status 0 with a byte-identical characteristics
response**:

| +0xc | +0x10 | cmd_len | result |
|---|---|---|---|
| 0x36c | 3 | 0x390 (params present) | 0 |
| 0x36c | 0 | 0x36c | 0 |
| 0x36c | 3 | 0x36c (params absent) | 0 |
| 0 | 3 | 0x36c | 0 |
| 0x36c | 1 | 0x378 | 0 |
| 0x36c | 6 | 0x3b4 | 0 |
| (off 0x20) 0x370 | 3 | 0x394 | 0 |

The response was identical to the pass-24 baseline every time (same
0x6c/0x84/0x0c header words, same ten TLVs). Conclusion: 0x109 does not
parse +0xc/+0x10 as params; they are ignored (or they only label a region
that is never read). The 0x109 attack surface is therefore just the two
blob words (+4 offset, +8 size) plus the authenticated blob body, not an
attacker-controlled params array. The pass-26 "risky" poff/count
variants are consequently harmless; the only still-gated piece is pass
27's blob size/offset arithmetic.

### 34.8 Client-side crash fixed: RSA-4096 builder overflow (iter 155-157)

Every window since the W=1 deep-import phase was added died at the same
point: right after the RSA-2048 PKCS#8 import success (`it=4713`). Logcat:

```
F libc: Fatal signal 7 (SIGBUS), code 1, fault addr 0x47474747474747
signal 7 (SIGBUS), code 1 (BUS_ADRALN), pc 0x4747474747474747
```

0x47 is build_rsa's qinv fill byte: the 4096-bit template (mb=0x200)
overflowed `body[0x800]` (~0x916 bytes needed), smashing the client's
stack. This is a **client bug, not a TA effect** - and because 0x10b sits
early in the cmds[] loop, the crash silently skipped 0x10c..0x1004, the
0x10b fault phase, and (once enabled) the blackber sweep in every run
since the phase was introduced. Response-only summaries had hidden it.

Fix deployed 02:30: `body/pkcs1` grown to 0x1000, the caller's `mat` to
0x1000, dlen cap to 0x1000, and the loop capped at mb<=0x100 (2048-bit)
for now; the 4096-bit probe is re-queued behind a future gate.

### 34.9 Legacy v0 path: physical-address model (next step)

The 0x1745c handler (cmd 1..4) takes `(u32@+4, u32@+8)` and passes them to
0x21418(sb, r4) before anything else; 0x21418 resolves a function through
the service table and calls it with those two values as a buffer
(ptr,len), and cmd2 only proceeds past `cmp sb,0` when +4 is nonzero. This
matches the pre-1.0 keymaster/QSEECom model where the request carries the
**physical address of a registered ION buffer**, patched in by the kernel
(`send_modified_cmd` + ion_fd_info `cmd_buf_offset=4`), not an inline
buffer. Consequence: random fuzzing can never get past 0x21418; the v0
range needs a crafted modified-cmd request:

1. allocate/register an ION buffer holding the key material,
2. send via QSEECom_send_modified_cmd with cmd_buf_offset=4 so the kernel
   writes the buffer's physical address at cmd+4, cmd+8 = length,
3. cmd 1..4 then reach the generate/import/export/get-characteristics
   handlers that build/consume the 0x644-byte old keyblob.

The client already has the modified-cmd/ION machinery (used for the FPC
TA). This is the concrete next experiment for the legacy range; until
then /data/local/tmp/hleg_on only yields -16/-1 style rejections.

### 34.10 v0 long-form resolved: blob validator gates everything (-4)

With response dumps at the real offsets (cmd3 writes status at rsp+0x204 /
rsp+0x208; cmd4 outputs at rsp+0x648/0x64c):

```
cmd=4 (0x660-len, 0x644 blob via phys)  rsp+0x208 = 0x00000000 (unwritten)
cmd=3 + BKMK magic at +0xc               rsp+0x208 = 0xfffffffc (-4)
cmd=3 without magic                      rsp+0x208 = 0xfffffffc (-4)
```

Both cmd3 variants return -4 identically, i.e. the handler fails in the
validator chain (0x21418 crypto/format service, called before the magic
check at 0x17768) because the 0x644-byte material is not a valid
old-format keyblob. The magic check, the inline regions (+0x14/len@+0x214,
+0x218/len@+0x418, +0x42c/len@+0x62c, each <=0x200) and the output block
at +0x648 are all downstream of that gate.

Conclusion: the legacy v0 export/get-characteristics surface is only
reachable with a genuine 0x644 keyblob, which is produced by the v0
generate (cmd 1, uninterruptible hang) or import (cmd 2, same validator
chain). Without the old keyblob format, this path is closed. The direct
/dev/qseecom client and JSON-free phys-pointer framing remain useful.

### 12.4 0x10b unchecked-K runtime result (2026-11-28): read works, no leak

Probe (marker /data/local/tmp/hkm_on, template W=3/L=0x28/N=6, M=0x10):
- K=0x18 (control) -> status 0, rsp = 00 000003c8 00000020 00000350 ...
- M=0x10 at K=0x60,0x68,0x70,0x100,0x400,0x7f0,0x7f8,0x800,0x900,0x1000
  -> status 0, same header words. So cmd+K is dereferenced in mapped TEE
  memory at least to the page boundary; no fault.
- M=0x100 at any K -> 0xffffffdf (-33): M is gated by key size, rejected
  before any copy (0xae04-class check). M*8 in {128,192,256} with KEY_SIZE.
- Historical: K=0x80000000,M=0x10 -> 0; K=0x80000000,M=0x20 -> TA death.
  Reading 32 bytes at that offset crosses into unmapped memory: OOB *read*
  page fault (DoS), not an overflow.

Known-key differential (A=41.. at 0x18, B=a1.. at 0x80; imports at K=0x18
and K=0x80; full 0x400 response dumped): the two blobs differ from +0x20
onward, but neither A nor B (verbatim, reversed, xor 0x20) appears. The
payload rsp[0x20..] is wrapped with a TA-held key; the plaintext tail is
the characteristics list and is identical. The legacy 0x10c export path
rejects these blobs (-32), so import-at-K cannot be turned into a read.

Conclusion: unchecked cmd+K is a real OOB read into the key object, but the
key is never returned in a recoverable form. No info leak, no write, DoS
only. Lead closed.
