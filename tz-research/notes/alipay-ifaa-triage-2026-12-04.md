# Alipay/IFAA TA — triage (2026-12-04)

`alipay` is loadable from a root client (QSEECom start_app rc=0).
Image `alipay.mbn` (ELF32 ARM, no sections):
- code PT_LOAD: file 0x3000, VA 0, size 0x16F0E (= b02-equivalent);
- data PT_LOAD: file 0x19F10, VA 0x17000, size 0x7664;
- small RW/R segments at VA 0x2F000+.

Code is mixed ARM/Thumb; use llvm-objdump with `--triple=thumbv7`
(ARM for a few stubs). String refs are the PIC idiom
`ldr rX,[pc,#imm]; add rX,pc` (literal = offset from the add PC).

## Dispatcher

`IFAA_TaInvokeCmd` = **0x98c** (Thumb), frame 0x54. Parses the request
at r0 (r9):

- u32 LE command at offset 0 (bytes 0..3, little-endian);
- accepted commands are **3..9** (`subs r3,cmd,#3; cmp #6; bhi reject`),
  dispatch `tbb [pc,r3]` at 0xa0e, table bytes at 0xa12:
  cmd3→0xa1a, cmd4→0xa9a, cmd5→0xad6, cmd6→0xb0e, cmd7→0xb8c,
  cmd8→0xbae, cmd9→0xbe2.
- cmd3 branch: logs `"enter IFAA_TaInvokeCmd"`, then reads a u32 LE
  **sub-command at offset 4**, rejects >7, logs `"no ali payload len=%d"`,
  and continues into the per-subcommand handlers.
- cmd4 logs `"Not support cmd=%d"` (default/reject path).
- cmd6 branch logs `"init key ret=%d"`; cmd9 logs
  `"qsee_get_secure_state ret=%d"`.
- Log/format strings live at 0x14940..0x14b40; IFAA function-name
  strings (IFAA_GetProtocolVersion, IFAA_CheckCert,
  IFAA_AuthenticatorVerifyDigest, ...) start at 0x15a71. A table of
  32-bit code offsets/pointers sits at 0x80c0..0x80dc, followed by a
  logging helper at 0x80e0 (logs `[IFAA][%s][%s][%d]` + function name).

## Next

1. Resolve the cmd3 sub-command dispatch (0..7) and map each to the
   IFAA function strings/handlers. Expect GetDeviceId,
   GetProtocolVersion, CheckCert, AuthenticatorVerifyDigest, HmacSha1,
   file get/put/delete.
2. Pick a safe liveness oracle (GetProtocolVersion / GetDeviceId) and
   verify it returns data without touching keys/files.
3. Then length/offset-field fuzz on VerifyDigest/CheckCert/Hmac
   (biggest parsers) with the oracle gating every step.
4. Do not send command 4 sweeps blindly; the per-cmd length field and
   the "no ali payload len" check gate the deep parsers.

Harness: qsee_client currently lacks an alipay transport mode; add
`--ifaa` with (cmd,subcmd,payload) and a plain QSEECom send (alipay
uses the normal send_cmd ABI; start_app buffer 0x1000 worked).
