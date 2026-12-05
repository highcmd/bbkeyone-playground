# isdbtmm TA — first-pass triage (2026-12-05)

Artifacts: `tz-research/artifacts/device/tzresearch/fw/isdbtmm.{mdt,b00..b06}`.

## Image layout

QSEE TA, ELF32 **ARM** header (`isdbtmm.mdt`, e_type DYN, entry 0), 7 phdrs;
segment files map onto the concatenated image:

| segment | file   | VA      | size    | contents          |
|---------|--------|---------|---------|-------------------|
| NULL    | b00    | 0       | 0x114   | ELF header        |
| NULL    | b01    | 0x40000 | 0x1a08  | hash/cert metadata|
| LOAD RX | b02    | 0x0     | 0x12555 | code              |
| LOAD RW | b03    | 0x13000 | 0x08270 | data (99.9% zero) |
| LOAD RW | b04    | 0x3d000 | 0xcc    | small rw          |
| LOAD RW | b05    | 0x3e000 | 0x58    | small rw          |
| LOAD R  | b06    | 0x3f000 | 0x1a0   | ro                |

Code mode: **ARM stub at VA 0** (`cmp r0,#2 / cmp r1,#1 / blx 0xc88`) but the
body is **Thumb-2** (init at 0xc88 and everything after disassembles in
Thumb). Strings are plain ASCII near the end of b02 (0x10a00-0x12500).

## Strings / functionality (VA = b02 offset)

- 0x10a69 `isdbtmm_cmd_handler`; 0x10a7d
  `... Illegal cmd/rsp buffer sizes for cmd=%X`; 0x10a24
  `... Unknown command`.
- Secure SFS layer: `Isdbtmm_SfsOpen/Close/Remove/Read/Write/GetSize/Seek`
  with messages `Device is Tampered`, `File full path name is too long`,
  `Access to un-authorized file %s`, `invalid command parameters`,
  `attempt to remove an empty file name`.
- Fixed paths: `/persist/drm/bkm/bkm/`, `/persist/data/`, `/persist/
  data/app_g/sfs` (+ keybox_lvl1/lvl3.dat, device_id.dat,
  test_keybox_lvl1.dat), `/data/misc/qsee/`, `app_ms/license.hds`,
  `app_pr3/...`, PlayReady data-store config via
  `qsee_cfg_getpropval` (`license_data_store_path`,
  `cmnlib_gppo_root_path`), plus `finalize_prov_flag.data`, `aeskey.dat`.
- This is a PlayReady DRM + secure-file-store TA (ISDB-T branding).

## Framework discovered

- `init` = 0xc88 (Thumb): builds a context/GOT by `ldr rX,[pc,#imm]; add
  rX,pc` (position-relative, no absolute VA literals), stores pointers
  from GOT slots at +0x10/+0x18/+0x20/+0x28/+0x30/+0x38/+0x40/+0x48/+0x50
  /+0x58/+0x60/+0x68/+0x70, sets +0x70=4, returns `ctx+8`.
- QSEE request handler = 0xd3c (Thumb): validates `r3 == 0x1101`,
  `[req+4] == 8`, builds two u32 sub-command words from req+8..+15 and
  calls 0x1164; response pointers stored at req+0x10/+0x14.
- 0xdcc: handles ids 0xFFFE/0xFFFF/0x1 (framework init/teardown style).
- 0x11e8: command dispatcher — accepts cmd in **0x0b..0x36** via a `tbb`
  jump table and a special **0xff** table; other ids return an empty
  result. Cases build descriptor pointers (`ctx + 0x10/0x18/0x28/0x30/
  0x38/0x40/0x48/0x50/0x58/0x60/0x68/0x70/0x80/0x88/0x90/0x98/0xa0`)
  and call 0x1180, which performs a framework call with `r3=0x1001`.
- 0x12ec: helper taking a buffer pointer + size 0xa0, calls 0x1f20 and
  clamps the result to 0x9f.

## Attack-surface notes (for a future deeper pass)

- The SFS layer does path authorization (`Access to un-authorized file`)
  and length checks (`too long`); profitable bugs would be prefix/canonical
  bypasses (e.g. `/persist/drm/bkm/bkm/..`, embedded NUL, symlinked dirs)
  or integer/size errors in SFS read/write/seek vs. `qsee_sfs_*`.
- The cmd handler has an explicit cmd/rsp size check; look for paths that
  skip it (special cmd 0xFF table, signed/truncated sizes).
- Static xrefs are hard because the TA uses GOT-relative addressing
  (`rX = pc + small`, then `ldr rX,[base,#off]`, no absolute string
  literals); a GOT-table reconstruction is the next step if this TA is
  pursued.
- Reachability on this EMEA unit is unconfirmed: ISDB-T is a Brazil
  feature; the PlayReady part may or may not have an HLOS client with
  permission to open this TA. Check QSEE listener/TEE permissions before
  investing further.

## Status

First-pass only; no exploit identified yet. The main unlock lever remains
the HWI `bbss_insecure` edit via EDL (see backup-bootchain notes); this TA
is a long-shot alternative that would only matter if it yields QSEE
code execution and a subsequent TEE-kernel/RPMB/BSI path.

## Reachability check (2026-12-05, adb, SELinux Enforcing)

- `/firmware` and `/firmware/image` are permission-denied for `shell` under
  Enforcing (the TA files exist there; earlier artifacts were pulled in a
  permissive window).
- Running DRM stack on the device: `android.hardware.drm@1.0-service`,
  `...drm@1.0-service.widevine`, `mediadrmserver`, `drmserver`,
  `android.hardware.cas@1.0-service`. No ISDB-T/TV clients.
- Vendor DRM files: `/vendor/lib/libsdedrm.so`, `libtzdrmgenprov.so`,
  `libdrmfs.so`, `libdrm.so`, `libtzdrmgenprov.so`; binaries
  `StoreKeybox`, `cplay`, `qcdrm`, `mediadrm`, `mediacas`.
- `libtzdrmgenprov.so` (PlayReady provisioning client) uses QSEECom with
  TA name **"drmprov"** (`QSEECom_start_app`, app_dir `/firmware/image`
  or `/system/etc/firmware`; strings `drmprov`, `pkwpr::playready_*`,
  `drm_app_save_qsee_ipc_wrapped_keys`). No reference to `isdbtmm`.
- No binary in `/vendor` or `/system` we sampled references `isdbtmm`;
  the autoloader images (`oem_common.img` etc.) do not contain it either
  (TAs live in the `firmware` partition, not shipped in the autoloader).

Conclusion: the PlayReady provisioning path targets a separate **drmprov**
TA; `isdbtmm` has no identified HLOS client on this EMEA build and ISDB-T
is unused -> likely dormant. Deprioritize the isdbtmm thread unless
`/firmware` becomes readable (root/EDL) and a client is found. `drmprov`
is the more relevant PlayReady TA for future TEE work (not in the current
artifacts).
