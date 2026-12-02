# TA command-surface survey (static)

Scope: `artifacts/extracted/keymaster_dev.elf`, `artifacts/extracted/lksecapp_dev.elf`,
`artifacts/aboot-ta/aboot_ta.elf` (blackber), with a short pass over
`artifacts/extracted/cmnlib_dev.elf` / `cmnlib64_dev.elf`.
All paths below are relative to `/home/dev/deeps/keyone-re/tz-research/`.
Static analysis only; no device/ADB. No artifact was modified.

Tooling: `llvm-readelf`/`llvm-objdump` (NDK r21e) plus capstone 5.0.9 through
`PYTHONPATH=tools/pylibs` (scripts were kept in `/tmp/tasurvey`). The ELFs have
no section headers; all mappings below are `PT_LOAD` vaddrs. For the three
ARM32 images `file_offset = vaddr + 0x3000` for the executable segment.

## 0. Common QSEE conventions observed

* Executable code is **Thumb-2**. Entry/trampoline stubs and the common syscall
  thunks are **ARM**. A recurring mixed-mode entry is visible in every TA
  (`svc` thunks at e.g. lksecapp 0x6030/0x6064, blackber 0x1164c/0x1169c,
  keymaster 0x24864).
* TZ syscalls are `svc #0x1400` with the syscall id in **r0**, built with
  `mvn r0,#imm` (so ids are negative, `0xFFFFFFxx`).  `svc #0x1401` is a
  related variant (e.g. lksecapp 0x6038).
* Some calls branch to fixed high VAs (`0xFFFFF04C`, `0xFFFFEB88`, …). These
  are QSEE runtime/import stubs, not code in the image; the blackber ELF even
  carries a relocation table in its `vaddr 0x2c000` PT_LOAD (file 0x1ef00).
  They are not resolvable without applying the loader relocations.
* QSEE entry points are named indirectly through a small RW table:
  - lksecapp: `vaddr 0x1a044` = `0x4e31` → Thumb wrapper 0x4e30 → 0x4e14 → handler 0x17f8.
  - keymaster: `vaddr 0x6b074` = `0x21719` → wrapper 0x21718 → 0x216fc → handler 0x978.
  - blackber: no equivalent table word was found; its QSEE param wrapper is
    0xfce8 → 0xfccc → fixed high-VA stub 0xFFFFEB88 (see §3).
* The request selector used by keymaster/lksecapp is the **first 32-bit word of
  the send buffer** (the handlers read `[cmd_buf]`), not a separate header field.
  The QSEECom "param id" path requires param id 0 and a request word
  `req[4] == 0x24` (see the `0xffff0002` check at lksecapp 0x4e38 / keymaster
  0x21720).

Syscall wrapper map shared by all four ARM32 TAs (id ← `mvn` imm):

| id | mvn # | role / evidence |
|---|---|---|
| `0xFFFFFFF7` | 8 | qsee_fuse_read(fuse 1) — "TZ_..._MILESTONE_FUSE" / "is_sw_fuse_blown" |
| `0xFFFFFFF6` | 9 | milestone / fuse-set call (arg 1) |
| `0xFFFFFFF8` | 7 | related fuse helper |
| `0xFFFFFFB2..B6, B8..BA, BD, BE, C3` | 0x4d.. | qsee_stor / shared-buffer helpers |
| `0xFFFFFFD5..DE` | 0x2b..0x22 | qsee_stor sector / partition helpers |
| `0xFFFFFF06..0C` | 0xf9..0xf3 | qsee shared-buffer prepare/register helpers |

---

## 1. `keymaster_dev.elf` (device keymaster, 226,008 B)

Entry chain: table 0x6b074 → 0x21718 → 0x216fc → **command handler 0x978**.

### 1.1 Dispatcher (VA 0x978, parse at 0x9c8–0xae8)

```
r0 = [cmd_buf]                     ; command id
cmd > 0x10000  -> cmd in 0x10001..0x10005 -> 0x19628
cmd > 0x1000   -> cmd in 0x1001..0x1004   -> tbb @0xa72 (table 0xa76)
cmd > 0x100    -> cmd in 0x101..0x113     -> tbh @0xaa4 (table 0xaa8)
cmd >= 0x200   -> cmd in 0x200..0x207     -> tbb @0xb52 (table 0xb56)
cmd in 1..4    -> 0x1745c
else           -> invalid / 0x77c validation
```

`0x77c` is the shared request validator called by most handlers. It checks the
keymaster message header (notably `[cmd]>>1 == 0x101`), request/rsp lengths and
buffer magic before handing off.

### 1.2 Command tables

`tbb @0xb52`, table bytes 0xb56 = `04 30 38 46 55 5d 6c 7b`:

| cmd | stub VA | real handler | gate | semantics (strings / calls) |
|---|---|---|---|---|
| 0x200 | 0xb5e | inline | none (0x77c) | 20-byte info/version struct (`1,0,1,0xa,...` confirmed from HLOS) |
| 0x201 | 0xbb6 | 0x12a18 | **fuse-1** @0x12a4c | `km_set_rot` (root of trust; `KM_ERROR_ROOT_OF_TRUST_ALREADY_SET`) |
| 0x202 | 0xbc6 | 0x12658 | **fuse-1** @0x1268a | read KM device state: `qsee_stor_read_sectors`, `prepare_shared_buf_for_nosecure_read` |
| 0x203 | 0xbe2 | 0x12838 | **fuse-1** @0x1286a | write KM device state: `qsee_stor_write_sectors` (the unlock-relevant RPMB write) |
| 0x204 | 0xc00 | 0x15684 | milestone syscall `0xFFFFFFF6` @0x1569a | milestone call; failure status -10 |
| 0x205 | 0xc10 | 0x1571c | **none** | `KEYMASTER_GET_AUTH_TOKEN_KEY` — returns an inter-app encapsulated message containing the gatekeeper/fingerprint auth-token key (see §8.2) |
| 0x206 | 0xc2e | 0x12c80 | **fuse-1** @0x12cba | `km_secure_write_protect` (`qsee_stor_write_wp_config`) |
| 0x207 | 0xc4c | inline | **none** | `KEYMASTER_SET_VERSION` — writes five caller u32 version/policy globals (see §8.1) |

`tbb @0xa72`, table bytes 0xa76 = `02 44 52 60`:

| cmd | handler | notes |
|---|---|---|
| 0x1001 | 0xa7a → 0x11068 | 0x77c-validated |
| 0x1002 | 0xafe → 0x11d34 | 0x77c-validated |
| 0x1003 | 0xb1a → 0x123c8 | 0x77c-validated |
| 0x1004 | 0xb36 → 0x12448 | 0x77c-validated |

`tbh @0xaa4`, table 0xaa8 (19 entries, commands 0x101..0x113) targets:
0xace, 0xd24, 0xd34, 0xd44, 0xd54, 0xd64, 0xafa, 0xd74, 0xd84,
0xae8(invalid), 0xd94, 0xda4, 0xdb4, 0xdd2, 0xdf0, 0xae8(invalid),
0xe00, 0xe10, 0xe20. These are the legacy keymaster key-operation commands
(0x77c-gated; no fuse gate found in this path).

`cmd 1..4 → 0x1745c`, `0x10001..0x10005 → 0x19628` are legacy range handlers.

### 1.3 Fuse gate

`0x156dc` is the shared gate helper:

```
*flag = 0
rc = syscall(-8 /*qsee_fuse_read*/, fuse_id=1, &flag, 1)
if (rc != 0)              -> log "km_check_is_sw_fuse_blown failed or fuse already blown"
else return (0, *flag)     -> caller rejects if flag != 0
```

Fuse 1 is the `HLOS_BL_MILESTONE_FUSE` (see aboot strings
`set_tamper_fuse_cmd (HLOS_BL_MILESTONE_FUSE)`).
Handlers 0x201/0x202/0x203/0x206 call it first and map failure to status
`-15` (`0xFFFFFFF1`) — this is exactly the `-15` observed from HLOS for 0x203.
**The gate runs before any pointer/length validation**, so on a fused retail
unit every 0x202/0x203/0x201/0x206 probe returns -15 regardless of buffer shape.

### 1.4 0x203 device-state write path (0x12838)

Order of operations:
1. `cmd_len >= 0xc` and `rsp_len >= 0xc` else status -38 (`mvn #0x25`).
2. fuse-1 gate (`0x156dc`); failure → status -15.
3. `ptr = *(u32*)(cmd+4)`, `len = *(u32*)(cmd+8)`.
4. `ptr == 0` → invalid ("RPMB buffer invalid").
5. `len < 0x1000` → "RPMB buffer length less than min. Len: %u", status -12.
6. `len > 0x1000` is **clamped to 0x1000** (so the transfer is exactly one
   4 KiB page: `cmp len,#0x1000; it hi; movhi len,#0x1000`).
7. register shared buffer, prepare-for-secure-read, then
   `qsee_stor_write_sectors` against the KM partition (`"km%d"` via
   `qsee_stor_add_partition() for KM partition=%kmd`).

0x202 is the mirror read path (`qsee_stor_read_sectors`). The KM partition
read/write helpers (≈0x15454/0x15570) bound-check partition index `<3`,
require 512-byte (`0x1ff`) offset alignment, and check `offset + len <=
partition_sectors`, so the storage primitive itself is careful; the only
client-visible weakness is the pre-clamp `len` and the fuse gate ordering.

### 1.5 0x207 (un-gated state write) — now identified

The command-name table in the image (`KEYMASTER_GET_VERSION`, `SET_ROT`,
`READ/WRITE_KM_DEVICE_STATE`, `MILESTONE_CALL`, `GET_AUTH_TOKEN_KEY`,
`SECURE_WRITE_PROTECT`, `SET_VERSION`) maps in order onto `0x200..0x207`, so
0x207 is **`KEYMASTER_SET_VERSION`** (five u32 version/policy fields).
Full decompilation, destination globals and cross-references are in §8.1.

---

## 2. `lksecapp_dev.elf` (RPMB service TA, 57,352 B)

Entry: table 0x1a044 → 0x4e31 → wrapper 0x4e30 → 0x4e14 → **handler 0x17f8**.

### 2.1 Command table (top-level handler 0x17f8)

Common prologue (all commands):
```
if (cmd_buf==NULL || rsp_buf==NULL) log "Cmd or Rsp buffer NULL"
if (cmd_len < 0xc) log "CMD buffer length mismatch cmdlen - %x, sizeof(cmd) = %x"
if (rsp_len < 0xc) log "Response buffer length mismatch rsplen - %x, sizeof(rsp) = %x"
cmd = *(u32*)cmd_buf ; log "TZ App cmd handler, cmd_id = %d"
fuse gate: rc = qsee_fuse_read(fuse 1, &flag, 1)          (@0x30ec, syscall -8)
    rc != 0  -> log "Error while trying to read TZ_LKSECAPP_MILESTONE_FUSE", status -11
    flag !=0 -> log "LK End milestone already called!!!",             status -9
tbb @0x1920 (table 0x1924 = 02 39 55 65)
```

| cmd | stub VA | handler | action (confirmed by string refs) |
|---|---|---|---|
| 0 | 0x1928 | READ_LK_DEVICE_STATE | read LK state via QSEE storage |
| 1 | 0x1996 | LK_END_MILESTONE | syscall -9 (milestone), then set TA flag |
| 2 | 0x19ce | GET_VERSION | write status 0 + zeroed version bytes into rsp |
| 3 | 0x19ee | WRITE_LK_DEVICE_STATE | write LK state via QSEE storage |
| >3 | — | — | "Unsupported command: %d. Test not yet implemented or commnented out." |

Request/response structs are 12 bytes:
`cmd_req = { u32 cmd; u32 addr; u32 len }`, `cmd_rsp = { u32 ...; u32 ...; s32 status @+8 }`.
The TA command is `req[0]` (QSEECom param id path requires param id 0 and
`req[4] == 0x24`).

### 2.2 READ (cmd 0) / WRITE (cmd 3) validation

`addr = req[4]`, `len = req[8]`:
* `addr == 0` → status -3 ("RPMB buffer invalid").
* `(len >> 12) == 0` (i.e. `len < 0x1000`) → log
  "RPMB buffer length less than min. Len: %u", status -12.
* There is **no upper clamp and no alignment check** (contrast keymaster 0x203,
  which clamps to 0x1000). The full `len` is passed to
  `qsee_register_shared_buffer` and the storage syscalls.
* On success the handler registers the client buffer, uses
  `qsee_prepare_shared_buf_for_secure_read` / `..._for_nosecure_read`, opens
  the **"lk%d" QSEE storage partition** (`qsee_stor_add_partition() for LK
  partition=%lkd`) and calls `qsee_stor_read_sectors` / `qsee_stor_write_sectors`
  (strings at 0x6c86/0x6d15/0x6c62/0x6d75/0x6dc0).
* Error mapping (status field): register fail -4, prepare/syscall fail -5,
  plus the raw negative syscall return as function return value.

### 2.3 Does it touch the unlock/dev-info RPMB record?

lksecapp performs storage through the **QSEE storage API on the fixed "lk%d"
partition**, not raw RPMB sectors and not a client-chosen partition/offset. The
client controls only a userspace buffer address and a length; the partition and
offset are TA-internal. It therefore *can* read/write the LK device-state
partition (which is RPMB-backed), but it cannot address the devinfo partition
or arbitrary RPMB blocks. On this retail unit the pre-dispatch fuse-1 gate
should make every command fail (-9) — the same fuse that makes keymaster 0x203
return -15. This must be confirmed at runtime with GET_VERSION (see §5).

### 2.4 Embedded attestation certificate chain (priority lead)

`lksecapp_dev.elf` and `keymaster_dev.elf` both carry a **Qualcomm SecTools
test attestation chain** in the ELF's second `NULL` PT_LOAD (file 0x1000,
vaddr 0x1d000, 0x1a08 bytes). Certificate strings are at file 0x1241+.

Present values (`lksecapp_dev.elf`; keymaster is identical except APP_ID):

| attr | value (ASCII in cert extension) |
|---|---|
| Subject | `SecTools Test User` |
| Issuer/CA | `Generated Test Attestation CA`, root `Generated Test Root CA` |
| Validity | `170117144642Z` – `370112144642Z` |
| CRL | `http://crl.qdst.com/crls/qctdevattest.crl` |
| SW_ID | `0x000000000000000C` (VA 0x1d32f) |
| HW_ID | `0x0` |
| OEM_ID | `0x0` |
| SW_SIZE | `0x108` |
| MODEL_ID | `0x0` |
| SHA256 | digest algorithm |
| DEBUG | `2` |
| APP_ID | **0x1887** (lksecapp, VA 0x1d406); **0x666** (keymaster_dev) |

Contrast: `aboot_ta.elf` (blackber) and `aboot_ta2.elf` (aboot keymaster) carry
a **BlackBerry production chain** in the unmapped header gap (file 0x114–0x1000):
subject `BlackBerry1-0+ / BBOS-Bootloader@blackberry.com`, issuer
`BB Attestation CA (secure)`, root `BB Root CA (secure)`,
validity `170302181010Z`–`370225181010Z`, fields SW_ID=0xC,
HW_ID=0x000460E1, DEBUG=2, OEM_ID=0, SW_SIZE=0, MODEL_ID=0, SHA256,
APP_ID=0x1000 (blackber) / 0x1007 (aboot keymaster). blackber also embeds a
second copy of this chain in its RW segment (vaddr 0x16000+0x232f).

The partition keymaster/lksecapp images being **test-signed/DEBUG=2** while the
aboot-embedded images are BlackBerry-signed is a significant supply-chain
observation: if the TZ attestation/loading path accepts the SecTools chain and
the test key is the public Qualcomm test key, TA impersonation/forged
attestation may be possible. Verify at runtime by requesting an attestation
certificate (if any reachable command can emit one) and checking the issuer;
this is the highest-value non-fuse lead in this survey.

---

## 3. `aboot-ta/aboot_ta.elf` (blackber / tzbb TA, 127,200 B)

### 3.1 Entry

* QSEE param wrapper: **0xfce8** (same `0xffff0002`/`req[4]==0x24` protocol as
  lksecapp/keymaster) → 0xfccc → fixed high-VA stub **0xFFFFEB88**.
* The blackber ELF's `vaddr 0x2c000` PT_LOAD (file 0x1ef00) is a relocation
  table; the high-VA call sites are loader imports, so the *command-id →
  handler* mapping is assigned outside the TA image. No literal `2000..2005`,
  `1131`, `1132` (decimal), `0x7d0..0x7d5`, or `0x46b/0x46c` exists anywhere in
  the blackber image (checked all PT_LOADs, 32- and 16-bit, movw/movt and
  immediates). The IDs must be enumerated at runtime; the handler set is below.

### 3.2 Externally-invoked tzbb handlers (no intra-TA callers)

These functions are entry points (callers = 0 in the intra-image call graph)
and are the tzbb service surface:

| VA | function (from log strings) |
|---|---|
| 0x2880 | fuse_read handler (`qsee_fuse_read return %d, status=%u`), req 0xc / rsp 0x18 |
| 0x2938 | fuse_write handler (`qsee_fuse_write return %d, status=%u`), req 0x10 / rsp 8 |
| 0xe10 | RPMB **read** service, req 8 / rsp 0x104 |
| 0xee8 | RPMB **write** service, req 0x108 / rsp 4 |
| 0x1430 | `bide_add_section` (addr/size/MH/flags/nonce) |
| 0x1664 | `tzbb_bide_generate_keypair` |
| 0x1aa0 | `tzbb_bide_validate_keypair` |
| 0x1c1c | `bide_sign_data` |
| 0x1e4c | `tzbb_bide_generate_nonce` |
| 0x202c | `tzbb_bide_storage_wipe` |
| 0x21dc | `tzbb_bide_storage_read` |
| 0x22e0 | `tzbb_bide_storage_update_sensor` (has a milestone check: "unsanitized OS version after milestone call not allowed") |

Support: `0xa4c` partition open, `0xab0` device-info (`DEV_INFO
bytes_per_sector/total_sectors/available_sectors`), `0x2100` BIDE RPMB
partition init, `0x15f0` `check_nonce_hash` (32-byte nonce hash, "nonce hash
mismatch"), `0x10` append-0x20-byte-nonce-to-table (max 5 entries; matches
"exceeded memory_table_table size"), `0xbc0` raw rpmb_read, `0xcb0` raw
rpmb_write.

The strings "Invalid cmdlen %u" (0x1285a) and "Invalid command: %d" (0x12882)
exist in the image but have **no PC-relative reference**; they are the LK
tzbb-client copies (they also appear in `aboot.img`). Do not use them to infer
the TA dispatcher.

### 3.3 Request structures / raw RPMB access

RPMB read service 0xe10:
```
req  = { u32 cmd; u32 blk; }                         req_len 8
if (req->blk >= 0x40) status = 0x6e                  ; bound
rpmb_read(ctx, addr = blk<<8, buf, 0x100)
rsp  = { u32 status; u8 data[0x100]; }               rsp_len 0x104
```
RPMB write service 0xee8:
```
req  = { u32 cmd; u32 blk; u8 data[0x100]; }         req_len 0x108
if (req->blk >= 0x40) status = 0x6e
rpmb_write(ctx, addr = blk<<8, buf = data, 0x100)
rsp  = { u32 status; }                               rsp_len 4
```
Raw helpers `rpmb_read`/`rpmb_write` (0xbc0/0xcb0) additionally require
non-NULL ctx/buf, `size != 0`, and check `addr + size <=
bytes_per_sector*total_sectors` from `qsee_stor_device_get_info` ("rpmb_read:
invalid addr/size", "rpmb_write: invalid addr/size"). They use
`qsee_stor_read_sectors`/`write_sectors`.

The storage context is fixed at **VA 0x16524** and contains the partition name
`"blackber"` (0x16526); at 0x1653e there is a hard-coded 33-byte ASCII label
`#E1eCtBL&RHW4Ce0rUm1n6C@M0nb0wL!` followed by a 32-byte binary value
(0x16560..). This looks like the blackber RPMB partition handle/key label and
should be treated as sensitive material.

Fuse handlers are gated only by a TA global byte ("hardware access disabled"):
if set to 1 they return status 0x5d and -1 without touching the fuse. The
fuse-read/write RPCs themselves go through `0xf958`/`0xf8d8` (shared-buffer
service, descriptor id 0x1c). **If the hardware-access flag is 0 on this unit,
the fuse_write command is a bricking primitive** — probe only with invalid/zero
length requests.

BIDE request fields (from `bide_add_section` logs): `addr`, `size`, memory-hash
`MH` (4 bytes), `flags` (incl. `FLAG_CONFIRM_KNOWN_HASH`), and a 32-byte nonce
hash checked by `check_nonce_hash`; the memory-section table holds at most 5
entries.

---

## 4. `cmnlib_dev.elf` / `cmnlib64_dev.elf`

Both are shared-library TAs (no `n=…;p=…` app manifest in the image), not
QSEECom services. They contain the common QSEE "Request Service" IPC and a
filesystem (`frename`, "FS ERROR", "write: QSEE Request Service ERROR").
cmnlib 0x2c60 is a 0x204-byte message/memcpy helper (`cmp r,#0x204`,
`blx` to library stubs); cmnlib64 has the same strings at 0x3adba+. No
HLOS-reachable command dispatcher, no fuse/RPMB commands of their own.
Conclusion: cmnlib is reached only as a linked library from other TAs
(keymaster, lksecapp, blackber) and is out of the direct HLOS attack surface.

---

## 5. HLOS-reachable commands with weak validation, and safe first probes

Reachable apps (from the transient root shell): `keymaster`, `blackber`; also
try `start_app("lksecapp")`. Use the existing `tools/qsee_client` path with
param id 0, page-aligned zeroed send/recv buffers, and the TA command in
`send[0]`. All probes below are read-only or hit validation paths; do **not**
send a valid fuse_write or RPMB-write payload until the corresponding ID and
gate state are known.

| # | TA | cmd | probe shape | expected |
|---|---|---|---|---|
| P1 | keymaster | 0x203 | req 12 B `{0x203,0,0}`, rsp 16 B | **-15** (verified previously); unchanged for any buffer shape because the fuse gate precedes validation |
| P2 | keymaster | 0x202 | same shape | -15 (fuse gate) |
| P3 | keymaster | 0x201 | same shape | -15 (fuse gate) |
| P4 | keymaster | 0x206 | same shape | -15 (fuse gate) |
| P5 | keymaster | 0x204 | req 4 B zero, rsp 4 B | 0 or -10 (milestone idempotent) |
| P6 | keymaster | 0x200 | req 0xc+, rsp 0x14 | info struct (`1,0,1,0xa,…`) |
| P7 | keymaster | **0x207** (SET_VERSION) | req 0x18 B `{0x207, v0,v1,v2,v3,v4}`, rsp 4 B | 0 — un-gated version globals (see §8.1); start with all-zero fields |
| P8 | keymaster | **0x205** | req 8 B `{0x205, auth_type}`, rsp 0x40; try auth_type 0, 1, 2 | 0 = "Invalid auth type"; 1/2 invoke `qsee_encapsulate_inter_app_message` (see §8.2); **never -15** (no fuse gate) |
| P9 | lksecapp | 2 (GET_VERSION) | req 12 B `{2,0,0}`, rsp 12 B | **-9 if fuse-1 blown**, else 0. Key discriminator for the whole TA |
| P10 | lksecapp | 0 / 3 | req `{0/3, page_aligned, 0}`, rsp 12 | -9 on retail (gate first); if gate passes, -12 (len<0x1000) |
| P11 | lksecapp | 0 / 3 | req `{0/3, page_aligned, 0x1000}`, page-aligned buffer | if gate passes: LK-partition read/write; no upper bound on len is a latent weakness |
| P12 | blackber | candidate IDs | req 0x20 B zeros, rsp 0x400 | any non-(-EINVAL) response identifies a live command range |
| P13 | blackber | ID mapping to 0xe10/e10 read | req `{id, 0x40}` (out-of-range blk) | status 0x6e; proves the rpmb read handler without a real read |
| P14 | blackber | ID mapping to 0xee8 write | req len 0 (or blk 0x40), **never valid data** | validation error; only after confirming, a single zero-data block write at a known-unused blk |
| P15 | blackber | fuse_read/write IDs | len 0 only | invalid-args/0x5d; **never supply a valid fuse_write payload** |

Validation weaknesses worth recording:
1. **keymaster 0x207** (un-gated SET_VERSION global write) and **0x205**
   (un-gated encapsulated auth-token-key message retrieval) are the only
   0x2xx commands not blocked by fuse 1. 0x207's five globals are now mapped
   in §8.1 (version/policy state; none is the fuse or storage context).
2. **lksecapp READ/WRITE** accept any `len ≥ 0x1000` without an upper clamp and
   without alignment checks; only the QSEE shared-buffer/storage layers bound
   them. Relevant only if the fuse gate can be made to pass.
3. **blackber RPMB write service** validates only `blk < 0x40` and buffer
   presence — no nonce, milestone, or fuse check in the path shown. If a
   command ID maps to 0xee8 and the app is HLOS-reachable, the blackber
   partition (boot/BIDE state) can be overwritten.
4. **blackber fuse_write** is protected only by a mutable TA global
   ("hardware access disabled"), not by a fuse gate in the command itself.
5. blackber `bide_storage_update_sensor` checks the milestone, but
   `bide_storage_read`/`storage_wipe` appear ungated.

---

## 6. Runtime command-ID exercise tables

Use these lists to enumerate accepted IDs in the transient root window (each
probe with zeroed, page-aligned buffers; record the QSEECom return and any
change to a subsequent 0x200/GET_VERSION):

* keymaster: `1..4`, `0x101..0x113`, `0x200..0x207`, `0x1001..0x1004`,
  `0x10001..0x10005`.
* lksecapp: `0..3` (also sweep `0x0..0x20` to confirm the `>3` rejection).
* blackber: `0..0xff`, plus the LK-side candidates **2000..2005 (0x7d0..0x7d5),
  1131 (0x46b), 1132 (0x46c)**. These constants are *not* in the TA image;
  map them by observing which handler log/status appears (fuse read/write →
  0x2880/0x2938; rpmb → 0xe10/0xee8 with status 0x6e for blk≥0x40; BIDE →
  nonce-mismatch/table-size statuses). Also test the param-id path with
  `req[4] == 0x24` in case the generic ID path is rejected.

Suggested low-risk order: P1–P9 first (they discriminate the fuse state for
both TAs), then P12/P13 (blackber ID discovery with invalid blk), then P7/P8
(un-gated keymaster state), and only then consider a single zero-data block
write for the blackber RPMB handler.

---

## 7. Open questions / caveats

* The task-supplied blackber IDs (`2000..2005`, `1131`, `1132`) are not present
  as data or immediates in `aboot_ta.elf`; they are assigned by the LK/TZ side.
  Runtime mapping is required (or a survey of `aboot.img`'s tzbb client, which
  is not an ELF and was out of scope here).
* The high-VA call sites in blackber (0xFFFFxxxx) and its `vaddr 0x2c000`
  relocation table were not resolved; applying the loader relocations would
  connect the QSEE entry 0xfce8 to the specific tzbb handler and could expose
  the command table.
* keymaster handler 0x205 (`km_get_auth_token_key`) is un-gated; it is now
  decompiled in §8.2 (it returns an inter-app encapsulated message, not raw
  key material). It remains the best candidate for a new HLOS-visible
  primitive and should be probed before any fuse/write experiments.
* The SecTools test attestation chain on the *partition* keymaster/lksecapp
  images (APP_ID 0x666/0x1887, DEBUG=2) is the strongest non-fuse lead; it
  should be correlated with whatever attestation command the TZ exposes.

---

## 8. Follow-up: keymaster 0x207 / 0x205 decompilation and build identification

### 8.1 `KEYMASTER_SET_VERSION` (cmd 0x207) — full decompilation

Handler is inline in the dispatcher: device build `0xc4c..0xd20`; the
aboot build has byte-identical code at `0x1284..0x1358`. The command-name
array in the image orders `KEYMASTER_GET_VERSION`, `SET_ROT`,
`READ_KM_DEVICE_STATE`, `WRITE_KM_DEVICE_STATE`, `MILESTONE_CALL`,
`GET_AUTH_TOKEN_KEY`, `SECURE_WRITE_PROTECT`, `SET_VERSION`, which maps
one-to-one onto `0x200..0x207`; 0x207 is therefore SET_VERSION.

Validation and behaviour:
* requires `cmd_len >= 0x18` and `rsp_len >= 4` (`0xc4c`/`0xd08`), else it
  branches directly to the dispatcher's invalid/return path (the inline path
  has no dedicated error literal, so do not rely on a specific status for
  short requests);
* **does not call `0x77c` and does not call the fuse/milestone gate**;
* reads five little-endian u32s from `cmd+4, +8, +0xc, +0x10, +0x14` and
  stores each through a pointer slot in the RW pointer table at `0x6b000`:

| field | pointer slot (VA) | destination global (image-relative) | initial value |
|---|---|---|---|
| `cmd[4]` | 0x6b040 | **0x31474** | 0 |
| `cmd[8]` | 0x6b0ec | **0x31478** | 0 |
| `cmd[0xc]` | 0x6b09c | **0x3146c** | 0 |
| `cmd[0x10]` | 0x6b034 | **0x31470** | 0 |
| `cmd[0x14]` | 0x6b0b0 | **0x31464** | `0x0000a000` |

* On success it writes status 0 at `rsp[0..3]` and returns 0.
* Caveat: the slot values above were read from `keymaster_dev.elf`, where the
  0x6b000 RW table is pre-populated. In `aboot_ta2.elf` the 0x6b000 segment is
  all zero in the file (loader-relocated), so those addresses are inferred
  from the identical handler literals/slot indices, not read directly; the
  SET_VERSION semantics are the same in both builds.

Neighbouring globals and who reads them (all image-relative; the same slot
values were found in the device build):
* **0x31460** — the milestone/sw-fuse flag byte used by the gate helper
  `0x156dc` and by the 0x204 milestone handler (written 0/1). **0x207 cannot
  reach it**, so 0x207 cannot influence the fuse gate.
* **0x31468** — the **"KM initialized" flag**. The main dispatcher 0x978
  reads it at 0x9a6: if zero it logs `"KM not initialized"` and returns
  `0xFFFFFC18` (-1000) instead of dispatching; if non-zero it logs
  `"cmd_id=%s"` and runs the range dispatch. It is set to 1 by 0x708 (init)
  and cleared to 0 by 0x758 (shutdown) and by a path inside 0x77c.
  **Not written by 0x207** (the pointer slot for 0x31468 is a different table
  entry, 0x6b014).
* **0x3146c** = `cmd[0xc]`; this is the only 0x207 destination with an
  intra-image reader that could be located: the RSA finish / decrypt /
  encrypt routine 0xb6fc reads it as a boolean at 0xb9ae and 0xbffe
  (`if (*g == 0) …`), changing an RSA size/digest check path.
* **0x31464 / 0x31470 / 0x31474 / 0x31478** have no PC-relative readers
  inside this image (scanned every add-pc and literal reference; only the
  0x207 pointer slots reference them). They are version/policy state that is
  consumed by the attestation/relocated code paths or exported through the
  crypto service, not by the fuse/storage code.
* The storage partition context, shared-buffer bookkeeping and the
  0x202/0x203 read/write helpers use different globals/slots and the
  `0x156dc` gate; none of them load any 0x207 pointer slot.

Conclusion: 0x207 is an **un-gated version/policy setter**, not a fuse or
storage bypass. Its risk is attestation/version-rollback policy manipulation
(e.g. lowering reported OS version/patch level or the keymaster version used
for key-blob policy). The exact field order is inferred from the command name
and the five-u32 shape; confirm at runtime by writing a distinctive value and
observing attestation/key-characteristic output.

### 8.2 `KEYMASTER_GET_AUTH_TOKEN_KEY` (cmd 0x205) — decompilation

Handler: device `0x1571c..0x158b6`, aboot `0x15f1c..0x160b6`; the two are
instruction-identical (151 instructions, only absolute branches shifted).

Flow:
1. `cmd_len >= 8` and `rsp_len >= 0xc` (else -38). No `0x77c`, no fuse gate.
2. `auth_type = *(u32*)(cmd+4)`: 1 → destination `"gatekeeper"`; 2 →
   fingerprint, obtained from the config property `"fpta_name"` (fallback
   literal `"fingerprint"`); anything else → "Invalid auth type:%u".
3. Copies the destination name into a 0x40-byte stack context (`0x22250`,
   strcpy-like). For auth_type 2 the name comes from
   `qsee_cfg_getpropval("fpta_name", …)` (`0x207a8`, property length 0xa,
   function name "get_fpta_name", fallback `"fingerprint"` on failure); for
   auth_type 1 it is the literal `"gatekeeper"`.
4. Fills a 32-byte stack buffer with the stored auth-token key via `0x8ba8`
   (requires non-NULL and len ≥ 0x20; memcpy-like `0x22238` from a TA
   key-material global initialised by `0x8b68`).
5. Calls `qsee_encapsulate_inter_app_message` through `0x2151c` (service
   descriptor id `0x15`, operation `0x12`) with the destination-name context,
   the 32-byte key (`0x20` bytes) and an output buffer. The log string is
   explicitly `"qsee_encapsulate_inter_app_message failed in %s with ret:%d"`;
   it is an inter-app secure-message encapsulation, not a generic wrap.
6. Response layout: `{ s32 status @0; u32 0x0c @4; u32 out_len @8;
   u8 encapsulated_message @0xc }`. The 0xc is the message header/offset;
   `out_len` is filled by the service (with "output buf len required" errors).
   Success writes status 0 and returns 0.

Security assessment: this is **not** a raw-key leak or a generic signing
oracle as written. The 32-byte auth-token key is encapsulated as an inter-app
message addressed to the gatekeeper/fingerprint service named by the config
property, so HLOS obtains an opaque message it cannot decrypt directly. It
is still an **un-gated privileged primitive**: any client that can reach the
keymaster app can obtain such a keymaster-to-service message for either
destination, with no fuse/milestone check and no `0x77c` validation. The
residual risk is a confused-deputy/replay path — if the destination TA's
message listener is reachable from HLOS and does not additionally authenticate
the caller, the message may be usable to make the destination use the
auth-token key (auth-token forgery). Worth a runtime probe, but it is a
weaker primitive than a plaintext key leak.

### 8.3 Which keymaster build does LK load?

The two candidate images are the p13 partition payload
(`artifacts/extracted/keymaster_dev.elf`) and the aboot-embedded copy
(`artifacts/aboot-ta/aboot_ta2.elf`). They are the same size but different
builds.

| property | `keymaster_dev.elf` (p13 partition) | `aboot_ta2.elf` (aboot-embedded) |
|---|---|---|
| size / class | 226,008 B, ELF32 ET_DYN, 7 phdrs | 226,008 B, ELF32 ET_DYN, 7 phdrs |
| executable segment | file 0x3000, filesz **0x2d079** | file 0x3000, filesz **0x2d6b9** |
| RW segment | file 0x30080, vaddr 0x2e000, filesz 0x4824 | file 0x306c0, same vaddr/size |
| manifest | `n=keymaster;p=b:9aa408f709` (text VA 0x4e) | `n=keymaster;p=b:9aa408f709;s=ff00` (text VA 0xcbf) |
| gap 0x114–0x1000 | **all zero** (no cert in this gap; its cert chain is in the 0x1000 segment) | **BlackBerry production chain** (subject BlackBerry1-0+/BBOS-Bootloader@blackberry.com, issuer BB Attestation CA (secure), APP_ID **0x1007**, HW_ID 0x460E1, DEBUG=2) |
| NULL phdr @file 0x1000 | **Qualcomm SecTools test chain** (APP_ID **0x666**, DEBUG=2, CRL qctdevattest) | **BlackBerry chain** (APP_ID 0x1007), plus extra copies |
| feature strings unique in text | biometric serializer / QIS + Base64 | extra key-material checks: "Failed to validate key material size", "alg_offset validation failed after decryption", "auth_key_material failed …" |
| text SHA-256[:32] | 71b0c7e1e85facdcaf30f52a5599320a | 9f72da172f9dec54e922dbf2d4aefb35 |

Decisive embedding evidence:
* `aboot.img` contains a **verbatim copy of `aboot_ta2.elf`** at file
  0x1483e0 (226,008 bytes; verified page-for-page including the ELF header,
  gap certificate, metadata segment, RW and tail). `keymaster_dev.elf` is not
  embedded anywhere in aboot (its text/manifest byte strings are absent).
* aboot carries the linker-symbol strings
  `tz_app_keymaster_base_img_addr`, `_img_size`, `_mdt_size`, `_img_end`,
  `_mdt_end` (and the same set for `cmnlib` and `blackberry`), i.e., an
  embedded-image/mdt descriptor for keymaster.
* aboot contains the QSEECom app loader (`__qseecom_load_app`, `qseecom_init`,
  "%s: Loading app %s for the first time") and a boot-time load sequence for
  embedded apps (`cmnlib` → "Loading cmnlib done", then `blackberry`), plus
  LK secure-app handling ("Failure to load TZ app: lksecapp", "LK SEC APP
  Handle", delete-keys and milestone command strings).
* The task's earlier HLOS observation that `start_app("keymaster")` reports
  the app **already loaded** is consistent with a boot-time preload of the
  embedded image by LK. If instead the HLOS keymaster HAL loaded it on
  demand, TZ's partition loader would have used the p13 image
  (`keymaster_dev.elf`).

Most likely answer: **when LK loads keymaster it uses the aboot-embedded
`aboot_ta2.elf` copy**, and that is the build present in the boot-time
instance; the p13 partition image (`keymaster_dev.elf`) is the on-disk copy a
partition-based (re)load would use. The `s=ff00` manifest attribute exists
only on the embedded copy, and only the embedded copy is covered by the
`tz_app_keymaster_base_*` image/mdt symbols. The residual uncertainty is
whether the HLOS session unloaded/reloaded the TA from the partition before
the root-window observation; this is what the discriminators below settle.

### 8.4 Runtime discriminators between the two builds

The 0x200-range surface is command-for-command identical: the three dispatch
tables (`0x101` tbh, `0x1001` tbb, `0x200` tbb) have identical bytes, and all
top-level 0x200..0x207 handlers (including 0x203 and 0x205) are
instruction-identical modulo address shift. So **no 0x200-range command or
status distinguishes the builds**; use the feature-path differences:

1. **GET_AUTH_TOKEN_KEY 0x205 with auth_type=2 (fingerprint)**:
   `cmd = {0x205, 2, 0}` (len 8), rsp 0x40+. The partition build (only)
   contains the biometric serializer/QIS + Base64 code; the aboot build
   contains extra key-material validation instead. Compare status, `out_len`
   at rsp+8 and the blob length for auth_type 1 vs 2. A build-dependent
   status/length difference identifies the loaded copy.
2. **Malformed key-material import/validate** via the 0x101..0x113 family
   (the range covers the GENERATE/IMPORT/GET_CHARACTERISTICS/BEGIN/UPDATE/
   FINISH/ABORT key operations; the exact ID-to-name mapping inside the range
   is not proven): submit a key blob with a truncated "key material size" or
   a bad algorithm offset.
   The aboot build has explicit "Failed to validate key material size" and
   "alg_offset validation failed after decryption" checks and should reject
   with a distinct status; the partition build lacks those strings.
3. **Direct text hash** if a memory read ever becomes available in the root
   window: hash the loaded TA's executable segment and compare with
   `71b0c7e1e85facdcaf30f52a5599320a` (keymaster_dev) vs
   `9f72da172f9dec54e922dbf2d4aefb35` (aboot_ta2). This is unambiguous but
   requires reading TZ memory (not currently available).
4. A weaker corroboration: any command/log that causes the TA to emit its
   APP_ID/attestation chain would show 0x666 (partition build, SecTools) vs
   the BlackBerry chain (aboot build).

## 9. Addendum: blackber protocol confirmed from kernel source

The full kernel tree is at `kernel/abY299/`. `drivers/bide/bide_tz.c` is a
QSEECom client:

* `qseecom_start_app(&ctx.handle, "blackber", PAGE_SIZE)` (4096-byte sbuf);
  `qseecom_send_command(handle, cmd, cmd_sz, rsp, rsp_sz)`; cmd and rsp are
  two regions of the same 4096-byte sbuf; first u32 of each is cmd / status.
* Command IDs and structs (`drivers/bide/tzbb_protocol_public.h`):
  * 2000 (0x7d0) BIDE_ADD_SECTION   in {cmd, nonce_hash[64], addr, size,
                                      flags, mem_hash[32]}
  * 2001 (0x7d1) BIDE_GENERATE_KEYPAIR (nonce_hash, pin, bsis key store)
  * 2002 (0x7d2) BIDE_SIGN_DATA
  * 2003 (0x7d3) BIDE_GENERATE_NONCE in {cmd}, out {status, nonce[64]}
  * 2004 (0x7d4) BIDE_REMOVE_SECTION
  * 2005 (0x7d5) BIDE_VALIDATE_KEYPAIR
  * 1131 (0x46b) BIDE_STORAGE_READ   in {cmd}, out {status, kbide[64],
                                      jbide[64]} = 0x204 bytes
  * 1132 (0x46c) BIDE_STORAGE_UPDATE_SENSOR in {cmd, sensor_type,
                                      sensor_index, os_version}
* So the TA-side RPMB read/write helpers (0xe10/0xee8) are internal to the
  BIDE storage read/update commands, not a generic block R/W surface:
  HLOS can read the BIDE sensor database (safe) and update a sensor entry
  (a state write), nothing more.
* Nonce discipline: nonce_hash = SHA-512(session[64] || counter u64). 2003
  regenerates the session nonce; the kernel driver holds the matching state,
  so a stray 2003 from HLOS can desynchronise the next kernel validation.
  Probes must skip 2003 and must not send a valid 1132 struct.

## 10. Runtime 2026-11-26 03:03: blackber BIDE read confirmed

`QSEECom_start_app("/firmware/image", "blackber", 4096)` returns rc=0 from
HLOS in the root window. Command 1131 with the exact 4-byte request and a
0x208 response returns status 0 and the database:

```
+0x00 status=0
+0x04.. kbide[64]   (words at +0x04, +0x10, +0x20, +0x24 = 0xe5a41900)
+0x104.. jbide[64]  (words at +0x108, +0x10c = 0xe5a41900)
```

The same 1131 request with only a 0x100-byte response returns **3**, so
status 3 = response buffer too small for the 0x204-byte struct - which
also explains why the 4-byte zero sweep shows 3 for the live BIDE ids.

ID sweep (4-byte zero requests): 4 = generic reject/unknown; live ids:
* 0x46b (1131) -> 3 (needs rsp>=0x204; 0 with 0x208)
* 0x7d0..0x7d5 (2000..2005) -> 3 (live BIDE crypto ops)
* 0x460 -> 0xa0, 0x46a -> 0xa (unexpected extra ids)
* 0x46c skipped deliberately (DB write)

The 0xe5a41900 value in 6 sensor slots is the recorded build/sensor
version; everything else is zero. No fingerprints, no arbitrary RPMB
block access.

Next: the 0x460/0x46a aliases are worth a look, and the BIDE ops
(2000-2005) need the session nonce (see keyone-blackber-bide memory).
