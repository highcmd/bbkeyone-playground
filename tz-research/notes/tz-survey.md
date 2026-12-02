# TZ (QSEE) static survey — revision 2

Target: `/home/dev/deeps/keyone-re/tz-research/artifacts/extracted/tz_dev.elf`
(AArch64 ELF64, 1,536,000 B, no sections/symbols). Supporting LK analysis:
`/home/dev/deeps/keyone-re/firmware/bbb100-3-2017/emmc_appsboot.mbn`
(ELF32 ARM, **not stripped**). TA headers parsed from
`keymaster_dev.elf` (226,008 B) and `lksecapp_dev.elf` (57,352 B).
All addresses are link-time vaddrs; artifacts unmodified.

> **Revision-2 corrections**
> 1. The SMC dispatcher does **not** treat x0 as an NS pointer. `0x865012e8`
>    executes `mov x0, sp`; the EL3 vector saved the caller's x0..x4 at
>    `0x86504410`. The dispatcher's `x20` is a pointer to that TZ stack frame,
>    not to NS memory. `[x20]` is the caller's x0 (the SMC call ID), `[x20+8]`
>    is x1, `[x20+0x10]` is x2, `[x20+0x18]` is x3, `[x20+0x20]` is x4, and a
>    store to `[x20]` only sets the saved x0 (the SMC return value).
> 2. `0x8661c03c` is pure zero-initialized RAM. Only service-5 op2 reads it and
>    only op3 sets bits (OR-only); there is no clear/reset/debug op.
> 3. The keymaster/lksecapp partition images are test-rooted and DEBUG=2, and
>    they are the images this device actually loads.

## 1. Image layout and entry

Entry = `0x86500000`. Meaningful PT_LOADs:

| # | vaddr | filesz | flags | role |
|---|-------|--------|-------|------|
| 3 | 0x86500000 | 0x08568 | R E | EL3 monitor / SCM, boot entry |
| 4 | 0x86509000 | 0x0cf6c | RW | EL3 data |
| 5 | 0x86516000 | 0x0b000 | RW | EL3 data |
| 6 | 0x86540000 | 0xa4100 | R E | secure-EL1 QSEE kernel (~672 KiB) |
| 7 | 0x865e5000 | 0x13600 | RW | tables + strings |
| 8 | 0x865f9000 | 0x58480 | RW | data / strings |

Entry sets `SCR_EL3=0xe00`, `VBAR_EL3=0x86504000`; `VBAR_EL1=0x86541000`
(set at `0x86540034`). EL3 vector table is 0x80-stride at `0x86504000`;
lower-EL AArch64 sync = `0x86504400`, AArch32 = `0x86504600`.

## 2. SMC / exception surface (corrected ABI)

No HVC/SMCCC/SVC in TZ text; only nine `smc #0` in the EL1→EL3 call gates
`0x86542100, 0x86542108, 0x86542160, 0x86542178, 0x865421a4, 0x8654250c,
0x86542534, 0x86542578, 0x865425d0`.

NS SMC path:

```
VBAR_EL3+0x400 (0x86504400) or +0x600 (0x86504600)
  save x0..x30 at 0x86504410:  x0@+0, x1@+8, x2@+0x10, x3@+0x18, x4@+0x20
  -> 0x865012d0: read ESR_EL3.EC
       0x17 (SMC64) or 0x13 (SMC32) => 0x865013a8
       0x865012e8: mov x0, sp        ; x0 = saved-register frame
       0x865013a8: mrs x1,scr_el3; msr scr_el3,#0xe00; bl 0x86501b4c
```

`0x86501b4c` (SCM dispatcher) takes `x20 = frame`; `ldr w28,[x20]` is the
32-bit call ID (caller x0). It uses `SPSR_EL3.M` (`0x86508084`) to distinguish
EL2-forwarded callers (path `0x86501ba8`) from EL1/EL3 callers
(`0x86501bf4`). Store to `[x20]` sets the return x0.

Dispatch:
* Call IDs `0x00..0x38` → 8-byte pointer table at **`0x86508350`**.
* Tagged IDs compared individually (`0x86501cbc..0x86501d70`):
  `0x02000102`, `0x02000109`, `0x02000304`, `0x02000500`, `0x02000901`,
  `0x34000000..0x3400000b`, `0x3400fa00..0x3400fa04`.
* Arguments are caller registers x1..x4, read once from the TZ frame.
* Handlers examined: `0x02000102 -> 0x86501eec -> 0x86502e48` (sets
  `ctx+0x1c0 = caller x2`, state 4); `0x02000304 -> 0x86501eac -> 0x86501d50
  -> 0x86502e9c` (copies frame slots into a TZ context); `0x02000109 ->
  0x86501d0c -> 0x865033e8` (MMIO at 0x01814000).

TA SVC path: `0x86541400` (EC 0x15) / `0x86541600` (EC 0x11) `-> 0x86542200
-> 0x86584c04 -> 0x86582aec`.

## 3. TA syscall dispatch for 0xFFFFFFF7 / 0xFFFFFFF6

`0x86582aec`: IDs in `0xFFFFFF87..0xFFFFFFFF` use `index = id + 0x79`
(`0x86582b5c`), bound 0x78, jump table **`0x865eab28`**.

```
0x865eae98  idx 0x6f  id 0xFFFFFFF6 -> 0x8658396c   (milestone)
0x865eaea0  idx 0x70  id 0xFFFFFFF7 -> 0x86583984   (sw-fuse query)
```

TA args pointer `x19`: `[x19+0]`=arg0, `[x19+8]`=arg1 (out buffer),
`[x19+0x10]`=arg2 (length).

* `0x86583984` (F7): validates `(arg1,len=1)` with the TA-range checker
  `0x86588388`, then at `0x86584348` calls `[[0x86619c80]+0x18]` with
  `(w0=arg0, x1=arg1, w2=arg2)`.
* `0x8658396c` (F6): calls `[[0x86619c80]+0x28]` with `w0=arg0`.

`0x86619c80` is set at boot from the service interface table at
**`0x865ea4f8`** (16-byte `{service_id, table_ptr}` entries):
`+0x18→0x865ea670`, `+0x28→0x865ea700`, `+0x38→0x865ea7a0`,
**`+0x48→0x865ea8e0`**, `+0x68→0x865eaae0`. The registrar
`0x8658eb9c` stores `+0x48` into `0x86619c80` (called from `0x8658ecc8`
via the EL3→EL1 trampoline `0x86542a18`). Therefore F6/F7 use the
service-5 table **`0x865ea8e0`**.

## 4. Service-5 table 0x865ea8e0, and the 0x8661c03c lifecycle

Table entries are 16-byte `{u64 op, u64 handler}`, terminated `0xffffffff`:

| op | handler | semantics |
|----|---------|-----------|
| 1 | 0x8657df84 | `-EINVAL` |
| **2** | **0x865a5ed4** | **read milestone/fuse bit (F7)** |
| **3** | **0x865a60d4** | **set milestone/fuse bit (F6)** |
| 4 | 0x8657df8c | read QFPROM word at **0x000A607C** |
| 5 | 0x8657dfc4 | read QFPROM word at **0x000A4128** (`ldr wzr` after, read-side-effect) |
| 6 | 0x86573fec | fuse read helper via `0x865b774c` (used for root-index fuses) |
| 7 | 0x86574070 | `tzbsp_fuse_read(addr,len,out,status)` → `0x865b7614` |
| 8 | 0x86545528 | `bl 0x8654513c`; writes QFPROM control regs 0x000A6060/0x000A6064 |
| 9 | 0x86546f98 | buffer/range check against `[0x865ff0f8]` |
| 0xa | 0x8656d3a4 | config/version lookup (`0x8656d3d0`, table 0x865e52e0) |
| 0xb | 0x8657787c | `-EINVAL` stub |
| 0xc | 0x86574160 | fuse lookup by raw address (table 0x86601060, 16-byte entries) |
| 0xd | 0x86574328 | fuse program/serialize helper (`0x865b8f0c`), permission-gated |
| 0xe | 0x8657453c | fuse program/serialize helper (`0x865b91b4`), permission-gated |
| 0xf | 0x86574264 | fuse row operation via `0x865b98cc` |

**op2 (0x865a5ed4)**:

```
865a5f0c: cmp w20,#0xc ; b.ls ...      ; index > 0xc -> -EINVAL
865a5f1c: sub w8,w20,#0xb; cmp w8,#1; b.hi 0x865a5fd8
   ; index 0xb/0xc: consistency check with 0x8658e4c8, fatal logs 0x39/0x3a
865a5fd8: ldr w9,[0x8661c03c]          ; 32-bit milestone bitmask
865a5fe4: lsr w11,w9,w20; and w17,w11,#1
865a5fec: strb w17,[x19]               ; *out = bit[index]; return 0
```

**op3 (0x865a60d4)**:

```
865a60fc: cmp w8,#0xc ; b.ls ...       ; index 0..0xc
865a610c: b.ne 0x865a6160              ; normal indices
   ; index 0xc: str old, validate op2(0xb), then OR bit 12 if op2(0xb)==0
865a6168: lsl w14,#1,w8
865a616c: orr w9,w9,w14
865a6178: str w9,[x20,#0x3c]           ; bitmask |= 1<<index
```

Lifecycle facts (static):
* `0x8661c03c` is inside a large zero-initialized structure at
  `0x8661c000`; the flash image bytes at that vaddr are all zero.
* Static cross-references to `0x8661c03c`: reads at `0x865a5f44`,
  `0x865a5fe0`, `0x865a60f8`; writes only at `0x865a6110` and `0x865a6178`
  (op3, OR-only). No other segment (including RW) accesses it; no
  memset/memcpy covers it.
* There is **no clear/reset/debug op** in service 5. op3 never clears. The bit
  can only be cleared by (a) TZ image reload (fresh boot, image is zero),
  (b) a 4-byte write from an unrelated TZ bug, or (c) a possible future path
  that rewrites the whole struct (none found statically).
* The SCM/NS side cannot reach op3: `0x86619c80` is only used by TA syscall
  handlers (`0x8658396c`, `0x86583984`, `0x86584350`, `0x86584798`,
  `0x865847b8`, and the boot setter `0x8658eb9c`). NS SMC calls do not touch
  the milestone service.

## 5. Fastboot / LK milestone ordering (new, decisive)

`emmc_appsboot.mbn` is a not-stripped ELF; symbols used:

```
boot_linux                0x8f629cbc
target_uninit             0x8f600810
send_milestone_call_to_tz 0x8f609238
set_lk_milestone          0x8f672400
is_sec_app_loaded         0x8f6092c8   (flag lksec_app_loaded @0x8f7ac05c)
write_device_info_rpmb    0x8f62551c
```

Call graph from the symbols/disassembly:

```
boot_linux (0x8f629cbc)
  0x8f629d68: bl target_uninit
target_uninit:
  0x8f600908: bl is_sec_app_loaded
  0x8f600910: bne 0x8f600954          ; if lksecapp loaded
  0x8f600954: bl send_milestone_call_to_tz
  0x8f60095c: bge ...                 ; else skip and return
send_milestone_call_to_tz:
  builds a 4-byte payload, cmd 0x204 in the send buffer at [sp+12]
  0x8f60927c: bl qseecom_send_command
```

`set_lk_milestone` (0x8f672400) is called only from `boot_linux_from_mmc`
(`0x8f62a81c`). `target_uninit` is called only from `boot_linux`
(`0x8f629d68`). Therefore the milestone-end command 0x204 is part of the
Linux boot path; **the fastboot path does not send it**.

LK also invokes gated keymaster commands itself, *before* target_uninit:

* `boot_linux_from_mmc` at `0x8f62a3ec` sends command **0x201** (44-byte
  request at rodata `0x8f6d62c4`; words: `0x201, 0xc, 0x20, <SHA-256>`).
* `write_device_info_rpmb` (`0x8f62551c`) sends command **0x203**
  (`movw r3,#515` at `0x8f625538`) with the 12-byte request at `[sp+12]`;
  the 0x203 request is exactly the command the HLOS-invoked keymaster gates
  with F7.
* `write_device_info_rpmb` is reached from `write_device_info`
  (`0x8f62bdc4`), which is called from:
  * `set_device_unlock.part.4` (`0x8f62c158`) — the `oem unlock` /
    `oem lock` / `flashing unlock_critical` / `flashing lock_critical`
    handlers: `cmd_oem_unlock 0x8f62c2a4`, `cmd_oem_lock 0x8f62c2e4`,
    `cmd_flashing_unlock_critical 0x8f62c364`, `cmd_oem_unlock_go 0x8f62c3a4`.
  * `cmd_flash_meta_img` (`0x8f62ce1c`) — flashing a meta package that
    matches a name calls `write_device_info`.
  * `reset_device_info` (`0x8f62c414`) and `set_device_root` (`0x8f62c468/4b4`).

So in LK/fastboot the milestone bit is 0, and LK's own 0x201/0x203 calls run
with the gate open. The unlock command reaches 0x203 but is filtered by
AuthBoot, not by the fuse gate: `authboot_check_command_permission`
`0x8f637da4`, command whitelist `0x8f6ddc28`, partition whitelist
`0x8f6dd5a4`, "oem unlock is not allowed" string at `0x8f6d74a0`
(referenced from `set_device_unlock` at `0x8f62c280`).

Caveats:
* A warm reset that preserves TZ RAM after Android ran `target_uninit` could
  carry bit 1 into fastboot; a cold boot/`fastboot` entry reloads the TZ image
  (zero at 0x8661c000). This needs a dynamic check.
* lksecapp's own Init could read `TZ_LKSECAPP_MILESTONE_FUSE` and call F6
  itself. Its strings (vaddr 0x6a50–0x6b1b) are command-oriented
  (`CLIENT_CMD_LK_END_MILESTONE called`, `LK End milestone already called!!!`,
  `Error while trying to read TZ_LKSECAPP_MILESTONE_FUSE`), but the TA is
  relocatable and its imported syscall slots are not statically resolvable in
  the stripped REL image; this is the one remaining fastboot unknown.

## 6. TA image authentication

### 6.1 What the device actually loads

The signing cert chain embedded in both partition TAs (file offsets
0x1208/0x16d4/0x1adb; DER lengths 0x4cc/0x407/0x42b) parses as:

* End entity: `CN=SecTools Test User, O=SecTools, L=San Diego,
  ST=California, C=US`, OUs:
  `01 000000000000000C SW_ID`, `02 0000000000000000 HW_ID`,
  `04 0000 OEM_ID`, `05 00000108 SW_SIZE`, `06 0000 MODEL_ID`,
  `07 0001 SHA256`, **`03 0000000000000002 DEBUG`**,
  `08 ... APP_ID` = **0x666** for keymaster, **0x1887** for lksecapp.
* Intermediate: `CN=Generated Test Attestation CA`.
* Root: self-signed `CN=Generated Test Root CA,
  OU=CDMA Technologies, OU=General Use Test Key (for testing only)`.

The prior dynamic findings show these exact images (same size/sha) load and
run on the retail unit (`QSEECom_start_app("keymaster") == 0`; LK loads
lksecapp). Therefore this production/fused configuration **accepts a
test-rooted, DEBUG=2 TA chain** for these apps.

### 6.2 Verifier

* Generic verify descriptor builder `0x8659ddd4`: writes
  `{ptr, off, len, name, flag=1}`.
* Verifier `0x8659d8a0`: requires `desc->flag (+0x18) != 0`; computes the
  digest (`0x8659dae4`), parses the signature (`0x8659d548`), parses the cert
  (`0x8659d644`), performs RSA verification (`0x8659db8c`), then compares the
  computed hash (`0x8659c8e0` / `0x8659cad8`).
* Cert OU parser around `0x86571620`: compares OU prefixes against
  `DEBUG` (`0x865f09a3`), `SW_ID` (`0x865f09a9`), `HW_ID` (`0x865f09af`),
  and stores parsed fields (including the debug/SHA flags).
* QSEE_Dynamic loader `0x865a0f08`: calls `0x8659e934` (auth-state gate),
  maps a 0x3000-byte buffer (`0x86580500`/`0x865804f8`), and verifies chunks
  with `0x8659e7ec`/`0x8659e780` using tag `QSEE_Dynamic` (`0x865f3a49`).
* Root-index policy: config keys **`apps_root_cert_index`** (`0x865f0f0d`)
  and **`msa_root_cert_index`** (`0x865f0f22`) are read by `0x8658e400`
  (init caller `0x865706a0`). `0x86592480` validates them against QFPROM
  **0x000A0140** (app) / **0x000A0148** (msa) via fuse op6, with a nibble
  transform `0x86592450`; index 0 skips the fuse check
  (`0x8659252c`, `0x865925b0`). The device's config/fuse values are not in
  `tz_dev.elf` (they come from devcfg), but the observed test-chain load
  shows the fused/config index accepts it.
* `/qsee/img_auth` (`0x865ef560`) is read at `0x865565b8` together with
  `pil_supported_in_hyp` (`0x865ef56f`) and stored at `0x86612f08`
  (`0x86556618`). This is the **PIL/hyp image-auth policy, not the TA
  verifier**; TA signatures go through 0x8659d8a0 unconditionally.

### 6.3 Modified-TA feasibility

* Delivery source (partition write vs QSEECom external-ELF buffer) is not the
  trust boundary; the TZ verifier authenticates the image contents. A
  test-CA-signed modified TA would be accepted through either path.
* The blocker is possession of the SecTools test CA private key. The certs
  contain only public keys. If that test key is obtainable (Qualcomm test
  signing material has historically circulated), a custom TA can be signed
  and loaded; it could then call F6/F7 or service-5 ops.
* Independent of key possession, the loader's handling of the NS image buffer
  is a confirmed verify-then-re-read double-fetch (see §10).

## 7. NS SCM descriptor handling and TOCTOU (corrected)

### 7.1 Dispatcher

No NS pointer in `0x86501b4c`: `x20` is the TZ exception frame (§2). Args are
register values copied once; there is no descriptor double-fetch and no
dispatcher-level arbitrary read/write. Stores to `[x20]` are return-register
writes. The `at s12e1r/s12e1w` at `0x86501c78`/`0x8650268c` are cache
maintenance on caller addresses for SCM call IDs 0x2c/0x2d, not validation.

### 7.2 Handler-level pointer values

Handlers pass caller-register values onward; any NS pointer in x1..x4 is a
value, not dereferenced by the dispatcher. Examples:
* `0x02000102 -> 0x86501eec`: `ldr x1,[x20,#0x10]` (caller x2) is stored at
  `ctx+0x1c0` by `0x86502e48` — a pointer value saved for later use.
* `0x02000304 -> 0x86501eac -> 0x86501d50`: passes `x1 = x20` (the frame) to
  `0x86502e9c`, which copies frame slots into a TZ context. This reads TZ
  stack, not NS memory.
So there is **no direct NS read/write primitive at the SCM layer**; any bug
would be in later consumers of saved pointer values.

### 7.3 NS image buffer / double-fetch surface

The app image path is the real pointer-trust boundary. The TA image base and
size come from the NS QSEECom request and are validated against OEM-configured
regions:

* `OEM_pil_secure_app_load_region_start` (`0x865f0d4e`) and `..._size`
  (`0x865f0d73`) are read at `0x8658dcb0`/`0x8658dcdc` into
  `0x86601128` (start) and `0x866150d0` (end).
* `OEM_pil_subsys_load_region_start` (`0x865f0d97`) / `..._size`
  (`0x865f0db8`) become `0x866150d8` (start) / `0x866150e0` (end).
* Bounds checker `0x86576630`: type 7 (secure app image) requires
  `[0x86601128] <= start` and `end <= [0x866150d0]`; other types use
  `[0x866150d8]..[0x866150e0]`; it appends the range to a 16-entry list
  (`0x865766b0..0x865766e0`).
* Range/alignment checker `0x86545e60`: start<end, 4 KiB alignment, then
  walks the registered ranges (`0x86545ad0`). Called from app-start paths
  `0x86556114`, `0x8658fcf4`.

This is now confirmed statically as a verify-then-re-read double-fetch: the
QSEE_Dynamic loader allocates a 0x3000-byte registered shared buffer
(`0x86580500`), verifies the image in place (`0x8659d8a0`), then copies the
just-verified bytes from the same shared buffer into TZ memory at 0x866f8000
via `0x8659de04`/`0x8658a810`, and frees it with `0x86580620`. The full flow,
race window, root-index policy and PoC plan are in §10.

## 8. Ranked bypass hypotheses (rev 2)

1. **LK pre-milestone keymaster path (highest, and non-destructive).**
   In fastboot/LK, bit 1 is 0 (fresh TZ image; `target_uninit` only runs at
   the end of `boot_linux`). LK itself sends keymaster **0x201** (boot) and
   **0x203** (device-info/RPMB write) from `boot_linux_from_mmc` and from the
   unlock/lock/flash-meta handlers. The unlock commands
   (`cmd_oem_unlock 0x8f62c2a4`, `cmd_flashing_unlock_critical 0x8f62c364`)
   reach the 0x203 write; the observed block is the **AuthBoot command
   whitelist** (`authboot_check_command_permission 0x8f637da4`,
   `authboot_cmd_whitelist 0x8f6ddc28`), not the fuse gate. Audit that
   whitelist and `cmd_flash_meta_img` (`0x8f62ccd0`, 0x203 at `0x8f62ce1c`)
   for an allowed command that sets the device-info struct `0x8f792714`
   (unlock flags at +0x10/+0x18).
2. **Test-rooted TA signing (highest if the test key is available).** The
   unit accepts the SecTools test-rooted, DEBUG=2 chain used by the shipped
   keymaster/lksecapp. A modified TA signed with that test CA can be delivered
   via a partition write or the QSEECom external-ELF path and can call F6/F7
   or service-5 fuse ops. Gate: availability of the SecTools test private
   key; otherwise use hypothesis 3 to modify an authenticated image in
   flight.
3. **Loader double-fetch (confirmed statically, §10).** The shared image
   buffer is verified with `0x8659d8a0`, then re-read by the copy into TZ
   memory at `0x866f8000` (`0x8659de04`/`0x8658a810`). Swap the SSD
   header/digest table in that window and the later digest checks use the
   attacker's table; this bypasses the signature requirement entirely. It is
   the strongest technical lead, pending dynamic confirmation that the HLOS
   can still write the registered buffer during TZ processing.
4. **TZ RAM write to clear bit 1.** `0x8661c03c` is plain unguarded BSS and
   no legitimate path clears it. Any TA or SCM consumers of NS pointer values
   that yields a 4-byte write could clear it. The SCM dispatcher itself is
   not a pointer-trust bug (corrected), so focus on handler-consumer bugs
   and the image loader.
5. **Boot-order/state checks.** Confirm dynamically whether lksecapp Init
   calls F6(1) on its own (its string set implies command-driven, but the TA
   is relocatable), and whether a warm reset from Android to fastboot
   preserves TZ RAM. A cold boot directly to fastboot should have bit 1
   clear.
6. **Fuse-programming service ops.** Service-5 op0xd/op0xe are fuse
   program/serialize helpers gated by fuse-map permission flags; a malicious
   TA with service access could program fuses (destructive, not a clear of
   bit 1). op4/op5/op7 are read paths; none affects the milestone bitmask.

## 9. Next checks

* Dynamic: cold-boot to fastboot and query/observe whether lksecapp Init
  touched F6 (e.g., trace the milestone service or read TZ state if a debug
  channel exists).
* Static/dynamic: parse lksecapp's REL relocations (header 0x1000–0x3000) to
  resolve its QSEE syscall slots and confirm `CLIENT_CMD_LK_END_MILESTONE`
  invokes `0xFFFFFFF6` with index 1.
* Static: audit `authboot_cmd_whitelist` at `0x8f6ddc28` (entry format and
  allowed command names) and all callers of `write_device_info`
  (`0x8f62bdc4`), especially `cmd_flash_meta_img` (`0x8f62ccd0`).
* Static/dynamic: instrument the QSEE_Dynamic loader (`0x865a0f08`) to see
  whether the verified NS buffer is copied before use.
* Static: obtain the device devcfg and read the actual
  `apps_root_cert_index`/`msa_root_cert_index` and
  `OEM_pil_secure_app_load_region_*` values; compare with QFPROM
  0x000A0140/0x000A0148.

## 10. QSEE_Dynamic loader double-fetch — deep dive

### 10.1 Verified bytes vs. used bytes

Entry `0x865a0f08` (no arguments; it uses the global auth context at
`0x866176b0`, returned by `0x8659e764`).

1. `0x8659e934` gates on auth/debug state. `0x8659e764` returns context
   `0x866176b0`. `0x8659ddbc` returns `ctx->flag(+0x18)`; if already nonzero,
   the loader returns 0 early.
2. `0x86580500(size=0x3000, &handle)` selects a **registered shared buffer**
   from the static table at `0x86615d28` (16 entries x 0x30 bytes;
   `0x865805c0` picks entry state 3, `0x86580110` initialises it,
   `0x86580604`/`0x86580620` release it). Object fields: `+8` = base pointer,
   `+0x10` = size, `+0x18` = owner, `+0x28` = state. The cached getters are
   `0x865804f0` (base `[+8]`) and `0x865804f8` (size `[+0x10]`).
3. The loader writes a request header at the buffer base:
   bytes `[0]=2,[1]=2,[2]=0,[3]=0,[4..7]=min(size,0x2000)` (word0 effectively
   `0x00000202`).
4. `0x86580664(handle, [0x86612950])` performs cache maintenance
   (`0x8656950c` op 5) over the buffer and signals the non-secure client
   (`[0x866166e0]+0x40 = handle`, `0x8658d714/0x8658d748` notifications). The
   NS side fills the buffer with the app image and response header.
5. The loader re-reads the buffer and requires:
   `u32 @+0 == 0x00000202`, `u32 @+4 == 0`, `u32 @+8 == payload_len`
   (`0xb < payload_len <= buffer_size`). Payload begins at `+0xc`.
6. **SSD verify**: `0x8659ddd4` builds a descriptor
   `{ptr=base+0xc, len=payload_len-0xc, name=0x865f39e5 "SSD", flag=1}` and
   `0x8659d8a0` verifies it (context `0x866176b0`). `0x8659d8a0` uses
   `0x8659dae4` (header/length parse), `0x8659d548` (signature parse),
   `0x8659d644` (cert parse), `0x8659db8c` (RSA verify) and
   `0x8659c8e0`/`0x8659cad8` (digest comparison). The verified bytes are the
   contents of the **shared buffer**.
7. **QSEE_Dynamic verify**: `0x8659e7ec` builds a descriptor with
   `ptr=base+0xc+offset`, `len=payload_len-0xc-offset`, max `0x2000-offset`,
   name `0x865f3a49 "QSEE_Dynamic"`; `0x8659d8a0` verifies it.
8. **Copy after verify**: on success `0x8659e770` rebuilds the context to
   point at `0x866f8000+offset` (`0x865a0efc` = 0x866f8000, `0x865a0ef4` =
   0x2000), then `0x8659de04` calls `0x8658a810` (**memcpy**) from the
   *previous* context base (the shared buffer at `base+offset`) into
   `0x866f8000+offset`, length `ctx->len`, then zero-pads to `ctx->max`.
9. `0x86580620` releases the shared buffer; loader returns 0.
   Failure paths log at `0x865a1088` (0x48a), `0x865a1184` (0x48b),
   `0x865a122c` (0x48c), call `0x8659ddec` (mark unauthenticated), zero the
   buffer, free it and return -1.

Conclusion: the image is **verified in the shared buffer and then re-read from
the same shared buffer for the copy into TZ memory**. The bytes that reach
`0x866f8000` are not a verified snapshot; they are a second read. The race
window is from the last verification read inside `0x8659d8a0`
(`0x8659c8e0`/`0x8659cad8`/`0x8659db8c`) until `0x8659de04`'s memcpy
completes, including writes concurrent with the memcpy (up to 0x2000 bytes).

An HLOS attacker controlling the shared buffer can change arbitrary bytes in
that window: the SSD header/digest table, the QSEE_Dynamic header, or segment
data. If the **SSD header/digest table** is swapped after its verification,
all later digest checks use attacker-controlled expected hashes, so an
unsigned/arbitrary payload is accepted. If only segment bytes are raced, the
signed digest table (already verified) may still catch them.

### 10.2 Root / trust-index selection

* `apps_root_cert_index` (`0x865f0f0d`) and `msa_root_cert_index`
  (`0x865f0f22`) are read by `0x8658e400`. Its only caller is the init routine
  `0x865706a0` (`0x865706c4`), which passes them to `0x86592480`
  (`0x865706d8`). They are device configuration values (devcfg), not fields
  derived from the TA image or certificate chain.
* `0x86592480(w0=app_idx, w1=msa_idx)` rejects indices `>= 0x10`
  ("app/msa wrong root cert index", strings `0x865f10ae`/`0x865f10cc`).
  Index 0 **skips** the fuse cross-check (`cbz w20,0x865925b0`,
  `cbz w19,0x865925e8`). A nonzero index is transformed by `0x86592450`
  (nibble checksum) and compared against QFPROM **0x000A0140** (app) /
  **0x000A0148** (msa) via service-5 op6 `0x86573fec`; mismatch logs
  "app/msa generate_root_cert_index failed" (`0x865f10ea`/`0x865f1151`).
* Therefore the index-0 "skip" is a fused/device-config policy, not something
  an attacker-controlled image or certificate chain can select. An image can
  only present its chain; the accepted root/index comes from devcfg+fuse.
* Certificate OU parsing is at `0x86571620` and nearby: it matches `DEBUG`
  (`0x865f09a3`), `SW_ID` (`0x865f09a9`), `HW_ID` (`0x865f09af`), `SHA1`
  (`0x865f09b5`), `SHA256` (`0x865f09ba`) and stores the parsed values
  (DEBUG -> struct+0, hash algorithm -> +0x18). The shipped keymaster/lksecapp
  chains carry `DEBUG=0000000000000002` and are accepted by this unit, so the
  effective policy on this fuse/boot configuration permits DEBUG=2 for those
  app IDs. The exact DEBUG-vs-fuse comparison was not fully resolved.

### 10.3 QSEECom trigger and expected image format

* The dynamic loaders are exposed through the service/export table at
  **`0x865f7b80`** (entries ~0x18 bytes; packed `{u32 pad, u32 service_id,
  u32 pad, u32 flags, u64 handler}`). The relevant keys and handlers:
  * `0x32000501` -> `0x8658273c` -> loader `0x865a156c`
  * `0x32000502` -> `0x865827f0`
  * `0x32000503` -> `0x865828a4` -> loader `0x865a1eb8`
  * `0x32000504` -> `0x8658291c` -> loader `0x8657bcb0`
  * `0x32000505` -> `0x865829e8`
  * `0x32000108`/`0x32000106`, `0x32000401..03`, `0x32000301/0302`,
    `0x32001702` -> other auth/load handlers (`0x8658253c`, `0x86582580`,
    `0x865825e4`, `0x8658264c`, `0x865826ac`, `0x8658270c`, `0x86582724`,
    `0x865829d0`).
* The wrappers copy from the TA/request frame (via `0x86581514` and
  `0x86505000`) and call the loader; on failure they log 0x4e2/0x515/0x514
  and return -0x44/-0x50. The QSEECom userspace `QSEECom_start_app` path
  (kernel driver -> SCM -> QSEE kernel) delivers the app image into the same
  registered shared buffer and uses this same 0x202 handshake. The final hop
  (kernel-driver SCM call ID <-> `0x3200xxxx` key) is not statically visible
  in `tz_dev.elf`; it should be confirmed by tracing `QSEECom_start_app`.
* Expected format: a QSEECom **0x202 message** followed by a QSEE TA image:
  `u32 0x00000202; u32 0; u32 total_len;` then at `+0xc` the SSD/auth header
  (digest table) and the QSEE_Dynamic payload (QSEE TA ELF, ELF32 DYN with
  the QSEE header/cert chain). The loader handles chunks up to `0x2000` bytes
  and accumulates them at TZ address `0x866f8000`.

### 10.4 Static-only PoC plan

* **Goal:** win the verify->copy race by replacing the SSD header/digest table
  (or a segment) in the shared buffer after the verifier has read it and
  before/while `0x8659de04` copies it to `0x866f8000`.
* **Buffer/layout:** the registered shared buffer from table `0x86615d28`
  (filled by the HLOS QSEECom client). Craft:
  `[+0] 0x202, [+4] 0, [+8] total_len, [+0xc] SSD header/digest table,
  [..] target segment`. Keep the buffer mapped/writable in the HLOS process.
* **Trigger:** issue the dynamic app load (QSEECom_start_app / external-ELF
  request) so TZ runs `0x865a0f08`; the NS client may need to answer the
  0x202 request itself if the kernel does not fill it.
* **Race widening:** run a writer thread on another CPU hammering the SSD
  header region (and the tail of each 0x2000 chunk) with alternating
  page-sized patterns while the loader runs; repeat the load many times.
  The memcpy is up to 0x2000 bytes, so bytes still pending copy are
  writable concurrently. Cache-line-sized alternation is preferable; note
  the 0x8656950c(op 5) cache maintenance around the handshake.
* **Observability:** QSEECom return status; TZ logs 0x488/0x489/0x48a/0x48b/
  0x48c/0x492/0x493 (`0x865a0f78`, `0x865a0fa4`, `0x865a1088`,
  `0x865a1184`, `0x865a122c`, `0x865a0f40`, `0x865a10a4`); success shows the
  app starting; failure returns -1 (loader) or -0x44/-0x50 (wrapper). No
  intentional reset is performed by these paths.
* **Is a test-signed image needed?** If the race swaps the SSD digest table
  after verification, the later per-segment checks use the attacker's table,
  so no valid signature is required. If only segment bytes are raced while
  the signed table survives in TZ memory, the signature is still enforced.
  Keep a valid test-signed image as a control and to exercise the path.
* **Safety:** transient-root only; back up partitions; do not touch TZ or
  aboot; use a harmless custom TA/command so a successful load cannot brick;
  expect TZ TA-start failures and possible watchdog resets; a cold reset
  reloads TZ. Do not loop RPMB/fuse writes.

## Tooling notes

`llvm-objdump -d` cannot disassemble `tz_dev.elf` (no section headers); the
analysis used Capstone ARM64 over each PT_LOAD plus raw immediate/pointer
scans. LK analysis used `llvm-objdump`/`llvm-nm` on the not-stripped
`emmc_appsboot.mbn`. TA certs were extracted with `dd` and parsed with
`openssl x509`. Scripts live in `/tmp/tzwork`; artifacts were not modified.
