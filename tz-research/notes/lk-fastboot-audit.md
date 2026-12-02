# LK fastboot / AuthBoot memory-safety audit — BlackBerry KEYone (MSM8953, ABT975)

Static, read-only audit. **No device was touched and nothing was flashed.**
Third-party reference source was read as untrusted data and is only quoted below
(marked `[reference source]`); it was never built or executed.

## 0. TL;DR

- The device image is the **2019 ABT975/autoloader LK build**, not the 2017
  `bbb100-3-2017` build: the `aboot.img` PT_LOAD is byte-identical to
  `autoloader_abt975/.../emmc_appsboot.mbn`. The 836,864-byte (~817 KiB) tail
  appended to `aboot.img` after the load segment is a **2017-build symbol
  table** and must not be used for device addresses.
- The fastboot receive path is the same CAF design as the reference:
  a 4096-byte command buffer, `memset(...,64)`, one `usb_read(buf,64)` per
  command, `buf[r]=0`, prefix `memcmp`, AuthBoot check, then the handler.
  The stock build **drops the reference's command/argument boundary guard**,
  but this only makes prefix dispatch more permissive; the command string is
  always NUL-terminated inside the 4096-byte allocation.
- AuthBoot's command whitelist is unchanged (38 entries). `download:`, `flash:`
  and `erase:` are whitelist **type 1** (device-password handshake only, no TEE
  RTAS permission). On a unit with no device password this is the effectively
  unauthenticated class.
- **Top memory-safety finding (C1):** the USB3/DWC download read has no clamp
  between the requested length and the DMA-completion length. The DWC pad TRB
  is counted into `bytes_queued`, so a single over-long OUT packet makes
  `actual > len`; `usb30_usb_read()` then underflows its remaining-length
  counter and keeps queueing **16 MB reads from advancing addresses**. Trigger:
  `download:1` followed by one 512-byte bulk OUT packet. Effect: unbounded DMA
  write from `0xA0100000+roundup(len,512)` upward, and a fastboot hang.
  It is a hard DoS and an out-of-scratch write primitive, but on this memory
  map it is **not** a direct LK code-exec primitive: in the 2017 build LK code,
  heap and boot stack are all below `0x8FD00000` (device-build heap bound is
  still an open check, §6), i.e. below the writable window, and reaching them
  requires a full 32-bit wrap (~3.2–3.7 GiB) through the `0x0–0x80000000`
  peripheral/MMIO hole.
- No other pre-auth buffer overflow / OOB write was found in the command
  handlers, the AuthBoot socket, or the sparse/meta image parsers on the
  ABT975 build. The 2017 meta-image 32-bit wrap is **fixed in ABT975**.
- Correction to `authboot-survey.md`: `oem info` is whitelist type 0, but its
  handler (`cmd_oem_info`) performs its own RTAS 0x1006 permission check, so it
  is **not** reachable without AuthBoot/RTAS credentials. A denied handler
  returns without calling `fastboot_okay/fail`, so the loop emits its fallback
  ACK (on ABT975 that is `FAIL` + `unknown reason`, `0x8f631980`; unmatched
  commands additionally emit INFO `unknown command` via `0x8f63199c`). The
  KEY2 script's `FAILunknown command` note is from the KEY2 ABL, so the exact
  text on an LK device may differ.

## 1. Artifacts, build identification, method

| file | sha256 | load segment |
|---|---|---|
| `tz-research/artifacts/device/tzresearch/aboot.img` | `3a3f15cab48348c310ef680ca8f27c16a597313a98e9284d888488361a347ffe` | `0xa000`, VA `0x8f600000`, filesz `0x1a9b00` |
| `autoloader_abt975/target/product/bbry_qc8953/emmc_appsboot.mbn` | `b554f9a67d8c6f3476839a748d0e24b0164db28662f73a8e685f5402e8fdc2ee` | `0xa000`, VA `0x8f600000`, filesz `0x1a9b00` |
| `firmware/bbb100-3-2017/emmc_appsboot.mbn` | `46457b9481a8591acdff26ae942b5ef944fed92b58c8bd389ec67da2964c07d8` | `0x8000`, VA `0x8f600000`, filesz `0x1a34ac` |

- The device PT_LOAD bytes `[0xa000, 0xa000+0x1a9b00)` are **identical** to the
  ABT975 autoloader PT_LOAD (`sha256 d142dc23…` for both). All device addresses
  below are therefore ABT975 addresses; the 2017 image is used only as a
  cross-check because a complete symbolised disassembly (`/tmp/tzwork/aboot_dis.txt`)
  exists for it.
- `aboot.img` has 836,864 trailing zero-padded bytes (~817 KiB) after its PT_LOAD. The
  non-zero part starts at file `0x1b4000` and contains a 2017-build LK symbol
  table (e.g. value `0x8f62ed34` named `fastboot_handler`, which is the **2017**
  handler address; ABT975's is `0x8f6316c4`). Do not conflate the two builds.
  The table was only used to confirm 2017 labels.
- Tooling: `capstone 5` from `tools/pylibs`, read-only. Helper:
  `/tmp/lk-audit/lkdis.py <2017|abt|dev> <va> <len>`.

## 2. Task A — fastboot command loop and receive path

### 2.1 Device (ABT975) addresses and instruction-level flow

`fastboot_handler` = **`0x8f6316c4`** (2017: `0x8f62ed34`) is the command-loop
thread. Per iteration:

| step | device VA | evidence |
|---|---|---|
| `memalign(64, 4096)` | `0x8f631738`–`0x8f631740` | `mov r0,#0x40; mov r1,#0x1000; bl memalign` |
| `memset(buf,0,64)` | `0x8f631764` | `mov r2,#0x40; mov r1,#0; bl memset` |
| cache clean 64 | `0x8f631778` | `bl arch_clean_invalidate_cache_range` |
| `r = usb_read(buf,64)` | `0x8f631780` | `r1=#0x40; ldr r3,[usb_if+0x20]; blx r3` |
| `buf[r] = 0` | `0x8f631798`–`0x8f6317a0` | `strb r2,[r4,r3]` with `r2=0`; **no upper-bound check** |
| battery prefix test `"getvar:partition-type"` (21 B) | `0x8f6317b0` | `strncmp` |
| command-list `memcmp(buf, prefix, prefix_len)` | `0x8f6317e8`–`0x8f6317f8` | `memcmp` at `0x8f67dc20` |
| AuthBoot command check | `0x8f631850`–`0x8f631858` | `authboot_check_command_permission(buf, name_len)` = `0x8f63a800` |
| handler call | `0x8f6318dc`–`0x8f6318f8` | `r0 = buf + entry->name_len`; `r1 = *(0x8f7c9cec)`; `r2 = *(0x8f7c9c9c)`; `blx entry->handler` |

Globals used by the loop: `fastboot_state = 0x8f7c9ce8`,
`download_size = 0x8f7c9c9c`, `download_max = 0x8f7c9ce0`,
`download_base = 0x8f7c9cec`, `usb_if = 0x8f7c9ca8`.

`usb_if` (10 function pointers; `usb_read` at +0x20, `usb_write` at +0x24) is
populated by `fastboot_init` = **`0x8f631ed4`**:
- `0x8f631f00`–`0x8f631f10`: stores arg0 → `download_base`, arg1 → `download_max`.
- `0x8f631f1c`: `target_usb_controller()` (`0x8f600b1c` returns `0x8f6d0a44`
  = `"dwc"`), so the **USB3/DWC path** is installed.
- `0x8f631f38`–`0x8f631fa0`: installs the DWC ops; +0x20 = `usb30_usb_read`
  (`0x8f631268`), +0x24 = `usb30_usb_write` (`0x8f631108`).
- `0x8f632074`/`0x8f632088`: registers `getvar:` → `0x8f631cb8` and
  `download:` → `0x8f6319d0`.

Download sizing:
- `target_get_scratch_address` = **`0x8f6013b0`** returns **`0xA0100000`**.
- `target_get_max_flash_size` = **`0x8f6013ec`** returns **`0x1FE00000`**
  (510 MiB; 2017 returned `0x20000000`).
- So a normal download is bounded to `[0xA0100000, 0xBFF00000)`.

### 2.2 Compare with the reference (all differences / non-differences)

The reference (`app/aboot/fastboot.c`, `fastboot.h`) and the stock build agree on:
- `MAX_RSP_SIZE` = **64** (`fastboot.h:34`); command buffer is
  `memalign(CACHE_LINE, ROUNDUP(4096,CACHE_LINE))` (`fastboot.c:593`);
  `memset(buffer,0,MAX_RSP_SIZE)` (`:606`); one
  `usb_read(buffer,MAX_RSP_SIZE)` (`:609`); `buffer[r]=0` (`:611`).
- The USB3 read caps each internal xfer at `MAX_USBSS_BULK_SIZE` =
  **`0x1000000` (16 MiB)**, `fastboot.c:65,208`; the 32 KiB cap
  (`MAX_USBFS_BULK_SIZE`) belongs to the hsusb/chipidea path only. Stock is on
  the DWC path, so 16 MiB chunks, not 32 KiB.
- `hex2unsigned` semantics (inlined jump table at `0x8f631a08`–`0x8f631b04`):
  accepts `0-9 / A-F / a-f`, stops on the first other character, 32-bit wraps.
  The `@`/`` ` `` table aliases are harmless.

Stock differs from the reference in one visible way:
- The reference command loop has a boundary guard before dispatch
  (`fastboot.c:637-641`: `cmdlen>prefix_len && buffer[prefix_len]!=' ' &&
  buffer[prefix_len-1]!=':' → continue`). **The stock ABT975/2017 loop has no
  such check**: it goes straight from `memcmp()==0` to the AuthBoot check and
  handler. Consequence: `"oem infoXYZ"` or `"rebootXYZ"` match the registered
  prefix and invoke the handler with an argument. All affected pre-auth handlers
  ignore or length-check their argument, so this is not itself a memory-safety
  bug (see C4).

Non-difference worth noting: on a full-packet command read the DWC can report
`actual` up to 512 for a 64-byte request (pad TRB, see C1). `usb_read` then
returns 512, and `buffer[512]=0` is written. Because the allocation is 4096 this
is in-bounds; only bytes `[0,63]` were DMA'd and zeroed, so `dprintf("%s")` and
string-parsing handlers can walk uninitialised heap bytes 64..511 (bounded by
`buffer[512]=0`). This is the same in the reference; it is an info-leak to the
UART console at most, not a memory corruption.

### 2.3 Command registration map (ABT975)

Standard table at **`0x8f6d9170`**, 20 × 8-byte `{name, handler}` pairs, copied
and registered by `aboot_fastboot_register_commands`:

```
flash:                        0x8f6304ac     erase:                  0x8f62ef08
continue                      0x8f62e3f4     reboot                  0x8f62b244
reboot-bootloader             0x8f62b298     oem unlock              0x8f62e884
oem unlock-go                 0x8f62e9d0     oem lock                0x8f62e8c4
flashing unlock               0x8f62e884     flashing lock           0x8f62e8c4
flashing lock_critical        0x8f62e904     flashing unlock_critical 0x8f62e968
flashing get_unlock_ability   0x8f62b1e4     oem device-info         0x8f62b0e8
preflash                      0x8f62b0a8     oem enable-charger-screen 0x8f62e4d8
oem disable-charger-screen    0x8f62e53c     oem off-mode-charge     0x8f62e5a0
oem select-display-panel      0x8f62e690     set_active              0x8f62b53c
```

BlackBerry registrations (inline `movw/movt` in the function starting
`0x8f6368e0`; names live at `0x8f6deeac…0x8f6df148`):

```
oem parthash:                 0x8f635100     oem mmcinfo             0x8f634d78
oem enable-charger-screen     0x8f635be8*    oem disable-charger-screen 0x8f635c2c*
oem info                      0x8f634d28     oem bootlog             0x8f6346d8
oem securewipe                0x8f6359a0     oem blocklist-wipe      0x8f634510
oem grswipe                   0x8f635900     oem enable-usb-reset    0x8f633910
oem enable-usb-shutdown       0x8f6338c0     oem led:                0x8f633bd8
oem setled:                   0x8f633a84     oem setprd:             0x8f6353fc
oem clear-anti-theft          0x8f6341e4     oem format              0x8f63580c
oem gptinfo                   0x8f634390     oem set-factory-mode    0x8f635770
oem set-product-mode          0x8f6356d4     oem erase-ddr-training-primary 0x8f635d30
oem erase-ddr-training-backup 0x8f635654     oem getvarp:            0x8f633e10
oem read:                     0x8f633960     oem mmchealth           0x8f6373e0
oem console                   0x8f635c70     oem clear-lal           0x8f635540
oem bide-storage-wipe         0x8f6354c4
```
`*` registered twice (standard + BlackBerry); `fastboot_register` prepends, so
the BlackBerry handlers are reached first for duplicate names.

## 3. Task B — AuthBoot parsing, whitelist and reachability

### 3.1 Command permission

`authboot_check_command_permission` = **`0x8f63a800`** (2017 `0x8f637da4`):

```
0x8f63a810  cmp r0,#0            ; name != NULL
0x8f63a824  cmp r1,#0x3f ; bhi  ; name_len <= 63
0x8f63a838  bl memmove          ; copy name_len bytes to stack+4
0x8f63a844  movw r1,#0xed0 ; movt r1,#0x8f6e   ; whitelist = 0x8f6e0ed0
0x8f63a84c  mov r2,#0x26        ; 38 entries
0x8f63a858  strb r3,[sp+... ]   ; NUL-terminate at stack+4+name_len
0x8f63a85c  bl authboot_check_permission (0x8f63a4a4)
```

`get_perm_item` = **`0x8f63a2e4`**; it requires exact string equality
(`strncmp(entry,name,strlen(entry))==0 && strlen(name)==strlen(entry)`). Because
the caller copies exactly the **registered prefix length**, commands are
authorised on their prefix (`getvar:` , `download:` , `oem info`, …), not on the
whole line. `authboot_check_permission` = `0x8f63a4a4` implements the type
policy: type 0 → allow iff `flags==0`, else `add_lal_event(67,name)==0`;
type 1 → `rtas2_cmd_authorization_check(1,0,0)` (password only);
types 2–10 → password + TEE RTAS permission `0x1000+(type-2)`.
`rtas2_cmd_authorization_check` = `0x8f63a39c`, `auth_password` =
`0x8f63aae8`.

### 3.2 Whitelist (verified from the binary, `0x8f6e0ed0`, 38 × 16 B)

Same 38 entries/type/flags as the earlier survey, including:

| command | type | internal handler gate |
|---|---|---|
| `getvar:` | 0 | none (cmd_getvar) |
| `reboot`, `reboot-bootloader`, `continue` | 0 | none |
| `oem enable-usb-shutdown` | 0 | none (sets flag) |
| `oem info` | 0 | **`cmd_oem_info` calls RTAS 0x1006 itself** |
| `oem securewipe` | 0 | flags=1 → LAL event, then wipe |
| `download:`, `flash:`, `erase:` | 1 | password handshake only |
| `oem set-product-mode` | 1 | flags=1 → LAL event |
| `oem parthash:`, `oem led:`, `oem setled:`, `oem enable-usb-reset` | 1 | password handshake |
| `oem erase-ddr-training-*` | 1 | flags=1 |
| everything else | 2–10 | password + TEE RTAS permission |

### 3.3 The `oem info` correction (important)

`cmd_oem_info` = **`0x8f634d28`**:
```
0x8f634d40  bl 0x8f63a620          ; authboot_check_pinfo_rtas_permission
0x8f634d4c  cmp r0,#1
0x8f634d50  beq print_info
```
`authboot_check_pinfo_rtas_permission` = **`0x8f63a620`** calls
`rtas2_cmd_authorization_check(1,1,0x1006)` (`0x8f63a630`–`0x8f63a644`, with a
single retry on `-11` at `0x8f63a688`). Therefore `oem info` requires
`auth_password` **and** a TEE-granted RTAS permission 0x1006, even though the
whitelist entry is type 0. This contradicts `authboot-survey.md` §1 (“oem info
fully unauthenticated”) and explains why the KEY2 script, when pointed at an LK
device, fails after its `oem info` step: the handler returns without calling
`fastboot_okay/fail`, so the loop's fallback ACK fires. On ABT975 that ACK is
`FAIL` + `unknown reason` (`0x8f631980`, strings `0x8f6db8c4`/`0x8f6db94c`);
unmatched commands take the separate INFO `unknown command` path at
`0x8f63199c`.

(Authenticated `print_info` itself was not fully audited here; it is behind the
RTAS gate and therefore outside the pre-auth goal.)

### 3.4 The KEY2 raw-USB sequence, mapped onto LK

The external script (`bb_key2_unlocker.py`, untrusted data) does, on EP `0x01`:

1. `reverse_bytes("oem info")` → literally **`oem info`** (8 bytes).
2. a single byte **`0x30`** (`'0'`).
3. **1 MiB of `0x00`**.
4. the patched **ABL** image (`payload[:0x68c34]`).
5. then invokes stock `fastboot flash recovery` and `fastboot oem get-flash-status`.

On the KEYone LK build this does **not** reproduce the KEY2 technique:
- `oem info` is command-level type 0 but the handler's RTAS 0x1006 check denies
  it; no buffer is parsed, and the loop's fallback ACK (on ABT975
  `FAILunknown reason`) results.
- `0x30` is the command string `"0"` (unknown). The 1 MiB and the 429 KB payload
  are consumed as a stream of ≤64-byte unknown commands. The receive path is
  capped at 64 bytes per command into a 4096-byte buffer; DWC pad bytes go to
  the driver's separate `zlp_buf` sink, not past the command buffer. There is no
  “large raw write” sink in LK's fastboot handler.
- LK never loads or verifies the patched “ABL” payload; it is simply parsed as
  more command strings.
The only LK mechanism analogous to a raw large write is the download path, and
that requires a well-formed `download:<hex>` command, not raw binary.

## 4. Task C — candidates, ranked

### C1 (top) — USB3/DWC download length underflow → unbounded DMA continuation

**Functions (device/ABT975):**
- `cmd_download` **`0x8f6319d0`** (2017 `0x8f62f040`)
  - hex parse `0x8f631a08`–`0x8f631b04`
  - `if (len > download_max)` unsigned `cmp r3,r4; bhs` at `0x8f631b18`–`0x8f631b28`
  - `snprintf(DATA%08x)` + `usb_write` at `0x8f631b7c`–`0x8f631bb0`
  - `usb_read(download_base, len)` at `0x8f631bbc`–`0x8f631bd0`
- `usb30_usb_read` **`0x8f631268`** (2017 `0x8f62e8d8`); core loop
  `0x8f6312ec`–`0x8f631338`.
- `usb30_udc_request_queue` `0x8f6264e4`; `dwc_transfer_request` `0x8f623c50`;
  `dwc_request_queue` **`0x8f621d38`**.
  - pad TRB path `0x8f622038`–`0x8f6220e0`:
    `% max_pkt_size` at `0x8f62204c`, `pad_len = max_pkt - rem` at
    `0x8f622064`, `memset(zlp_buf,0,0x200)` at `0x8f622080`, and
    `bytes_queued += pad_len` at `0x8f6220c8`/`0x8f6220d8`.
- DWC completion: **`0x8f622d50`**–`0x8f622d68`:
  `actual = ep->bytes_queued ([fp+0x224]) - bytes_remaining ([sp+0x1c])`
  (`rsb r1,r1,ip`), then `blx` the completion callback.
- Constants: `MAX_RSP_SIZE=64`; `MAX_USBSS_BULK_SIZE=0x1000000`;
  `download_max=0x1FE00000`; `download_base=0xA0100000`; USB path `"dwc"`.

**Exact trigger:**
1. Host sends `download:1` (any `len` with `len % max_pkt_size != 0` works;
   `1` is smallest). Device replies `DATA00000001`.
2. Instead of sending exactly 1 byte (a short packet), host sends **one bulk
   OUT transfer of 512 bytes** (or any size >1; 512 fills the whole
   `1 + 511` TRB chain and is robust on HS and SS).
3. The first TRB takes 1 byte into `download_base`; the remaining bytes fill
   the pad TRB whose buffer is `ep->zlp_buf`. `bytes_queued` is 512.
4. `dwc_event_check_trb_status` reports `bytes_remaining` such that
   `actual = bytes_queued - bytes_remaining = 512` (it counts the pad sink).
   The completion callback sets `req.length = 512`.
5. `usb30_usb_read` does `count += 512; buf += 512; remaining -= 512`
   (`remaining = 1 - 512 = 0xFFFFFFFF`). Because the original length is not 64,
   the `trans_len == MAX_RSP_SIZE` break does **not** fire
   (`0x8f63131c`–`0x8f631320`), and `remaining != 0`, so it queues a **16 MiB**
   read at `download_base+512` (`0x8f63132c`–`0x8f631358`). Every subsequent
   request continues the same pattern from advancing addresses.

**What is overwritten:** DMA writes sequentially from
`0xA0100000 + roundup(len,512)` upward. `len <= 0x1FE00000`, so the first
out-of-scratch byte is at most `0xBFF00000`. The stream is attacker-controlled
and effectively unbounded (up to a 32-bit wrap), so it can overwrite any
physical address at or above the chosen start, and after ~3.2–3.7 GiB also the
`0x0–0x80000000` MMIO range and then low DDR.

**Reachability before authentication:** command-level whitelist type 1 →
`auth_password` handshake. `auth_password` (`0x8f63aae8`) sends a 0x1010
challenge over the AuthBoot socket and accepts a 0x1011 response whose value
field is 1 (through the `event_thread` password path). On a unit with **no
configured device password** this handshake succeeds without user credentials
(the standard flash flow skips `pcauthtool` in that case); an arbitrary host can
emulate the host-side responses. On a password-protected unit the probe below
will return a denial instead of `DATA`. So: **pre-auth on a no-password unit;
password-gated otherwise.**

**Expected observable:** after the 512-byte packet the device sends **no
`OKAY`**; the fastboot thread is blocked in `usb_read` waiting for the 16 MiB
continuation. A follow-up `getvar:version` gets no response. A USB
disconnect/reconnect aborts the queued request (`txn_status<0`), sets
`STATE_ERROR`, exits the command loop, frees the buffer and returns to
`event_wait(usb_online)`; re-enumeration restarts the loop. If the controller
does not abort the TRBs, the unit must be power-cycled.

**Exploitability toward LK code execution:** the primitive is a strong
out-of-scratch DMA write / DoS, but the writable window starts at
`0xA0100000`. LK's image and boot stack are at `0x8f6…`/`0x8f7…` (`_start` sets
SP to `0x8f7b6188` in ABT975; 2017 uses `0x8f7ae184`), and the 2017 `heap_init`
(0x8f679ee8) places the LK heap at `[0x8f7bfdf0, 0x8FD00000)`. All are below
scratch. Reaching them requires a 32-bit wrap: minimum distance from the highest
possible start `0xBFF00000` is `0x40000000 + 0x8F600000 = 0xCF600000`
(≈3.24 GiB); from `0xA0100000` it is `0xEF500000` (≈3.74 GiB). That path crosses
the `0x0–0x80000000` peripheral/MMIO hole, where DMA writes may abort
(XPU/bus error) or hit unrelated peripherals. No LK-owned object above
`0xA0100000` was identified statically. **Ranked #1 as a memory-safety bug, but
not demonstrated as a direct code-exec primitive on this memory map.**

### C2 — latent stack overflow in `auth_rtas_init` (not currently reachable)

`sock_client_recv_handler` stores host data into `resp_msg` (device
`0x8f7cb6ac`, 2017 `0x8f7b98dc`) after `len <= 0x210` and a magic check
(device `0x8f63a9dc`, checks at `0x8f63aa00`/`0x8f63aa14`; 2017
`0x8f637f80`). The buffer is exactly 528 B in the 2017 layout (next global
`0x8f7b9aec`), so the check is exact-fit, not an overflow.

`auth_rtas_init` (2017 `0x8f6381b8`, device call target `0x8f63ac14`) does:
- `strncpy(tool_name_global, src, 31)` (2017 global `0x8f7b98bc`), with **no
  forced NUL** if `src` is ≥31 bytes; then
- `strcpy(stack+12, tool_name_global)` into a 48-byte frame.
Its only caller passes the fixed string `"AUTHBOOT"` (`0x8f6e0c3c`, call at
`0x8f63a3e4`), which is safe. If a future/host-influenced tool name ever reaches
this path, it becomes a stack overflow. **Latent, not exploitable today.**

### C3 — meta-image truncated-descriptor OOB read (device build, low severity)

`cmd_flash_meta_img` = **`0x8f62f3e8`**. The ABT975 build adds 32-bit
overflow guards that the 2017 build lacked (`mvn/cmp` at `0x8f62f470`–`0x8f62f494`
and `0x8f62f4cc`–`0x8f62f4e8`), closing the `off+len` wrap. One residual issue
remains in both: `size == table_bytes` passes the `size >= table_bytes` check,
while secondary descriptors extend to `table_bytes + 156`, so a truncated image
can read up to ~155 descriptor bytes from the scratch tail (descriptor name and
`off/len`). This is a bounded OOB **read** inside the scratch region, not a
write, and requires the type-1 `flash:` gate. Low severity.

### C4 — missing command/argument boundary guard + uninitialised-heap tail (low)

Stock lacks the reference's `buffer[prefix_len]`/`buffer[prefix_len-1]` guard.
Prefixes such as `"oem info"`, `"reboot"`, `"continue"`, `"oem securewipe"` can
therefore be dispatched with arbitrary trailing bytes as `arg`. All pre-auth
handlers either ignore `arg` or parse it with bounded primitives
(`cmd_getvar` 256-byte stack buffer + `strlcpy/strlcat`; `cmd_oem_set_led` a
3-byte stack array with a 3-iteration loop; `cmd_oem_get_part_hash` a 56-byte
hash string built with `sprintf("%02x")` at stride 2; `cmd_reboot` ignores arg).
The command string itself is always terminated at `buffer[r]`, `r ≤ 512`, inside
the 4096-byte allocation. No corruption found; the missing guard is noted
because it is a delta from the reference and a hardening target.

### C5 — audited and found bounded (non-findings)

- `getvar:` / `cmd_getvar` device `0x8f631cb8`: 0x100-byte stack buffer,
  `strlcpy/strlcat` bounded, canary; `getvar:all` bounded to 256 B.
- AuthBoot socket receive: `len ≤ 528` equals the 528-byte `resp_msg` buffer
  (2017 layout proof); `auth_password` checks `resp_msg_size > 11` before
  reading fields 4/8.
- `bbusb_receive` (`0x8f672d50` 2017): one 1024-byte request into a 1024-byte
  stack buffer; DWC pad bytes go to the `zlp_buf` sink; caller
  `usb_receive_msg` (`0x8f638644`) rejects `ret > 548` before
  `memmove` into a 548-byte heap message.
- `event_thread` RTAS handlers (`process_rtas_chal_response` 2017
  `0x8f63a08c`, `process_rtas_sign_event` `0x8f63a2c0`,
  `respond_rtas_sign_event` `0x8f639fb8`) validate the host length
  (`≤512`) and use 536–540-byte stack frames with canaries.
- `add_lal_event` (`0x8f6555d8`) uses `snprintf/vsnprintf` into a 128-byte
  buffer with truncation checks; the command name is a `%s` argument.
- Sparse parser `cmd_flash_mmc_sparse_img` device `0x8f62f634`: uses 64-bit
  `umull`/`ldrd` products for `blk_sz*chunk_sz`, checks `chunk_hdr_sz=0xc`,
  `file_hdr_sz=0x1c`, magic `0xED26FF3A`, and image bounds; no unchecked
  length reached a copy in this pass.
- `cmd_flash` / `cmd_erase` / `cmd_flash_mmc` (`0x8f6304ac`, `0x8f62ef08`,
  `0x8f62fd68`) use the host string in place in the 4096-byte buffer and pass
  it to `partition_get_*`; only bounded `strlcpy(…,64)` callsites appear in
  the flash/meta helpers.

### C6 — policy observations (not memory-safety)

- `authboot_check_partition_permission` (`0x8f63a6a0`) allows every partition
  whose name is not in the five-entry `phyboot*` prefix list (and not
  `debug_token:`); the 82-entry table is used only for the readable/permission
  path. So once the type-1 command gate passes, arbitrary non-phy partitions
  can be written. Secure boot still authenticates images at load.
- `oem securewipe` is whitelist type 0 with flags=1: if `add_lal_event(67,name)`
  succeeds it is allowed without credentials and calls the wipe/reboot helper
  (`0x8f676830(4)` then `reboot_device`). Treat as a data-loss hazard; do not
  probe.
- `oem set-product-mode` (type 1) writes PRODUCT_MODE and reboots; it does not
  enable factory-mode verification bypass.

## 5. Task D — smallest safe dynamic probe for C1 (host-side only)

Goal: prove `actual > requested length` and the `usb30_usb_read` underflow,
without flash/erase and without sending any continuation data.

Prerequisites: device manually in fastboot (USB `0fca:8040`); a raw USB host
script (libusb/pyusb), because the stock `fastboot` CLI cannot deliberately send
a packet longer than the requested download length. Discover bulk IN/OUT
endpoints (KEY2 tooling hardcodes EP `0x01`/`0x81`; verify on the KEYone).

Control sequence:
1. `getvar:version` → expect an `OKAY…` response (fastboot alive).
2. `download:1` → expect `DATA00000001`; send exactly **1 byte**; expect
   `OKAY`. (Equal-length short packet completes normally.)
3. `download:512` → expect `DATA00000200`; send exactly **512 bytes**; expect
   `OKAY`. (Aligned length, no pad; confirms the path works.)

Trigger sequence:
4. `download:1` → expect `DATA00000001`.
5. Send **one** bulk OUT transfer of **512 bytes** of `0x00` (a single
   `libusb_bulk_transfer`; do not loop, do not send anything else).
6. Expected result with C1 present: **no `OKAY`** within 2 s; a subsequent
   `getvar:version` receives no reply (the thread is blocked in
   `usb30_usb_read` waiting for the 16 MiB continuation). With C1 absent/fixed,
   the driver would clamp `actual` to 1 and return `OKAY`.
7. Recovery: close the handle / unplug-replug the USB cable and wait for
   re-enumeration; then repeat step 1. Expected the fastboot loop restarts
   (`usb_online` event) after the aborted transfer. If the unit still does not
   answer, force power-off with a long (~12 s) power-button press (the KEYone
   battery is not user-removable, so “battery pull” = forced power-off), then
   boot back to fastboot.

Safety notes:
- The probe performs **no flash/erase** and touches no eMMC partition. Its only
  DMA write is 1 byte into the download scratch at `0xA0100000`.
- After step 5 the device has a pending 16 MiB OUT request. **Do not send any
  bytes in that state** — any continuation data is written to advancing
  physical addresses. Reset/disconnect instead.
- Do not run the probe on a unit with a configured device password and no
  AuthBoot credentials: step 4 will fail (denial) and the probe is
  inconclusive. `getvar:is-password-set` is a published, type-0 variable and
  can be checked first.
- Secondary, non-destructive reachability probe: `oem info` on a no-credential
  unit should return a FAIL (ABT975 fallback: `FAILunknown reason`, RTAS 0x1006
  denial), confirming the correction in §3.3. (`FAILunknown command` from the
  KEY2 notes belongs to the KEY2 ABL's error text, not this LK build.)

## 6. Open questions / further static work

1. Prove or disprove that the device's `resp_msg` global is exactly 528 bytes
   (the 2017 build is exact-fit; ABT975 uses `0x8f7cb6ac` with the same
   `0x210` bound). A 4-byte short buffer would turn the AuthBoot socket into a
   pre-auth overflow.
2. Confirm on the ABT975 image that `heap_init` still bounds the LK heap below
   `0xA0100000` (2017: `[0x8f7bfdf0, 0x8FD00000)`); this is the key argument
   against direct code execution from C1.
3. Map the physical memory above `0xC0000000` on a sacrificial/engineering
   unit (XPU/IOMMU behavior for DWC DMA, whether writes to `0x0–0x80000000`
   abort). If high DDR contains a target that influences LK execution, C1
   could be upgraded from DoS to code execution.
4. Audit `print_info` (`0x8f631db0` 2017) and the authenticated RTAS/ASN.1
   parsers (`rtas_verify_response`, `password_chall_verify_v1`) for post-auth
   issues, outside this pre-auth scope.
5. If a loaded image parser is ever reachable pre-auth, revisit
   `cmd_flash_mmc_sparse_img` with a fuzzer; static checks looked sound but the
   64-bit arithmetic is intricate.

---

## Appendix A — quoted reference source (untrusted reference, not device code)

`[reference source] app/aboot/fastboot.h:34`
```c
#define MAX_RSP_SIZE            64
#define MAX_GET_VAR_NAME_SIZE   256
```

`[reference source] app/aboot/fastboot.c:189-258` (`usb30_usb_read`)
```c
while (len > 0)
{
    xfer = (len > MAX_USBSS_BULK_SIZE) ? MAX_USBSS_BULK_SIZE : len;
    req.buf      = (void*) PA((addr_t)buf);
    req.length   = xfer;
    req.complete = req_complete;
    r = usb30_udc_request_queue(out, &req);
    ...
    count += req.length;
    buf += req.length;
    len -= req.length;
    /* note: req.length is update by callback to reflect the amount of data
     * actually read. */
    ...
    if (req.length != xfer && trans_len == MAX_RSP_SIZE) break;
}
```
There is **no** `if (req.length > len) ...` clamp. `MAX_USBSS_BULK_SIZE` is
`0x1000000` (`fastboot.c:65`); `MAX_USBFS_BULK_SIZE` is `32*1024` (`:64`) and is
only used by the hsusb path.

`[reference source] app/aboot/fastboot.c:512-539` (`cmd_download`)
```c
unsigned len = hex2unsigned(arg);
...
if (len > download_max) { fastboot_fail("data too large"); return; }
snprintf((char *)response, MAX_RSP_SIZE, "DATA%08x", len);
if (usb_if.usb_write(response, strlen((const char *)response)) < 0) return;
arch_invalidate_cache_range((addr_t) download_base, ROUNDUP(len, CACHE_LINE));
r = usb_if.usb_read(download_base, len);
if ((r < 0) || ((unsigned) r != len)) { fastboot_state = STATE_ERROR; return; }
```

`[reference source] app/aboot/fastboot.c:593-648` (`fastboot_command_loop`)
```c
uint8_t *buffer = (uint8_t *)memalign(CACHE_LINE, ROUNDUP(4096, CACHE_LINE));
...
memset(buffer, 0, MAX_RSP_SIZE);
arch_clean_invalidate_cache_range((addr_t) buffer, MAX_RSP_SIZE);
r = usb_if.usb_read(buffer, MAX_RSP_SIZE);
if (r < 0) break;
buffer[r] = 0;
...
for (cmd = cmdlist; cmd; cmd = cmd->next) {
    size_t cmdlen = strlen((char*)buffer);
    if (memcmp(buffer, cmd->prefix, cmd->prefix_len)) continue;
    if (cmdlen>cmd->prefix_len && buffer[cmd->prefix_len]!=' '
        && buffer[cmd->prefix_len-1]!=':') continue;
    const char* arg = (const char*) buffer + cmd->prefix_len;
    if(arg[0]==' ') arg++;
    cmd->handle(arg, (void*) download_base, download_size);
```
The boundary guard on the second `if` is present in the reference but **absent
in the stock ABT975/2017 binaries**.

`[reference source] platform/msm_shared/usb30_dwc.c:1847-1881` (pad TRB)
```c
uint32_t roundup = req->len % ep->max_pkt_size;
if ((ep->dir == DWC_EP_DIRECTION_OUT) && (roundup || ep->zlp)) {
    if(roundup) pad_len = ep->max_pkt_size - roundup;
    else        pad_len = ep->max_pkt_size;
    ...
    REG_WRITE_FIELD_LOCAL(&trb->f1, TRB_F1, PTR_LOW, (uint32_t) ep->zlp_buf);
    ...
    REG_WRITE_FIELD_LOCAL(&trb->f3, TRB_F3, BUFSIZ, pad_len);
    ...
    ep->trb_queued++;
    ep->bytes_queued += pad_len;
}
```
`[reference source] platform/msm_shared/usb30_dwc.c:1365-1370` (completion)
```c
ep->req.callback(ep->req.context,
                 ep->bytes_queued - bytes_remaining,
                 status ? -1 : 0);
```
`[reference source] platform/msm_shared/usb30_udc.c:899-905`
```c
ret = dwc_transfer_request(dwc_dev, ept->num, ..., req->buf, req->length, ...);
```
The request length is passed through unclamped.

Stock confirmation of the same mechanism (device build):
- pad `% max_pkt_size` at `0x8f62204c`, `pad_len = max_pkt - rem` at
  `0x8f622064`, `memset(zlp_buf,0,0x200)` at `0x8f622080`, `bytes_queued +=
  pad_len` at `0x8f6220c8`/`0x8f6220d8`.
- completion `actual = bytes_queued([fp+0x224]) - bytes_remaining`
  (`0x8f622d50`–`0x8f622d68`).
- consumer `remaining -= actual` at `0x8f631314`, 64-byte break test at
  `0x8f63131c`, next 16 MiB queue at `0x8f63132c`.

## Appendix B — key device (ABT975) addresses quick reference

```
fastboot_handler                 0x8f6316c4
  memalign(64,4096)              0x8f631738
  memset(buf,0,64)               0x8f631764
  usb_read(buf,64)               0x8f631780
  buf[r]=0                       0x8f631798
  authboot command check call    0x8f631858
  handler call                   0x8f6318f8
fastboot_init                    0x8f631ed4
usb30_usb_read                   0x8f631268
usb30_usb_write                  0x8f631108
cmd_download                     0x8f6319d0
usb30_udc_request_queue          0x8f6264e4
dwc_transfer_request             0x8f623c50
dwc_request_queue                0x8f621d38
dwc pad accounting               0x8f622038..0x8f6220e0
dwc completion (actual)          0x8f622d50..0x8f622d68
authboot_check_command_permission 0x8f63a800
authboot_check_permission        0x8f63a4a4
get_perm_item                    0x8f63a2e4
rtas2_cmd_authorization_check    0x8f63a39c
auth_password                    0x8f63aae8
authboot_check_pinfo_rtas_permission 0x8f63a620
sock_client_recv_handler         0x8f63a9dc
cmd_oem_info                     0x8f634d28
cmd_oem_get_part_hash            0x8f635100
cmd_oem_set_led                  0x8f633a84
cmd_flash                        0x8f6304ac
cmd_erase                        0x8f62ef08
cmd_flash_mmc                    0x8f62fd68
cmd_flash_meta_img               0x8f62f3e8
cmd_flash_mmc_sparse_img         0x8f62f634
cmd_getvar                       0x8f631cb8
cmd_reboot                       0x8f62b244
cmd_reboot_bootloader            0x8f62b298
cmd_continue                     0x8f62e3f4
cmd_oem_enable_usb_shutdown      0x8f6338c0
cmd_oem_securewipe               0x8f6359a0
target_get_scratch_address       0x8f6013b0 -> 0xA0100000
target_get_max_flash_size        0x8f6013ec -> 0x1FE00000
target_usb_controller            0x8f600b1c -> "dwc" @0x8f6d0a44
whitelist (38 x 16)              0x8f6e0ed0
standard registration table      0x8f6d9170
BlackBerry registration code     0x8f6368e0
download_base global             0x8f7c9cec
download_max global              0x8f7c9ce0
download_size global             0x8f7c9c9c
fastboot_state global            0x8f7c9ce8
usb_if global                    0x8f7c9ca8 (read +0x20, write +0x24)
```
