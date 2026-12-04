# LK research — lean state (read this file, not the 35 KB audit)

## Token rules for this track
1. The reference is `tz-research/notes/lk-fastboot-audit.md` (do NOT load it
   whole; grep section headings/addresses only).
2. Heavy data goes to `lk/out/*.txt` via scripts. Read <=60 lines per step.
3. One hypothesis per turn: script -> small read -> append <=15 lines here.
4. Static first. Fastboot/device runs are rare and pre-scripted (device must
   leave adb/root; do not combine with BIDE work).
5. Append every new address/offset here so it is never re-derived.

## Image / tooling
- Image: `firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn`
  ELF32 ARM, entry 0x8f600000; LOAD file 0xa000 -> VA 0x8f600000,
  filesz 0x1a9b00, memsz 0x1e8320. VA->file: `0xa000 + (VA-0x8f600000)`.
- **Fastboot/AuthBoot code is ARM, not Thumb.** Use `--arm`; the Thumb default
  produces garbage there (wasted a step once).
- Disasm: `lk/tools/lk.sh START END [--arm]`.
- Scan: `python3 -I lk/tools/lk_find.py {literals LO HI|ref ADDR|strings N}`
- Full-code ARM disasm (gitignored, ~40 MB): `lk/out/all_arm.txt`;
  regenerate with `lk/tools/lk.sh 0x8f600000 0x8f7a9b00 --arm`.
  Reuse it for MOVW/MOVT global-layout scans instead of re-disassembling.

## Established (from the audit; do not redo)
- ABT975/2019 build; 2017 integer-overflow fastboot image-parser bugs are
  PATCHED (sparse/meta/mmc_img). Remaining there: OOB reads, weak NUL write.
- C1: DWC pad TRB counted into bytes_queued -> `usb30_usb_read` underflows and
  queues 16 MiB reads from advancing addresses; DMA write from
  `0xA0100000+roundup(len,512)` upward. DoS + out-of-scratch write, NOT direct
  code exec on this memory map (LK below 0x8FD00000; wrap via 0x0-0x80000000).
- AuthBoot whitelist 38 entries; download/flash/erase are type 1 (device
  password handshake only) => effectively unauthenticated on this unit.
- Key VAs: fastboot_handler 0x8f6316c4; cmd_download 0x8f6319d0;
  cmd_flash 0x8f6304ac; cmd_getvar 0x8f631cb8; authboot_check_command_permission
  0x8f63a800; sock_client_recv_handler 0x8f63a9dc; heap_init? (open);
  download_base 0x8f7c9cec; download_size 0x8f7c9c9c; download_max 0x8f7c9ce0.

## Open leads (ranked)
1. ~~`resp_msg` 4-byte-short hypothesis~~ **CLOSED 2026-12-02**: BSS globals
   around it are 0x8f7cb6a8, 0x8f7cb6ac (resp_msg), then **0x8f7cb8bc** =
   resp_msg+0x210. Exact fit, `len <= 0x210` is safe; no socket overflow.
2. ~~heap vs C1~~ **confirmed**: memory-map tables at 0x8f6d1704 and
   0x8f73e254 carry scratch 0xA0100000 (and 0x8FD00000 as a map entry);
   LK heap/code sit far below the DMA start. C1 stays DoS/out-of-scratch
   unless the 3.2 GiB wrap through 0x0-0x80000000 is survivable.
3. MMIO 0x0-0x80000000 / high-DDR behavior (only if we want to pursue C1;
   needs a sacrificial fastboot target and precise timing; high cost).
4. Post-auth RTAS/ASN.1 parsers (out of pre-auth scope).
5. **Next static target:** the type-1-reachable flash path
   (`cmd_flash` 0x8f6304ac -> mmc/sparse/meta parsers) and C4's missing
   command/argument boundary guard + uninitialised heap tail. The audit
   calls the 2017 parser bugs fixed; look for *new* arithmetic/state bugs
   (64-bit splits, descriptor counts, erase ranges).

## Log
- 2026-12-02: workspace created; ARM mode established. Lead 1 closed
  (exact fit). Lead 2 confirmed (scratch separate).
- 2026-12-02: `download:` size limit is an **unsigned** compare
  (`cmp download_max,size; bcs` at 0x8f631b24) — 0xFFFFFFFF is rejected;
  download_size is zeroed first (0x8f7c9c9c). No signed bypass.
- 2026-12-02: `cmd_flash` prologue (0x8f6304ac) uses a 0xc4 frame and the
  bounded copy helper 0x8f67da00; no unbounded partition-name copy seen.
- 2026-12-02: **GPT path closed as not-the-goal.** `parse_gpt_header`
  computes `count*entry_size` (0x8f606de0, 32-bit mul) and uses it for a
  buffer size (min 0x4000); the flash helper 0x8f62d700 does 64-bit
  `adds/adc subs/sbc` and passes a partition-derived block to
  `mmc_write` 0x8f610710. Even a host-replaced GPT (type-1 flash) yields
  only eMMC block writes; it cannot touch LK RAM, and boot/AVB state is
  not in the GPT. Requires a reboot to re-parse, too.
- **Only remaining route to LK RAM: C1 wrap.** Math: DMA starts at
  0xA0100000 and advances by 16 MiB reads. To reach LK at 0x8f600000:
  0xFFFFFFFF-0xA0100000 = 0x5FEFFFFF (1,610,612,735 B), then 0x8F600000
  (2,405,580,800 B) => 4,016,193,535 B = **3.74 GiB**. At USB2 HS
  (~40 MiB/s) ~96 s; at USB3 SS (~400 MiB/s) ~10 s.
  The stream must pass the 0x0-0x80000000 MMIO hole (2 GiB) with host
  data: IOMMU may abort (safe), or the DWC may write peripheral/PMIC
  registers (hardware risk). After the wrap the stream overwrites LK
  code from 0x8f600000 upward; the C1 loop is wedged, so regaining
  execution needs the overwritten control flow or a reset (RAM loss).
- Harness: **built** as `lk/tools/fb_raw.py` (ctypes libusb, raw fastboot
  on 0fca:8040, EP1 IN/OUT 512 B, interface 0). Validated with
  `getvar:version` -> `OKAY0.5`.
- **DYNAMIC C1 RESULT (2026-12-02):**
  - Stage 1: `download:1` -> `DATA00000001`, one 512 B packet, 1 MiB
    continuation. The fastboot **bulk loop wedges** (`fastboot getvar`
    times out, while `fastboot devices` still lists the device through
    control requests). C1 confirmed on this build.
  - **Recovery without power-cycle:** `USBDEVFS_RESET` on the device node
    (`tools/usbreset_0fca.sh`) un-wedges LK; `getvar` answers again, and
    `fastboot reboot` returns to Android. Verified healthy after reboot
    (`sys.boot_completed=1`, `ro.boot.flash.locked=1`, Enforcing).
  - Stage 2: streamed **0x5FE00000 bytes (1,608,515,584 B, ~1.5 GiB)**
    from 0xA0100000 to just below 0xFFFFFFFF in **42 s (~38 MB/s)** with
    zero transfer errors. The SMMU does **not** stop the DMA anywhere in
    RAM: the underflow continuation is real and sustained.
  - `/proc/iomem` (root): System RAM 0x10000000-0x832fffff,
    0x86800000-0x86bfffff, 0x8ee00000-0x9fefffff, 0xa0100000-0xffffafff.
    Peripherals all below 0x0b018000: pshold/vmpm 0x000601d4/0x004ab000,
    tsens 0x004a8000, pinctrl 0x01000000, clocks ~0x01800000, USB
    0x0700c100, eMMC 0x07824900, watchdog 0x0b017000.
  - **Conclusion:** C1 is a working, sustained DMA write primitive over
    all of high RAM and is recoverable by USB reset. To reach LK code at
    0x8f600000 the stream must wrap through physical 0x0-0x10000000 with
    arbitrary 0x41/0x42 data — writing pshold/vmpm/clock/PMIC registers.
    That crossing is **not guaranteed recoverable by fastboot/reflash**,
    so it is outside the stated condition and was NOT fired. This is the
    only remaining barrier; the DMA/SMMU part is proven.
- Next: either explicit acceptance of the MMIO-crossing hardware risk,
  or stop C1 here and continue with other LK bug classes / unlock logic.

## Second opinion (independent Claude review, 2026-12-02): **NO-GO**

Owner accepted the MMIO hardware risk, and a second reviewer was asked to
vet the "rewrite LK code with one patch" plan. Verdict: NO-GO for a
structural reason, not caution.

1. **The stream cannot reach LK (fatal).** Destination is monotonic
   `(0xA0100200 + j) mod 2^32`; `download_base` is fixed by
   `target_get_scratch_address` (0x8f6013b0). After the wrap it hits, in
   order: pshold `0x601d4` (j=0x5FF5FFD4, ~6 MB post-wrap), vmpm
   `0x4ab000`, pinctrl, clocks, **DWC/USB `0x700c100` (j=0x66F0BF00)**,
   eMMC, WDT — all long before LK at j=0xEF4FFE00. Zeroing PS_HOLD or
   DCTL/DCFG/GUSB*PHYCFG stops the SoC or the USB DMA itself. No
   reordering/start manipulation exists. C1 is therefore unable to reach
   LK code on this memory map.
2. **The unlock premise was wrong.** Returning 1 at 0x8f63a800 only
   dispatches non-whitelisted handlers. `set_device_unlock` (0x8f62e7cc)
   is lock-only: it compares the request with the .data template at
   `[0x8f798bec]` (device+0x10, which ships 1) and prints "already
   unlocked" without writing. The real record is RPMB/keymaster cmd 0x203
   via `write_device_info_rpmb` (0x8f627258), fuse-gated. A dispatch-only
   code-exec demo is possible; unlock is not.
3. **I-cache hazard.** The patched line may stay cached: the authboot
   function was executed for `download:1`, and no `IC IALLU`
   (0x8f627c98) is issued on this path. Identical bytes protect the
   running loop; they do not make the patch visible.
4. Arithmetic was confirmed (j_img 0xEF4FFE00, patch 0xEF53A600, stop
   0xEF53A608; 0xEF53A808 including the 512-B trigger). `fb_raw.py` lacks
   `--lk-patch` and caps at 0x5FF00000.

Decision: **do not fire the 4 GB stream** — no path to LK, hardware risk.
C1 is fully characterized: a sustained, USB-reset-recoverable DMA write
over high RAM, structurally unable to reach LK because it must traverse
its own controller/PS_HOLD. `lk/tools/lk_plan.py` keeps the verified plan
for the record. Next: a different LK bug class (USB control path,
command-dispatch logic) or TEE/unlock leads.

## AuthBoot socket discovered (2026-12-02)

The `pcauthtool` in the ABT975 autoloader speaks a host-facing AuthBoot
socket in fastboot mode:

- Transport: **interface 1, EP2 OUT=0x02 / EP2 IN=0x82**, 512-byte
  packets (libusbauth log: "Interface: 1, In Endpoint 130, Out Endpoint:
  2, Packet Size: 512"). Interface 0 is fastboot (EP1).
- Host request captured with gdb on `libusb_bulk_transfer` (pcauthtool
  has debug info; args are at ebp+8.., breakpoint is post-prologue):
  28 B = `01 87 a7 bb` (cookie 0xbba78701), `00 20 00 00` (type 0x2000),
  `03 00 01 00` (version 0x00010003), `"Linux"` + zeros.
- Device response (548 B) starts `01 87 a7 bb 01 20 00 00` (type 0x2001)
  then a TLV of strings: BSN "1164284304", primary_bc_ver "ABT975",
  "0x10001", msm_nChipVer "AAK171", backup_bc_ver, product "bbb100",
  "ABT975", processor ID, "bbb100emea", "false".
- LK side: 0x8f63a9dc validates cookie/len (8..528, else the
  "Invalid sock message size/cookie" strings at 0x8f6e1150/1184) and
  copies into `resp_msg` (0x8f7cb6ac); it is the **send** path (called
  with a 12-B 0x1011 message by 0x8f63b028 via the wrapper 0x8f63c3a0
  and the callback slot 0x8f7cbcc4). The receive path uses the other
  slot 0x8f7cbd48 / wrapper 0x8f63c310; the transport's read
  length/buffer is still unidentified.
- `lk/tools/fb_raw.py` now supports `--iface/--ep-in/--ep-out/--raw-hex/
  --reads`; replaying the 28-B request yields the device-info TLV.
- C1 on the socket receive did **not** trigger: 1024/1536/2048-byte host
  transfers neither wedged the fastboot loop nor the socket; the read is
  likely a multiple-of-512 request (no pad TRB) or a different driver
  path. No write primitive found on this variant yet.

Next for this surface: identify the receive read length/buffer
(0x8f7cbd48 callback and its caller), test message types/fields, and
check the IN/transmit pad accounting for a possible LK RAM over-read
(info leak) rather than a write.

### AuthBoot transport architecture (mapped 2026-12-02)

- Thread **`bbauthtoold`** = `0x8f63b4e0` (registered at 0x8f63b9b4 via
  0x8f63bec4; state struct at sp+0x238, 0x760 bytes; stack frame 0x9a0).
- Loop: `msg = 0x8f63bb0c()` pops from a 16-slot pointer ring at
  **0x8f7cb8bc** (head index **0x8f7cb8c0**); getter calls
  0x8f63c26c/0x8f63c20c. If msg != 0:
  - `[msg]` must be cookie 0xbba78701 (else log 0x8f6e185c, free, loop);
  - dispatch on `[msg+4]` (message type):
    - 0x1014 -> 0x8f63b6ac
    - 0x2000 -> 0x8f63b72c (device-info request; what our replay hit)
    - 0x2003 -> 0x8f63b6c0
    - 0x2005 -> 0x8f63cbc0 (message passed with the state struct)
    - (0x2003+2) -> 0x8f63b6c0 path
- Send path: auth code calls the slot-B callback **0x8f7cbd48**
  (registered 0x8f63b9d4 -> 0x8f63af5c) through wrapper 0x8f63c310.
  0x8f63af5c rejects len <= 7 ("Invalid sock message size" 0x8f6e1528),
  malloc(len), memcpy, then 0x8f63ba40 (queue/USB write).
- The receive **producer** (USB EP2 read -> allocate -> enqueue into
  0x8f7cb8bc) is still not located; that is where the C1 read
  length/buffer and any host-length copy bugs live.

New next step: fuzz the type handlers with host-controlled payloads.
First scan (2026-12-02): 0x2000 (0x8f63b72c) only checks type, reads
[msg+8], and builds/sends replies (0x8f63b028). **0x2005 (0x8f63cbc0)
is the lead**: it reads a 16-bit length at `[msg+0xc]` (r7), checks
`cmp r7,#512`, reads `[msg+0xe]`, and calls 0x8f63c7f0 / 0x8f63c47c
before writing state at [r5+0x758]. Check whether that length is
validated against the actual message size/buffer and what 0x8f63c7f0
copies where — a candidate for an LK length/copy bug without C1.

### 0x2005 handler overflow candidate (detailed, 2026-12-02)

`0x8f63cbc0(state=r0, msg=r1)`:
- requires `[msg+4] == 0x2005` and `[msg+8] == 0`;
- `r7 = u16[msg+0xc] + u16[msg+0xe] + 4` (uxth);
- `cmp r7, #512; bhi invalid` — the ONLY length check;
- if `[state+0x54] != 0` and slot `[state + idx*112 + 88] == 1`
  (idx = `[state+0x758]`, stride 112), it calls
  `0x8f65c4f4(slot+0x24, msg+0xc, r7)` — a copy of up to 512 bytes into a
  slot whose destination space is only `112 - 0x24 = 76` bytes.
  **Overflow of up to 436 bytes into the state struct / adjacent slots**
  if the state flags are active.
- Else path: if `[state+0x75c] != 0` and `[0x8f7cbd4c] != 0`, it copies
  `r7` bytes to the heap buffer pointed by `[0x8f7cbd50]`
  (`0x8f65c750(buf, msg+0xc, r7)`); that buffer's size/validation is not
  yet checked.
- Reachability gate: `[state+0x54]` and the slot state must be set by the
  AuthBoot password/DEV_PASSWORD flow (auth_password 0x8f63aae8). On this
  no-device-password unit the flow may auto-skip, so the gate is unproven;
  next inspect who writes `state+0x54`, `state+0x75c` and the slot word,
  and whether a benign type-1 command (`oem enable-usb-reset`) activates
  the flow without eMMC writes.

### 0x2005 reachability follow-up (2026-12-03)

The challenge flow is host-initiated but gated on `state[0] != 0`:
- dispatch: type **0x1012** -> `0x8f63c868(state, msg+8)`; it sets
  `state+0x54=1`, scans 16 slots with word==2 and `strncmp(slot+4,
  msg+8, 31)` (`0x8f63c4ec`); if none matches it calls `0x8f63c5a0`,
  which memsets a 112-byte slot, copies the name (31 B) to slot+4,
  derives challenge data at slot+0x24 (`0x8f65c284`), sets the slot
  word to 1 and sends a **0x2004 challenge** to the host.
- type **0x1010** is the EVENT.PASSWORD path (`0x8f63b630`): logs,
  sets `state+8=1`, calls `0x8f63f890` (returns 0/1/2).
- live attempt on 2026-12-03 (fastboot, interface 1): sent 0x1010,
  0x1012 with name "test" and with zeros, then a 0x2005 with
  `r7=500`; **no challenge response** (EP2 IN timeouts) and the
  fastboot loop stayed alive (`getvar` OK). The state/event gate
  (`state[0]`, `0x8f63f890` result) was not satisfied, so the slot
  copy/overflow did not run.
- next: find who sets `state[0]` (connection/event), or capture the full
  pcauthtool message sequence (it drives 0x1010/0x1012 correctly) and
  replay it; then resend the oversized 0x2005.
- **`state[0]` setter found:** the only non-zero store is `0x8f63b908`
  (`strb r3,[sp,#0x238]`) in the shared 0x2001 response path:
  `0x8f63b800` builds a 0x2001 (548 B) message, `0x8f63b3e0` sends it;
  on success `0x8f63b8fc` calls the reset `0x8f63b2f0` and then sets
  `state[0]=1`. This path is reached from the **0x1010 EVENT.PASSWORD**
  handler after `0x8f63f890` returns the right device-event state
  (0/1/2), i.e. it depends on a TEE/device password event ("No password
  set" 0x8f6e19ec on this unit). Our 0x1010/0x1012 attempts did not
  reach it, so the 0x2005 slot copy stayed gated.
- Conclusion so far: 0x2005 is a genuine length/copy overflow but needs
  an active device-password/event handshake (`state[0]=1`); likely
  unreachable on this no-device-password unit without provisioning a
  password or replaying the pcauthtool 0x1010 exchange.

### Password handshake captured + 0x2005 live attempt (2026-12-03)

Owner set a screen-lock password (not recorded here), which activates
the AuthBoot password flow on this unit. Captured the full exchange:
- host `oem enable-usb-reset` (type 1) -> LK sends a **32-byte 0x2002
  challenge** on EP2 IN: cookie `0xbba78701`, type 0x2002, zeros
  (+8), `0x0a`, `0x1388`, 16-byte nonce;
- pcauthtool responds with a **72-byte 0x2003** message: cookie, type
  0x2003, 64-byte password hash (gdb capture, EP2 OUT);
- LK handler 0x8f63b6c0 copies a **fixed 64 B** from msg+8 to sp+0x24c
  and verifies via 0x8f63fefc; no length bug there.
- `fb_raw.py` gained `--wait-first`: claim interface 1, block on EP2 IN,
  then send a raw message. Live attempt: waited for the 0x2002
  challenge, then sent a 528-byte 0x2005 with `r7=500`. The LK dropped
  USB and the device rebooted to Android; it is now at the lock screen
  (USB 0fca:8041, adb returns only after the owner unlocks).
- Ambiguity: the reset may be the 0x2005 slot copy/overflow, or the
  `oem enable-usb-reset`/auth-timeout path (the command name itself
  suggests a USB reset). Repeat with a benign type-1 command (e.g.
  `oem parthash:` / `oem led:`) to isolate.
The interesting parsers are 0x2000 (device-info request, 0x8f63b72c),
0x2005 (password response, 0x8f63cbc0 / "Invalid password response
size" 0x8f6e1210), and 0x1014. Look for a length field copied into a
fixed stack/heap buffer (a direct LK write below the wrap, no C1).
Our socket harness can send arbitrary 8..528-byte messages pre-auth;
USB reset recovers a wedge.
- 2026-12-02 USB-control start: descriptor name/type tables at
  **0x8f6d2c00** (strings at 0x8f6d2de0..2e6c; GET_DESCRIPTOR 0x8f6d2e14,
  SET_DESCRIPTOR 0x8f6d2e24) and the mirrored 16-entry table at
  **0x8f6d85c0**. 0x7FFF sites: 0x8f680ec4 (arg r2 to 0x8f680994) and
  0x8f681e34 (stored to [r4+0x1fc]) — not yet proven to be the descriptor
  size check; the "Size exceeds ... (0x7FFF)" string 0x8f6d5610 has no
  literal/MOVW ref found. Next: locate the setup dispatcher that indexes
  the table and the SET_DESCRIPTOR path; look for wLength-driven
  alloc/copy.

## Correction 2026-12-03: 0x2005 slot overflow disproven; RTAS flows mapped

The earlier "up to 436 B slot overflow" hypothesis was WRONG. Static
analysis of the handlers now maps the AuthBoot surface precisely.

### Session prerequisite (0x2000 sets state[0])
`0x2000` (EVENT.HANDSHAKE, handler 0x8f63b72c) builds the 548-B 0x2001
reply with 0x8f63bbd4 and sends it via 0x8f63b3e0. On send success it
branches to 0x8f63b8fc: reset 0x8f63b2f0(state), then **state[0]=1**
(`strb r3,[sp,#0x238]`, 0x8f63b908). Without this exchange a type-1
command fails after 5 s (`FAILauthboot command permission denied`, no
0x2002); with it, the command policy queues an internal 0x1010 event
(auth_password 0x8f63aae8 -> 0x8f63c310 with type 0x1010 -> 0x8f63bf34/
0x8f63c010) and LK sends the 32-B 0x2002 challenge. The fastboot loop
then blocks until a valid 0x2003 (64-B password hash at msg+8) or a USB
reset; it does not time out in <30 s.

### 0x2005 is not a memcpy overflow
0x8f63cbc0 validates `[msg+4]==0x2005`, `[msg+8]==0`, then
`r7 = u16[msg+0xc] + u16[msg+0xe] + 4`, `r7 <= 512`. The slot path
(0x8f65c4f4) is an RTAS response **verifier/parser**, not a copy:
- 0x8f65c1d0 validates the outer form `u16 len1, u16 len2` with
  `len1+len2+4 == r7` and splits the two blocks;
- 0x8f65ba3c is a bounded BER-style TLV walker (`cmp r1,r6; bcc error`);
- writes into the 68-B slot context are bounded: memset/memcpy 18 B at
  ctx+0x2e, and `min(len,18)` at ctx (0x8f65c6d0).
So the 528-B 0x2005 test only produced "response failed to verify"; the
morning reset was the `oem enable-usb-reset` command/auth path, not an
overflow. The heap path (state+0x75c) calls 0x8f65c750
(`rtas_verify_nv_sig_response`), same verifier family.

### 0x1012 = RTAS tool-permission flow (0x2004 challenge)
Dispatch 0x8f63b620 -> 0x8f63c868(state, msg+8). Requires state[0]!=0;
sets state+0x54=1; looks up slots; 0x8f63c5a0 memsets a 112-B slot,
copies the name to slot+4, calls 0x8f65c284(slot+0x24, name), builds a
524-B type 0x2004 challenge with 0x8f65c3b0 and sends it.
The name is an RTAS **tool key**, not a command: 0x8f65cb9c builds
`<tool>-<product><variant>` and looks it up in the 35-entry table at
0x8f7990a0 (5 tools x 7 variants). For this unit product/variant is
bbb100emea, tools: AUTHBOOT, DBGSIG, DDT, NVSIG, STP. "test" failed
with "Could not find RTAS key for tool test"; **"AUTHBOOT" produced the
524-B 0x2004 challenge** (contains "AUTHBOOT-bbb100emea").

### 0x1016 = EVENT.RTAS_SIGN (NVSIG), heap path
Dispatch 0x8f63b608 -> 0x8f63cdf4(state, msg+8, msg+40, u32[msg+296]).
Requires state[0]!=0; sets state+0x75c=1; initializes the NVSIG heap
context [0x8f7cbd50]/flag [0x8f7cbd4c] via 0x8f63c6cc -> 0x8f65c284
("NVSIG"); then 0x8f65c434(ctx, a=msg+8, b=msg+40, c=u32[msg+296],
out=stack 512-B, outlen=512) builds a challenge and sends 0x2004.
Verified: a 300-B message (a="A", b=0x42..., c=16) yields a 524-B
0x2004 with "NVSIG-bbb100emea". The later 0x2005 (state+0x54==0) goes
to the heap verifier 0x8f65c750.

### Challenge builder 0x8f65be14: 16-bit truncation in the size check
Args are {tag 5, strlen(a), a} and {tag 6, c, b}. It computes
`r2 = 4 + strlen(a) + c`, `r7 = r2 + 0x81`; the outlen check at
0x8f65bef0 is `uxth(r7) + [key+4] + 24 <= outlen` (16-bit truncation!),
then allocates r7 (0x8f67d810) and r2+0x1e (0x8f67d8a0), encodes via
0x8f65b780, signs via 0x8f66fe44 with key entry fields
([entry+0xc]=0x8f6e6304, [entry+0x10]=0x88), and memcpy's r7 bytes to
out+24+[entry+4] (0x8f65c09c). The encoder 0x8f65b780 writes a
**1-byte length** (`strb len,[dst]`), so c>255 truncates the TLV
length field even though memcpy copies the full c bytes.
NVSIG key entry (table index 23): {name, 0x10, 0x1, 0x8f6e6304, 0x88}.

### Dynamic results and new wedge (2026-12-03)
- c=16 (small): 0x2004 challenge OK; LK healthy. Path validated.
- c=0x1007A = 65658 (chosen so uxth(r7)=0x100 and the truncated outlen
  check passes while the real memcpy length is 0x10100): no 0x2004,
  and the **entire LK USB stack wedged** — both EP2 and the fastboot
  loop time out (rc=-7), device still enumerated as 0fca:8040.
- USBDEVFS_RESET then failed with ENODEV because the device vanished
  from the bus (likely LK reset/reboot from the wedged state). Waiting
  for re-enumeration (0fca:8040 fastboot or 0fca:8041 Android).
- Open question: is the wedge a malloc storm, an unbounded crypto
  operation (0x8f66fe44) on ~64 KB, or an OOB read of ~64 KB from the
  message heap? The 512-B stack `out` was not visibly smashed (no
  immediate exception), so the flow likely stalls before the memcpy.

### Tooling
`lk/tools/authboot_iso.py` drives iface 0 (fastboot) and iface 1
(EP2 OUT 0x02 / IN 0x82) from one process: `--dev-info` sends the 28-B
0x2000 request and reads 548 B, `--send HEX` sends an AuthBoot message,
`--auth-read` collects the reply. `tools/usbreset_0fca.sh` recovers a
wedged LK USB stack (USBDEVFS_RESET 0x5514) when the device node is
still present.

### Next
1. Confirm whether the device returns to LK fastboot or Android; if LK
   rebooted, the AuthBoot state is fresh (state[0]=0).
2. Probe the c=255/256 boundary after a fresh 0x2000 to see whether the
   builder rejects >255 before the crypto (the 1-byte TLV length).
3. Inspect 0x8f66fe44 (signer) for size limits and whether the 16-bit
   truncation can be combined with a <=255 TLV length to overflow the
   512-B stack `out` (the memcpy at 0x8f65c09c).
4. Retest 0x2005 r7=500 against a genuine 0x1012/0x2004 AUTHBOOT slot
   to confirm the verifier rejects it without crashing.

## RTAS verifier stack overflow CONFIRMED (2026-12-03)

The 0x2005 heap path reaches a host-controlled stack memcpy in
`0x8f65b85c` after a genuine 0x1016 NVSIG challenge. No RTAS secret is
needed to get there; the parser chain is purely syntactic:

### Response format accepted by 0x8f65c750
- Outer block (0x8f65c1d0): `u16 len1, u16 len2` at msg+0xc; requires
  `len1+len2+4 == r7`; block1 at msg+0x10, block2 at msg+0x10+len1.
- block1 is the custom **LTV** format of 0x8f65ba3c: length first, then
  tag, then data. The caller requires top-level elements with tag 5 and
  tag 6. Minimal accepted block1: `00 05 00 06` (two empty elements).
- block2 is parsed by hand as `30 81 (len2-3) 02 sl <sl bytes> 02 r4
  <r4 bytes>`; requires the first byte `0x30`, second `0x81`, third
  `len2-3`, then `0x02`, `sl`, and `len2 == sl+7+r4`.
- 0x8f66fad0 hashes block1 (vtable call 0x8f6c43b0 with out len 0x40,
  SHA-512); the 64-byte digest is compared against the signature.
- block2's two INTEGERs are copied into 136-byte stack buffers at
  sp+0x4c and sp+0x90; the first memcpy uses the host-controlled `sl`
  with NO bound (only `len2 >= sl+5`), so `sl > 136` overflows the
  canary and saved registers (max sl ~251 with a consistent len2).
- The signature is then verified by 0x8f66fb7c (ECDSA P-521: 136-byte
  key = 2 x 68-byte coordinates; 64-byte hash). Verification failure is
  irrelevant: the copy happens first.

### Dynamic confirmation (canary probe)
After a 0x2000 session and a valid small 0x1016 (state+0x75c=1, heap
context initialized), a 0x2005 with block1 `00 05 00 06`, block2
`sl=140`, and bytes 136..139 = 0xFFFFFFFF:
- the device wedged exactly as when `__stack_chk_fail` loops (`b .`) —
  fastboot loop dead, USB transfers time out, device still enumerated;
- USBDEVFS_RESET ioctl now blocks too (dead LK); a power cycle is
  needed.
This proves the memcpy is reached and the canary is what stops it.

### Next
1. After a power cycle, repeat with `sl=140`, canary bytes 0x00000000.
   If LK stays responsive, the guard global 0x8f7d1034 is zero (BSS,
   never initialized) and we can control saved registers/return.
   If it hangs, the guard is nonzero and an info leak is required.
2. If the guard is zero: `sl=~160` overwrites saved r4..pc (frame at
   sp+0xdc..0xfc, lr at sp+0xfc) and returns into LK with a controlled
   PC. Watch the stack layout: canary at sp+0xd4, saved regs start
   sp+0xdc, return address at sp+0xfc (0x8f65b85c's own frame).
3. Tooling: `lk/tools/rtas_probe.py` (0x2000 + 0x1016 + crafted 0x2005
   + timing ping). Note stdout buffering hid the progress when the
   device wedges; use flush=True or unbuffered (-u) next time.

## Canary is a TEE secure random: overflow blocked (2026-12-03)

- The guard global 0x8f7d1034 is in BSS and is initialized at
  0x8f629758: `bl 0x8f617a2c` (get_random_uint32) then `str r0,[r6]`.
- get_random_uint32 0x8f617a2c -> get_random 0x8f617888 -> SCM call
  (0x8f6162dc with service 10/1) into the static randbuf 0x8f7b4700;
  failure logs "scm_call for random failed !!!" and falls back to
  0x8f67d96c. Strings at 0x8f6d5fe4/0x8f6d600c/0x8f6d602c.
- Live test: sl=140 with canary bytes 0x00000000 also wedges LK, so the
  guard is not zero (it is the TEE value or a deterministic fallback).
- Consequence: the 0x8f65b85c stack overflow is real and host-reachable
  but cannot be turned into control flow without an info leak of the
  guard, or a different corruption that is not canary-protected.
- Next surfaces: USB control path (GET/SET_DESCRIPTOR, the two 0x7FFF
  sites 0x8f680ec4 / 0x8f681e34), AuthBoot receive producer heap
  accounting, and any handler that copies a host length into a heap
  object rather than a stack array.

## Fallback canary tested; RTAS key is a possible signing oracle

- `get_random_uint32` fallback 0x8f67d96c is a deterministic LCG:
  state at 0x8f7a9644 (image seed 0x3039), next = 12345*state+17.
  First output would be 0x09156cc2. Live test with sl=140 and that
  canary still wedges LK, so the guard is the SCM/TEE value (or the
  LCG state was advanced by earlier rand() calls). The canary path is
  closed without an info leak.
- 0x1014 is only a permission-bit query: 0x8f63c9c4 finds a slot by
  name, calls 0x8f65c8a4 -> 0x8f65ca6c, which checks the slot context
  type (1 = 0x1000 domain, 2 = 0x2000 domain), a magic (0x2346/0x2347)
  and a bit in ctx+0x30/0x38 selected by the host event. No copy.
- New lead: the RTAS key blob (type byte 0x04, 136 bytes) is in the
  image at 0x8f6e6304 (NVSIG, entry 23) and 0x8f6e5788 (AUTHBOOT,
  entry 2). The same key entry is used by the challenge builder
  (sign path 0x8f66fe44, key fields +0xc/+0x10=0x88) and by the
  response verifier (0x8f66fb7c). If the primitive is symmetric/MAC,
  LK is a signing oracle: a 0x2004 challenge signature could be
  replayed as a 0x2005 response for block1 with the same hash, which
  would bypass the RTAS permission check without TEE credentials.
  Next: identify the primitive via the crypto context init 0x8f66f9b8
  and check whether the 0x2004 output embeds a raw MAC over the data
  the verifier hashes.
- Device state after the candidate test: LK wedged (watchdog
  re-enumerated 0fca:8040 as device 056, but fastboot does not
  answer). A power cycle is needed; no eMMC/fuse writes were made.

## Offline synthesis 2026-12-03: P3 (RTAS oracle) closed; P1 next

Two independent offline analyses of the RTAS crypto were run.

### pcauthtool (host side, DWARF symbols)
- msg_dev_rtas_chal_pc_t = {header(8), rtas_chal[512], rtas_chal_len u32}
  (524 B); msg_pc_rtas_chal_dev_t = {header, status i32, rtas_resp[512],
  rtas_resp_len=512} (528 B).
- BBAuthDecryptRtasBlob2 is a **network client**: TCP to
  rtasinsidebb.rim.net:16415, NTLMSSP login with the user's RTAS
  username/password, sends the 0x2004 blob, relays the server payload
  into the 0x2005 rtas_resp. No host-side crypto on the blob; the RTAS
  server performs the private-key operation.
- 0x2005 wire body: u16 len1, u16 len2, block1, DER signature; LK
  verifies SHA-512(block1) with ECDSA P-521 under the image key blob.
- The 136-byte type-4 blob is the RTAS **public** key
  (0x04||X||Y, pad); pcauthtool contains no copy of it.
- Verdict: possession of the image blob does not allow forging; the
  private key is server-side. Replay is a separate weakness: the
  verifiers do not bind block1 to the 0x2004 nonce, so a captured
  legitimately-signed NVSIG 0x2005 could be replayed (even across
  units). We have no such response, and contacting the RTAS server is
  out of scope.

### LK crypto agent (conflicting)
- Found ECDSA P-521 + SHA-512 (error string "Failed to Verify ECDSA
  signature" 0x8f6e53b0), and argued the blob carries private material
  because 0x8f66fe44 accepts it directly as the signing key.
- Resolved against the oracle theory by the wire evidence: the 0x2004
  "signature" element is only 99-107 B and variable, while a P-521 DER
  signature is ~139-141 B; the builder consumes 128 B of fresh entropy
  (ECIES ephemeral key), and pcauthtool forwards the blob to a server
  that must decrypt it. The "sign" API is ECIES encrypt-to-server; the
  blob is the server public key. The same blob verifies the server's
  ECDSA response (public-key use).

### Consequence
- P3 cannot forge RTAS tokens. The only P3 residue is nonce-unbound
  replay, which needs a captured server-signed response we do not
  have (and obtaining one via the vendor service is not authorized).
- Next: P1 = QSEE external-ELF loader verify->copy double-fetch
  (analysis running); P2 = keymaster 0x10c / lksecapp bounds as backup.
  The persistent target remains FACTORY_MODE in RPMB record 2012.

## P1 offline: external-ELF ioctl does not reach the double-fetch

Static analysis corrected the earlier lead (tz-survey/night notes):
- `QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ` 0xC054970D -> qseecom_load_external_elf
  -> SMC 0x32000301 -> handler 0x8658270c -> 0x8659187c -> **0x8658f140**.
- 0x8658f140 copies the ELF header/mdt and each segment into TZ buffers
  and then verifies the TZ copies (0x8658ecd4, 0x8658ee78/0x8658ee90,
  0x8658f0f4). It never calls 0x865a0f08. The old 0/27 APP_START race
  result is explained by copy-before-verify; the external-ELF variant
  enters the same core and offers no new surface.
- The real verify->copy double fetch is 0x865a0f08: SSD verify at
  0x865a1110, QSEE_Dynamic verify at 0x865a11bc, then memcpy at
  0x8659de04 into 0x866f8000. Its trigger is the keystore TA-on-demand
  path SMC 0x32000501 (TZ_OS_KS_GEN_KEY_ID; CREATE_KEY ioctl 0xC0549711,
  qseecom.c:772-791), and the image is supplied by an NS listener into
  a registered BUF_RW buffer (table 0x86615d28, getter 0x86580500, NS
  client 0x866166e0), not by the ioctl caller.
- Feasibility is therefore listener-buffer ownership + a short
  post-verify window, not a caller-ION race. Follow-up static work:
  listener identity/registration uniqueness (__qseecom_is_svc_unique),
  0x865a156c gates, and CREATE_KEY reachability. No device action.

## P1 listener/trigger analysis (keystore double-fetch)

- The 0x202 request of 0x865a0f08 targets listener **SSD_SERVICE
  0x3000** (qseecom.c:101, special-cased at :1826-1850). The buffer is
  a registered BUF_RW entry in table 0x86615d28 (id/base/size/owner/
  state), filled by the NS listener; 0x86580664 reports
  QSEOS_RESULT_INCOMPLETE with resp_type 0xEE02/data 0x3000.
- qseecom_register_listener has no UID check, only
  __qseecom_is_svc_unique; qseecomd normally owns 0x3000, so a second
  registration gets -EBUSY until qseecomd is killed and releases it.
  In the GhostLock root + permissive window a uid-0 process can own
  the buffer the loader verifies and copies from. Ownership is
  surmountable, not the blocker.
- Trigger: QSEECOM_IOCTL_CREATE_KEY_REQ 0xC0549711 (no UID check) ->
  qseecom_create_key -> QSEOS_GENERATE_KEY 0x11 -> SMC 0x32000501 ->
  0x8658273c -> 0x865a156c -> 0x865a0f08. SET/UPDATE key ops are more
  callers.
- Real gate: one-shot flag at 0x866176b0+0x18. Success sets it and
  nothing clears it in-boot (keymaster unload is refused). Failure
  clears it (0x8659ddec) so retries are possible; an SSD-only failure
  leaves the SSD context flag 0x866177a0+... = 1, so later attempts
  skip SSD verification and race only the QSEE_Dynamic verify.
- Decisive unknown: does normal boot (vold/keymaster/FBE) consume the
  one-shot? Static boot-artifact analysis is running. If consumed,
  the post-boot race is dead and only a pre-unlock/boot window is
  conceivable; if not, listener takeover + verify->copy race is
  realistic.

## P2 offline: keymaster/lksecapp have no write primitive

- keymaster 0x10c EXPORT: size is validated only against cmd_len; there
  is no size>=0x120 check. The handler copies 0x120 bytes into a
  0x1000-capacity ctx (bounded) and feeds `size-0x120` (underflowed to
  ~4 GiB) to an HMAC update. The attacker length is a READ length only;
  destinations are capped. Same pattern in 0x109, 0x10d (gated),
  0x10f, 0x10001-5 (SOTER fails earlier). Effect: -33 or TA death,
  no write.
- 0x108/0x10f/0x111/0x112 use a 12-byte tag/value format with
  thorough overflow/bounds checks; blob lengths only reach bounded
  copies (capacity arguments, `cap-offset` after subs).
- lksecapp cmd 0/3: pre-dispatch qsee_fuse_read(1) returns -9 on this
  retail unit (LK end milestone), before dispatch. Without the gate,
  len has no upper clamp/alignment, but the stor transfer is a fixed
  8 sectors (4 KiB) at sector 0 to lk%d; len only affects shared-buffer
  register/prepare (likely -4/-5 or DoS). No arbitrary/oversized write.
- Concrete layouts recorded by the agent for later DoS confirmation
  only: 0x109 size=1 (pass-27, h109_on) and 0x10c size=1 (h10c_on).
- Consequence: P2 is not a code-exec path. P1 (keystore double-fetch,
  pending boot-flag analysis) and P4 (TA trust policy / SecTools test
  chain) remain.

## P1 closed: vold consumes the SSD load one-shot at every unlock

- Correction: CREATE_KEY is 0xC0249711 (struct 0x24), UPDATE
  0xC0449718, WIPE 0xC0089712; the kernel dispatch is by these macros.
- Boot is FDE + ICE (fstab forceencrypt on metadata; CONFIG ICE on;
  sdcc1_ice/sdhc_1 enabled). vold in post-fs-data calls
  set_hw_device_encryption_key (libcryptfs_hw) for the "aes-xts" key,
  which waits for sys.listeners.registered and issues 0xC0249711
  (QSEOS_GENERATE_KEY 0x11) -> SMC 0x32000501 -> 0x865a156c ->
  0x865a0f08. This happens on every unlock, before zygote/framework
  and before any GhostLock root window.
- Flag writers are only inside 0x865a0f08: 0x8659ddd4 sets +0x18=1;
  0x8659ddec clears it only on failure (and a separate SSD context on
  SSD failure). No unload/teardown clears 0x866176b0; the context is
  zero in the image and starts 0 each cold boot.
- Therefore a normal boot sets the flag permanently; a post-boot
  CREATE_KEY/keystore op is a no-op and the listener-takeover race is
  dead. A pre-unlock window would require compromising init/keymaster
  HAL/qseecomd/vold before the first key op; not reachable with the
  current post-boot KGSL/GhostLock primitives.
- Optional dynamic confirmation (when booted): issue CREATE_KEY from
  root and check that qseecomd's 0x3000 listener gets no 0x202. Static
  evidence already makes this expected.
- Remaining offline lead: P4 (TA trust anchor / SecTools test chain).

## P4 offline: TA trust anchor looks permissive (inferred)

- apps_root_cert_index/msa_root_cert_index come from config
  (0x8658e400); 0x86592480 rejects >=0x10, applies a nibble transform
  and cross-checks QFPROM 0xA0140/0xA0148 via service-5 op 6. Index 0
  skips the fuse check (cbz at 0x8659252c / 0x865925b0) and is device
  policy, not image-selectable.
- RoT policy parser 0x86570768 reads use_root_of_trust_only,
  sec_app_roots_of_trust, root_of_trust; the devcfg image does not
  contain these keys, so they default on this unit.
- Two baked-in RSA-2048 keys at 0x86601528/0x86601628 (trusted-CA check
  0x8659862c -> RSA VerifySignature 0x8659c2d8). None of the 27
  embedded certs verifies against them, and the hardcoded digests at
  0x865f7665/0x865f7685 do not match any shipped cert either.
- Every shipped TA/TZ image carries its own self-signed root and loads
  on this retail unit. Together with the absent RoT policy keys this
  suggests the effective anchor is the image-embedded self-signed root
  (index 0 / permissive), so a fresh self-signed RSA-2048 chain with
  the required OU fields might be accepted. INFERRED, not executed.
- DEBUG=2 is parsed with no range check and no auth comparison was
  found; the 0x8659e934 gate reads QFPROM 0x0A000B00C bits, not DEBUG.
- 0x8659d8a0 is a name-keyed HMAC record verifier (Keystore Entry
  Encryption Key / Key Entry Auth Key), bounds are sound; the RSA
  PKCS#1 verifier is 0x8659c2d8. No memory-safety bypass found there.
- The 0x865a0f08 verify->copy double fetch is reconfirmed (verify at
  0x865a1110/0x865a11bc, memcpy at 0x8659de04 from the same NS
  buffer), but P1 shows its one-shot is consumed by vold at boot.
- Next (if pursued): pin the verification policy for TA images loaded
  from partitions (not only the dynamic loader), the exact image auth
  block/OUs, and a benign self-signed TA proof plan with a stock-image
  recovery path. No device actions yet.

## P4 cross-check (Gemini conceptual model) - permissive inference NOT established

- Conceptual QSEE design: apps_root_cert_index 0 is the primary/root
  slot (MRC/devcfg), not a "disabled" sentinel. The image-embedded
  X.509 chain is untrusted input and must resolve to a QFPROM/MRC/
  devcfg anchor. use_root_of_trust_only=1 forces the fused root;
  =0 allows devcfg sec_app_roots_of_trust. DEBUG=2 is production-valid
  (disable debug override), not a test marker; test chains fail on the
  root anchor, not on DEBUG.
- Therefore "the shipped TAs have distinct self-signed roots and load"
  does not by itself prove a permissive policy: index 0 may still be
  anchored by the default/fused root or by an allowlist (the baked-in
  keys/digests/MRC). The devcfg image lacks the RoT policy keys, but
  the default values of the parser remain unknown.
- P4 is downgraded from "likely permissive" to UNRESOLVED. Follow-up
  static work running: parser defaults, whether the index-0 skip is
  only the QFPROM index cross-check vs the root check, re-extraction
  of keymaster/lksecapp/TZ roots and any common root/allowlist/MRC,
  and the real TA-image verifier path for partition-loaded TAs.
- A decisive empirical test (self-signed benign TA) needs a persistent
  TA-partition write and explicit owner approval; recovery via the
  stock autoloader exists.

## P4 resolved: strict fused TA anchor; no self-signed TA path

- apps_root_cert_index/msa_root_cert_index default to 0 when absent
  from devcfg; 0x86592480 is only a config-index vs QFPROM-index
  consistency check. idx 0 skips that cross-check
  (0x8659252c/0x865925b0), not root verification.
- The anchor is selected by get_oem_pk_hash 0x865d4178: if the
  per-index fuse flag is set, it reads the fused 0x20-byte hash from
  QFPROM 0xA41E0..0xA41FF; otherwise a built-in default hash table
  (0x865f7699). The fused value equals SHA-256 of the BlackBerry
  production "BB Root CA (secure)" DER:
  6ee34c87a44d9a912b05744f511049540123b086ab6937d734b5bef70a5fc663.
- Runtime keymaster is the aboot-embedded image; its root DER hash is
  byte-identical to the fused value. The p13/p14 test-chain images have
  distinct roots and are not the runtime-verified images. DEBUG=2 is
  present in the production BlackBerry chain, so it is production-valid
  and not a test bypass. use_root_of_trust_only and
  sec_app_roots_of_trust are absent from devcfg but do not disable the
  fused-hash path.
- A self-signed custom TA is rejected by the anchored verifier. The
  APP_START handler 0x86581694 -> 0x8658f140 is the partition/dynamic
  image parser; the auth-entry/OU parser 0x865d2ca8 calls
  get_oem_pk_hash at 0x865d3078 and compares cert/segment hashes.
- The only signing-independent avenue is the 0x865a0f08 verify->copy
  double fetch, but P1 showed its one-shot is consumed by vold at
  boot; no pre-unlock primitive exists.

### Offline conclusion (2026-12-03)
With the available primitives on this production-fused ABT975 unit:
- P3 RTAS: no signing oracle; forging needs the vendor private key.
- P2 keymaster/lksecapp: no write primitive (read-only OOB, fuse-gated).
- P1 keystore double-fetch: boot-consumed one-shot, not reachable
  post-boot.
- P4 TA trust: strict fused BlackBerry root; no self-signed TA.
No reachable path to bootloader unlock or a persistent boot-verification
bypass was found. Root remains per-boot (KGSL/GhostLock). Remaining
theoretical avenues: a genuine TEE code-exec bug in a parsed surface not
yet fuzzed, a pre-unlock/early-boot compromise, or vendor-signed
artifacts (RTAS response / EDL Firehose) that are not available.
- 2026-12-03 (TA campaign close): fpctzapp is robust on every reachable
  input: 22 real frames matched/identified, 120 seeded mutations with
  inject+identify/qualify all rc/st=0, no TA crash or alert. Static:
  unwrap (0x5f94) checks size+0x34<=len and AEAD tag before the DB parse.
- 2026-12-03 (meta recheck): cmd_flash_meta_img writes only device+0x60
  and +0xa0 (64-B strlcpy of "-"+image+8); device+0xe0 bootmode stays 1.
  The confirmed H10 0x203 write cannot set FACTORY_MODE. RPMB 2012 still
  needs an LK memory-write primitive (or TEE code exec).
- Next: static hunt for an LK write primitive in the type-1-reachable
  parsers (sparse chunk math, download->flash state, erase ranges) and
  the USB control path; then a fastboot sparse fuzz campaign on `cache`
  (fastboot CLI present; type-1 works without the password per H10).
- 2026-12-03 (bootmode gate audit, exact): command permission lookup
  (0x8f63a2e4) is an exact match: strncmp over the table name's length
  AND strlen(cmd)==strlen(name); the caller (0x8f631850) only dispatches
  when 0x8f63a800 returns 1, so non-whitelisted = -1 is denied. The
  suffix/prefix trick (dispatcher is prefix-based) is dead.
- Callers of set_bootmode 0x8f64d960: product handler 0x8f635700 passes
  (1,0) [type 1, callable, writes PRODUCT_MODE], factory handler
  0x8f63579c passes (0,0) [type 6 -> RTAS perm 0x1004, denied], and the
  boot path 0x8f630d08 passes (1,1) [direct write path]. No reachable
  path passes mode 0. FACTORY_MODE still needs LK/TEE code exec.
- Latent C2 stack overflow: auth_rtas_init 0x8f63ac14 has exactly one
  caller (0x8f63a3ec) with a fixed string; not reachable.
- 2026-12-04 (device-info writers): all 7 callers of write_device_info
  (0x8f62d934) pass the global struct 0x8f798bdc: the charger-screen /
  off-mode / display-panel / version / meta-image / recovery-reset
  paths. They only set +0x10/+0x14/+0x1c/+0x20/+0x60/+0xa0; device+0xe0
  (bootmode) is never written and stays the template value 1. There is
  no local/uninitialised buffer variant, so no logic path writes
  FACTORY_MODE (0). FACTORY_MODE still requires RTAS perm 0x1004 or an
  LK/TEE code-exec primitive.
- 2026-12-04 (template bytes): dumped device template at 0x8f798bdc from
  the image: magic "ANDROID-BOOT!", +0x10=1, +0x14=0, +0x18=0, +0x1c=1,
  +0x60/+0xa0 strings empty, +0xe0=1. This confirms +0xe0=PRODUCT/bootmode
  in the shipped record; a write primitive that sets +0xe0=0 and calls
  write_device_info would commit FACTORY_MODE to RPMB record 2012.
- 2026-12-04 (erase audit): cmd_erase 0x8f62ef08 dispatches by storage
  type to 0x8f62eae8 (emmc/check path) and 0x8f62eba4 (command-path).
  The latter calls authboot_check_partition_permission(0x8f63a6a0) with
  the host name (non-phy allowed), handles debug_token:* tokens
  (ddt.tkn/force_fastboot.tkn/all_debug_tokens) and does a 0x4000-byte
  read-modify-write of the tail sector with correct 64-bit subs/sbc
  arithmetic. No new arithmetic/state bug found in this pass.
