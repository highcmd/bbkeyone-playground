# Morning report — overnight LK session (2026-12-02 → 03)

Device: own KEYone ABT975. Left **booted to Android, healthy**
(`sys.boot_completed=1`, `ro.boot.flash.locked=1`, SELinux Enforcing).
No root shell after the reboot; re-run `tools/restart_night.sh` when needed.
Repo: branch `bide-auth-replay`, all work committed.

## What was decided/closed
1. **C1 wrap to LK: NO-GO (structural).** The DMA stream is monotonic from
   `0xA0100000`; after the 32-bit wrap it hits PS_HOLD (`0x601d4`, ~6 MB
   in) and its own DWC registers (`0x700c100`) before LK at `0x8f600000`.
   Zeroing them stops the SoC or the USB DMA. Verified C1 itself is real:
   `download:1` + one 512-byte packet wedges the fastboot loop; the DMA
   sustained 1.6 GB of RAM writes; a USBDEVFS_RESET (`tools/usbreset_0fca.sh`)
   recovers LK without a power cycle. The 4 GB stream was NOT fired.
2. **AuthBoot host socket discovered and fully replayed** (pre-auth):
   - transport: fastboot **interface 1, EP2 OUT=0x02 / IN=0x82**, 512-B packets;
   - host request 28 B: cookie `0xbba78701`, type `0x2000`, version
     `0x00010003`, `"Linux"`;
   - device reply 548 B: type `0x2001` + TLV with BSN, primary/backup
     bootchain (`ABT975`/`AAK171`), processor ID, product `bbb100`,
     device name, `Device Insecure: false`;
   - `tools/fb_raw.py --iface 1 --ep-out 0x02 --ep-in 0x82 --raw-hex ...`
     reproduces it.
3. **Transport mapped:** thread `bbauthtoold` `0x8f63b4e0` pops from the
   16-slot ring `0x8f7cb8bc` (head `0x8f7cb8c0`), validates the cookie and
   dispatches on `[msg+4]`: `0x1014`→0x8f63b6ac, `0x2000`→0x8f63b72c,
   `0x2003`→0x8f63b6c0, `0x2005`→0x8f63cbc0. Send slot `0x8f7cbd48`
   (`0x8f63af5c` via wrapper `0x8f63c310`): rejects len<=7, malloc+copy,
   queue via `0x8f63ba40`. The USB EP2 receive producer is still unidentified.
4. **0x2005 password-response handler: length/copy overflow candidate.**
   `0x8f63cbc0`: requires type `0x2005`, `[msg+8]==0`; computes
   `r7 = u16[msg+0xc] + u16[msg+0xe] + 4`; the only check is `r7 <= 512`;
   then copies `0x8f65c4f4(slot+0x24, msg+0xc, r7)` into a slot of stride
   112 B (`state + idx*112 + 88`, idx=`[state+0x758]`) — only 76 B of
   space after +0x24, so up to a 436-byte overflow into the state struct /
   adjacent slots IF `[state+0x54]!=0` and the slot word == 1. Alternate
   path copies the same `r7` to a heap buffer `[0x8f7cbd50]` via
   `0x8f65c750` when `[state+0x75c]!=0`. Gate reachability unproven on this
   no-device-password unit.

## Update 2026-12-03 (after the first morning check)

0x2005 reachability probed: the challenge flow is triggered by a host
**0x1012** message (payload at +8 = slot name). The path sets
`state+0x54=1`, creates a 112-byte slot, derives challenge data and sends
a 0x2004 challenge; a 0x1010 message is the EVENT.PASSWORD event. Live
attempts (0x1010, 0x1012 with "test"/zeros, then oversized 0x2005) got
no challenge response — the `state[0]`/event gate was not satisfied — and
LK stayed healthy (`getvar` OK). Next: find the `state[0]` setter or
capture the full pcauthtool 0x1010/0x1012 exchange, then resend 0x2005.

## Next steps (in order)
1. **0x2005 reachability.** Find the writers of `state+0x54`, `state+0x75c`
   and the slot word (auth_password `0x8f63aae8` flow). Try a benign type-1
   fastboot command (`oem enable-usb-reset`) to start the password flow,
   then send a crafted 0x2005 with `r7` near 512 on interface 1 and watch
   for an LK crash/reboot. Recovery: USB reset or `fastboot reboot`.
   If reachable, this is a host-controlled LK state/heap overflow below the
   wrap — the first real write primitive.
2. Identify the EP2 receive producer / read length/buffer (C1-on-socket is
   still open; 1–2 KB host transfers did not trigger it).
3. Fuzz the other type handlers (0x1014, 0x2003) and the 0x2000 reply
   builder for further copies.
4. With a write primitive: target boot verification
   (`verify_hlos_image` 0x8f653874) or the AuthBoot check for a one-boot
   modified kernel; persistence is still gated by the fused production
   anchor (see keyone-unlock-blocked).

## Safety notes
- Do NOT fire the 4 GB wrap (structurally futile, hardware risk).
- 0x1003/0x1004 gatekeeper deletions and BIDE keygen were avoided.
- LK work is volatile RAM; eMMC/fuses untouched. A wedge recovers via
  `tools/usbreset_0fca.sh` or a power cycle.
- Proof artifacts / logs: `lk/PROGRESS.md` (full state), `lk/out/`
  (disassembly, gitignored).
