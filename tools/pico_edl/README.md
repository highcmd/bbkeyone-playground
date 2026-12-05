# Pico EDL trigger for the KEYone (BBB100)

Goal: enter Qualcomm EDL (9008) deterministically so `qdl` + the official
ABT975 firehose programmer can read/write the boot LUN (HWI at physical
partition 1 sector 8151) and set `bbss_insecure=true`.

Why a Pico: the XBL `USB D+ check` samples the D+ line in a ~60 ms window
(~1.45-1.56 s after XBL start, see `blog4.img`), and the Sahara USB stack
initialises immediately after; a manual short cannot reliably cover the
sample and then release before the dload USB init.

## Wiring (variant A, with a transistor for VBUS)

- GP2 (open-drain, output-low) -> phone-side USB D+ (green wire).
  Output LOW = D+ grounded (EDL signature); input/Hi-Z = released.
- GP3 -> 1 kOhm -> NPN base (2N2222/BC547) or N-MOSFET gate (2N7002/BSS138):
  - PC VBUS (red) -> collector/drain;
  - emitter/source -> GND;
  - collector/drain -> phone USB VBUS.
- D- (white) and GND (black) pass straight through.
- Pico powered/controlled from its own USB port on the PC.

Variant B (no transistor): only GP2/D+ is wired; the user powers the phone
with the POWER key and presses a Pico trigger at the same moment; the sweep
tunes the delay. Timing jitter is larger.

## Timing model (from the ABT975 XBL boot log)

```
489504: cable_dload_check, Start
1090047: cable_dload_check, End
...
1465909: USB D+ check, Start
1467782: usb:: sdp
1531215: usb:force_eDL
1531225: USB D+ check, End
```

The D+ check happens ~1.46-1.56 s into the XBL log; force_eDL is selected
when the PMIC reports a host port (sdp) while the direct D+ line is hard
low. The release must happen right after the decision and before the Sahara
USB init.

## Host sweep

```
pip install pyserial
python3 tools/pico_edl/host_sweep.py /dev/ttyACM0 --pre=1200:2600:100 --hold=200:500:100
```

For each attempt power the phone OFF (long POWER press expected), then press
Enter; the script runs `edl.run(pre,hold)` on the Pico and watches lsusb for
`05c6:9008`. Once found, `qdl` can be run with the ABT975 programmer and
`tools/edl_recovery/read_backupbc_hwi.xml`.


## Variant E (Pico only, no transistor, no VBUS switching)

GP2 -> phone-side D+ (and GND common); nothing else. `edl.run_sniff()` holds
GP2 as a high-Z input until the phone's PHY pulls D+ high at the XBL check,
then drives D+ low for `hold_ms` and releases. This anchors the short to the
phone's own boot event, removing all manual timing.

Host-side trigger (REPL over /dev/ttyACM0):

```
import edl; print(edl.run_sniff(50,0))
```

Power the phone on while the call is running. Tune `hold_ms` (20-120) and
`rise_delay_ms` (0-20) by sweep until `05c6:9008` appears.

## Variant F (Pico-only, auto, no host control)

Copy `main.py` to the Pico as `/main.py`. Wiring: GP2 tapped onto the
phone-side D+ node (PC-side D+ still connected), GND common. The Pico watches
D+ until the phone raises it (PHY attach during boot), shorts it for 50 ms,
releases, and repeats. Power the phone on with the Pico running; if the first
D+ high happens at the XBL check, the EDL signature is presented exactly then.

## Update 2026-12-05: SDP latch comes first; current tap is electrically dead

The `blog` ring (dumped from a live root window) shows the recent boots
with the short applied before power-on have **no** `usb::` line at all in
`USB D+ check` - the BC1.2 SDP classification was suppressed. When SDP is
seen the log reads `USB D+ check, Start` -> `usb:: sdp` (+1.9 ms) ->
`usb:force_eDL` (+65 ms). So the short must start AFTER the SDP latch but
still be low at the +65 ms decision: `main.py` now delays
`RISE_DELAY_MS = 8` ms after the D+ rise and holds `HOLD_MS = 150` ms.

Electrical check: a 2 s GP2-driven low on the old tap did NOT drop the
phone off USB while a manual short on the exposed green/black wires did,
so GP2 must be re-tapped onto exactly the point the owner shorts by hand.
