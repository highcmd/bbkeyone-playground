# Minimal Pico-only EDL trigger (copy as main.py on the Pico).
# Wiring: GP2 <-> the SAME phone-side D+ point the owner shorts by hand
#         (the earlier tap on the "green" wire had no electrical effect on
#         the phone - a 2 s GP2 short did not drop the USB device), GND
#         common, PC-side D+ still connected.
# Behaviour: waits (Hi-Z) for the phone's USB PHY to raise D+ at boot, lets
# the BC1.2 SDP classification latch (~2 ms), then hard-shorts D+ to GND
# through the ~65 ms force_eDL decision and releases.
#
# blog evidence (2026-12-05): a D+ short present before power-on prevents the
# `usb:: sdp` classification and NO dload path is taken; with sdp latched the
# XBL logs `usb:force_eDL` 65 ms after the check start. Hence RISE_DELAY_MS
# must be > the sdp sample (~2 ms) and HOLD_MS must cover the decision.
import machine, time

DP = 2
RISE_DELAY_MS = 8    # let "usb:: sdp" latch before grounding the line
HOLD_MS = 150  # relay close ~5-10 ms still lands before the +65 ms decision        # cover the +65 ms force_eDL decision with margin
RETRY_MS = 700

def wait_high(timeout_ms=90000):
    pin = machine.Pin(DP, machine.Pin.IN)
    t0 = time.ticks_ms()
    while pin.value() == 0:
        if time.ticks_diff(time.ticks_ms(), t0) > timeout_ms:
            return False
        time.sleep_ms(1)
    return True

while True:
    if wait_high():
        time.sleep_ms(RISE_DELAY_MS)
        machine.Pin(DP, machine.Pin.OUT, value=1)  # relay ON (active-high) -> D+ shorted
        time.sleep_ms(HOLD_MS)
        machine.Pin(DP, machine.Pin.IN)            # relay off
        time.sleep_ms(RETRY_MS)
    else:
        machine.Pin(DP, machine.Pin.IN)
