# Minimal Pico-only EDL trigger (copy as main.py on the Pico).
# Wiring: GP2 <-> phone-side USB D+ (tap the green wire of the cut cable,
#         keep the PC-side D+ connected to the same node), GND common.
# Behaviour: waits (Hi-Z) for the phone's USB PHY to raise D+ at boot, then
# hard-shorts D+ to GND for HOLD_MS and releases, anchoring the EDL short to
# the phone's own boot event.
import machine, time

DP = 2
# Blog timing: D+ rise at ~1.468 s, force_eDL decision at ~1.531 s (~63 ms
# later, observed high phase up to ~130 ms). The short must still be
# asserted at the decision instant, so hold well past the whole window.
HOLD_MS = 300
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
        machine.Pin(DP, machine.Pin.OUT, value=0)  # short
        time.sleep_ms(HOLD_MS)
        machine.Pin(DP, machine.Pin.IN)            # release
        time.sleep_ms(RETRY_MS)
    else:
        machine.Pin(DP, machine.Pin.IN)
