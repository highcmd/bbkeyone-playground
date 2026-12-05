# MicroPython EDL trigger for KEYone (BBB100) - runs on Raspberry Pi Pico.
# Wiring (variant A, recommended):
#   GP3 -> 1k -> NPN base (2N2222/BC547) or N-MOSFET gate (2N7002/BSS138):
#          PC VBUS (red) -> collector/drain; emitter/source -> GND;
#          collector/drain -> phone VBUS
#   GP2 -> phone-side D+ (green)   (OUT low = short to GND, IN = release)
#   GND common. D- (white) straight through. Pico powered from the PC USB.
import machine, time

VBUS = machine.Pin(3, machine.Pin.OUT, value=0)
DP_PIN = 2

def dp_release():
    machine.Pin(DP_PIN, machine.Pin.IN)        # high-Z: D+ free

def dp_short():
    machine.Pin(DP_PIN, machine.Pin.OUT, value=0)  # hard-low: EDL signature

def run(pre_ms=1300, hold_ms=300, vbus_off_ms=600):
    """Power-cycle the phone via VBUS, then present the D+ ground signature.

    pre_ms  : delay from VBUS-on (phone powers up) to the D+ short
    hold_ms : how long D+ stays grounded (must cover the XBL D+ check ~60 ms
              window; the release must precede the Sahara USB init)
    """
    VBUS.value(0); dp_release(); time.sleep_ms(vbus_off_ms)
    VBUS.value(1)                                 # charger-boot power-on
    time.sleep_ms(pre_ms)
    dp_short()
    time.sleep_ms(hold_ms)
    dp_release()
    # leave VBUS on: Sahara enumerates on the host
    return True

def off():
    VBUS.value(0); dp_release()


def run_sniff(hold_ms=50, rise_delay_ms=0, timeout_s=60):
    """Pico-only mode (no VBUS switching, no transistor).

    GP2 sits on the phone-side D+ line as an input. The Pico waits for the
    phone's USB PHY to pull D+ high (the XBL D+ check), then drives D+ hard
    low for hold_ms and releases (Hi-Z) so the Sahara USB stack can
    enumerate. Power the phone on manually while this runs.
    """
    pin = machine.Pin(DP_PIN, machine.Pin.IN)
    t0 = time.ticks_ms()
    while pin.value() == 0:
        if time.ticks_diff(time.ticks_ms(), t0) > timeout_s * 1000:
            return False
        time.sleep_ms(1)
    if rise_delay_ms:
        time.sleep_ms(rise_delay_ms)
    machine.Pin(DP_PIN, machine.Pin.OUT, value=0)
    time.sleep_ms(hold_ms)
    machine.Pin(DP_PIN, machine.Pin.IN)
    return True
