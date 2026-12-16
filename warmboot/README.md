# KEYone warm-boot toolkit — LineageOS 15.1 from microSD

This directory contains the scripts and small device-side files needed to build
and start the warm-booted LineageOS 15.1 port on a **BlackBerry KEYone
BBB100-2 (ABT975)** from a running stock Android 8.1 system.

The bootloader stays locked and eMMC is not written. The chain is:

1. `tools/kgsl-a64-rootscan.c` (CVE-2021-1905) obtains a transient `uid=0`
   root shell in stock Android and patches `mod_verify_sig` in RAM.
2. `warmboot/run.sh` pushes a patched kernel `Image`, custom `initrd.gz`, DTB
   and the signed `st3.ko` loader, zeros the pstore marker pages and jumps.
3. `st3.ko` copies the new kernel/DTB/initramfs to fixed addresses and branches
   into it with the MMU off (warm jump; TZ kept its state from stock).
4. The new kernel boots with `rdinit=/init.wrapper`. The wrapper mounts the
   microSD card, attaches `system.raw.img`, `vendor.raw.img`, `data.img` as
   `/dev/loop0..2`, bind-mounts `.../firmware` on `/firmware`, and execs the
   LineageOS `/init`.

> **Target specificity:** the KGSL physical-memory offsets, `task_struct`
> offsets, kernel module ABI and `tools/kgsl-a64-rootscan.c` scan ranges are
> specific to this ABT975 stock 8.1 kernel (`3.18.71-perf`). Only use this on
> your own compatible device. Wrong physical memory access can hard-hang the
> phone (physical power-cycle required).

## Overview (for a team walkthrough)

This section is a plain-language summary of what this research project
demonstrates. The detail needed to reproduce it is in the sections below.

**What it shows.** A fully patched, locked BlackBerry KEYone (BBB100-2 /
ABT975, stock Android 8.1, kernel `3.18.71-perf`) can be made to boot an
unsigned, custom operating system (LineageOS 15.1) entirely from RAM, without
unlocking the bootloader and without writing a single byte to internal flash
(eMMC). In other words, the device's verified-boot chain protects the *cold*
boot path, but the research found a way to swap the running kernel *after* boot.

**Why it matters.** Verified boot is designed to guarantee that only
BlackBerry-signed software runs. This chain does not break the signature on the
boot image; instead it reaches a running, trusted system and then replaces the
kernel in memory. The takeaway for the team: on this platform, a userspace
memory-corruption bug in a third-party driver is sufficient to defeat kernel
module signing and run arbitrary code with full kernel privileges at runtime.

**The chain, step by step.**

1. **Entry — a known Qualcomm GPU bug (CVE-2021-1905).** The Adreno/KGSL
   graphics driver has a use-after-free that is reachable from an ordinary
   (unprivileged) app. `tools/kgsl-a64-rootscan.c` exploits it to read and write
   kernel physical memory and promote itself to `uid=0` (root) transiently.
2. **Disable module signing in RAM.** With that access it flips the kernel's
   `mod_verify_sig` gate in memory, so the kernel will now accept unsigned
   modules. No flash is modified; the change lives only in the running kernel.
3. **Load a loader module and jump.** A custom kernel module (`st3.ko`) is
   inserted. It copies a patched kernel, initramfs and device tree to fixed RAM
   addresses and branches into the new kernel with the MMU off — a "warm jump."
   TrustZone and the modem keep the state they already had from the stock boot.
4. **Boot LineageOS from a microSD card.** The new kernel mounts LineageOS
   system/vendor/data images from an SD card as loop devices and starts the
   Lineage init. The phone is now running LineageOS 15.1.

**Scope and safety constraints (important context for the discussion).**

- **Non-persistent.** Nothing is written to eMMC and the bootloader stays
  locked. A power-cycle, or the built-in timeout (`haret-ctl`, currently 60
  minutes), returns the device to untouched stock Android.
- **Requires local access.** The entry point is an installed app plus USB
  debugging on an already-booted, unlocked device — this is a local
  code-execution / privilege-escalation chain, not a remote attack.
- **Device- and build-specific.** The offsets are hand-derived for this exact
  firmware; other KEYone builds would need the work redone.
- **Root cause is a patched-upstream CVE.** CVE-2021-1905 has a public Qualcomm
  fix; a device on a kernel that carries that patch is not vulnerable to this
  entry point.

## Directory contents

```
warmboot/
  build.sh              build kernel Image, initrd.gz, DTB and rootscan
  build-images.sh       optional: build system.raw.img/vendor.raw.img with Lineage
  patch-vendor.sh       apply the required binary patches to vendor blobs/images
  prepare-sd.sh         populate a mounted SD card with images/scripts/persist
  root-window.sh        wait for stock boot + obtain KGSL root shell on :4444
  run.sh                push artifacts + robust preamble + JUMP (st3)
  pull-logs.sh          pull SD logs back after the phone returns to stock
  env.sh                shared path overrides
  files/ramdisk/        LineageOS init.rc/init.qcom.rc/fstab overrides
  files/dts/            warmboot.dts (stock-derived DTB source; initrd-end patched at build)
  files/sd/             helper scripts, stop lists, WCNSS persist files
  prebuilt/             signed st3/prd/prw.ko, prebuilt rootscan and helpers
  prebuilt/ramdisk/     init.wrapper, haret_ctl, haret_input binaries
  src/                  sources for the prebuilt helpers/modules
  patches/              kernel-warmboot.patch (from kernel baseline 346d6e70)
  out/                  build output (git-ignored)
```

## Prerequisites

- Linux host with `bash`, `python3`, `git`, `adb`, `cpio`, `gzip`.
- A prepared LineageOS 15.1 workspace in `lineage/` (the repository's
  `lineage/NOTES-15.1.md` describes how it was set up):
  - `lineage/src/kernel/blackberry/msm8953` — kernel source tree. The
    `build.sh` script applies `patches/kernel-warmboot.patch` automatically when
    the tree is at baseline and clean; if you already have the patched tree it
    detects that and skips it.
  - `lineage/out/src/target/product/bbb100/ramdisk.img` (or `root/`) — base
    ramdisk; alternatively `lineage/artifacts/boot.img`, or set
    `RAMDISK_BASE=/path/to/ramdisk.img`.
  - Stock ABT975 `/vendor` dump imported by
    `lineage/scripts/gen-vendor-15.1.py` if you rebuild vendor images.
- A microSD card formatted exFAT (or FAT32) with space for
  `system.raw.img` (3 GiB), `vendor.raw.img` (1 GiB), `data.img` (4 GiB) and
  logs. It must be mounted on the host for `prepare-sd.sh`.
- Phone running stock Android 8.1 (`sys.boot_completed=1`) with USB debugging
  authorized; `adb devices` shows `device`, not `fastboot`/`offline`.
- Optional: Android NDK r21e in `tools/ndk/android-ndk-r21e` (or
  `ANDROID_NDK_HOME`/`NDK_BIN`) to rebuild `kgsl-a64-rootscan`; without it the
  script uses the checked-in prebuilt binary.
- Optional: `lineage/scripts/fix-host.sh` if building the kernel/Lineage on a
  modern glibc host (this is the same host fixup used by
  `lineage/scripts/build.sh`).

## Quick start

### 1. Build kernel, ramdisk, DTB and tools

```bash
./warmboot/build.sh
```

Outputs in `warmboot/out/`:

- `Image` — uncompressed kernel (`lineage/out/kernel-15.1/arch/arm64/boot/Image`)
- `initrd.gz` — Lineage ramdisk + `init.wrapper` + warm-boot `init.rc` overlay
- `t2.dtb` — DTB with `linux,initrd-end = 0x43080000 + sizeof(initrd.gz)`
- `kgsl-a64-rootscan` — stock-Android root window binary
- `st3.ko`, `prd.ko`, `prw.ko` — signed modules for the stock kernel

Useful options: `--skip-kernel` (reuse an existing `Image`),
`--skip-ramdisk`, `--skip-dtb`, `--skip-tools`, `--kernel-log NAME`,
`--clean`. Environment overrides: `LINEAGE_DIR`, `KERNEL_SRC`, `KERNEL_IMAGE`,
`WB_OUT`, `RAMDISK_BASE`, `NDK_BIN`, `ANDROID_NDK_HOME`.

If you need to rebuild LineageOS `system.raw.img` / `vendor.raw.img` from the
Lineage source tree (and stock vendor dump), run:

```bash
./warmboot/build-images.sh          # runs patch-vendor.sh + lineage/scripts/build.sh
```

This patches the vendor source blobs before building and writes
`warmboot/out/system.raw.img` and `vendor.raw.img`. If you already have working
images (for example `lineage/artifacts/system.raw.img` / `vendor.raw.img`), you
can skip this step; `prepare-sd.sh` finds them automatically.

### 2. Prepare the microSD card

Insert the card into the host. **Back up any existing `data.img` if you care
about the Android user data** — the script keeps an existing `data.img` unless
you pass `--force-data`.

```bash
./warmboot/prepare-sd.sh /media/$USER/SDCARD
```

This creates `/media/$USER/SDCARD/haret-lineage/` containing:

- `system.raw.img`, `vendor.raw.img` (patched at known offsets if needed),
  `data.img` (created as fresh 4 GiB ext4 unless already present)
- `persist/WCNSS_qcom_wlan_nv.bin`, `WCNSS_wlan_dictionary.dat`,
  `WCNSS_wlan_country_info.dat`
- `firmware/image/` (best-effort copy of `/firmware/image`; bind-mounted at
  `/firmware`; warm boot reuses stock TZ state, so this is mostly for apps that
  look up files there)
- helper scripts and stop lists (`diag.sh`, `syncd.sh`, `kmsgd.sh`,
  `wifiload.sh`, `wifiboot.sh`, `ctlstop.txt`, `stoplist.txt`)

Options: `--images-dir DIR`, `--data-size 4G`, `--force-data`, `--force`.
Afterwards unmount the card cleanly (`sync; umount ...`) and insert it into
the KEYone.

### 3. Jump from stock Android to LineageOS

With the phone booted into stock Android (unlocked screen, USB debugging
authorized, `adb devices` → `device`):

```bash
./warmboot/run.sh
```

`run.sh`:

1. waits for stock `sys.boot_completed=1` and runs `root-window.sh` (45 s settle
   by default, then launches `kgsl-a64-rootscan`; waits for `uid=0` on
   `127.0.0.1:4444`);
2. pushes `Image`, `initrd.gz`, `t2.dtb`, `st3.ko`, `prd.ko`, `prw.ko`;
3. zeros the pstore marker page (`0x9FF00000`, 4096 B) and trampoline markers
   (`0xA00F0000`, 688 B), drops caches and offlines secondary CPUs;
4. prints a 20×30 `@` wall, then `insmod st3.ko dry=0`.

The phone leaves stock Android and boots LineageOS. The first boot to the
launcher takes roughly 40–60 s. The initramfs runs `haret-ctl 3600`, so the
session automatically reboots to stock after 60 minutes; you can also
power-cycle the phone at any time. (The older `init.wrapper` had a separate
600 s watchdog; it has been removed.) Adjust the timeout in
`warmboot/files/ramdisk/init.rc` (`service haret-ctl /haret_ctl 3600`) and
rebuild the ramdisk if you want a different safety limit.

### 4. Logs and recovery

After the phone is back in stock Android:

```bash
./warmboot/pull-logs.sh
```

This copies `/storage/*/haret-lineage/{logcat.txt,kmsg.txt,input.log,...}` to
`warmboot/out/logs/<timestamp>/`. Logs are also captured on the SD card during
each Lineage session.

If a jump fails early and the phone resets to stock, wait for stock Android to
finish booting and rerun `./warmboot/run.sh` (early `a506_zap` PIL loading is
occasionally flaky on warm jumps). If the phone is stuck in fastboot, run
`fastboot reboot`. If it is in LineageOS and USB disappears, that is expected:
LineageOS in this build has no USB gadget; use the 30-minute timeout or a
physical power-cycle. If the host adb shows `offline` while Lineage is
running, **do not** spam `adb reconnect` — wait for the automatic reboot.

## What the kernel patch contains

`patches/kernel-warmboot.patch` contains the warm-boot and hardware fixes on
top of the ABY299 3.18.71 baseline:

- `arch/arm64/kernel/head.S`, `process.c`, `fault.c` — warm-jump entry, marker
  handling, fault diagnostics.
- `init/haret_mark.c`, `kernel/reboot.c`, `drivers/power/reset/msm-poweroff.c`
  — persistent markers, WDT disable/pet logic, reboot diagnostics.
- `mm/page_alloc.c`, `mm/cma.c`, `include/linux/highmem.h` — prevent the page
  allocator from handing out TZ-protected MIGRATE_CMA pages after a warm jump
  while keeping explicit `cma_alloc()` (qseecom/gpu/default CMA) working.
- `drivers/misc/qseecom.c`, `drivers/soc/qcom/scm.c`, `scm-xpu.c`,
  `scm-log` diagnostics — QSEECom stale TZ listener recovery and SCM tracing.
- `drivers/net/wireless/wcnss/wcnss_wlan.c` — reuse the stock-running WCNSS;
  haret branch in `wcnss_trigger_config`/`wcnss_device_ready`.
- `drivers/input/keyboard/stmpe-keypad-bbry.c`,
  `drivers/input/touchscreen/focaltech_bbry/*` — keyboard/touch input fixes.
- `drivers/video/msm/mdss/mdss_mdp.c` — display power/init fixes.
- `drivers/base/firmware_class.c`, `drivers/soc/qcom/peripheral-loader.c` —
  warm-boot diagnostic logging around `a506_zap` firmware loading.
- `scripts/Makefile.modpost`, `scripts/dtc/*` — host-compat build fixes.

The ramdisk overlay in `files/ramdisk/`:

- `fstab.qcom` — `/system`, `/vendor`, `/data` are loop devices backed by files
  on the SD card (`/haret_sd/haret-lineage/{system.raw.img,vendor.raw.img,data.img}`).
- `init.target.rc` — eMMC mounts commented out for the SD-only warm boot.
- `init.qcom.rc` — copies `WCNSS_qcom_cfg.ini` to `/data/misc/wifi`.
- `init.rc` — adds `haret-ctl`, `haret-input`, `haret-logcat`, `haret-diag`,
  `haret-sync`, `haret-kmsg`, WiFi fallback hook, keyboard backlight
  overrides and screen timeout settings.

Vendor binary patches applied by `patch-vendor.sh`:

| blob | file offset | change |
|---|---|---|
| `bin/qseecomd` | `0x1238`, `0x125c` | skip RPMB/SSD fatal exits (`c0000034` → `06000014`) |
| `lib64/hw/android.hardware.health@1.0-impl.so` | `0x4f30` | skip 40 s BMS polling loop (`cc020054` → `16000014`) |
| `lib64/libwifi-hal.so` | `0x30704` | bypass stock `wlan.ko` insmod check for built-in prima (`530000f0` → `18000014`) |

## Known limitations

- Audio HAL currently lacks `libaudioroute.so`, `libbbry_vs.so`, `libspl.so`
  from stock `/system/lib64`; sound is not working yet.
- Camera service is incomplete.
- LineageOS has no USB/adb gadget in this build; logs are written to SD.
- SetupWizard runs on a fresh `data.img`; after it completes, subsequent boots
  go straight to Trebuchet.
- The warm jump depends on exact stock kernel offsets; a different KEYone
  firmware/kernel requires re-deriving `tools/kgsl-a64-rootscan.c` and the
  kernel module ABI.
