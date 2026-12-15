# LineageOS 15.1 (Android 8.1) for BlackBerry KEYone (bbb100) — build notes

Last updated: 2026-12-15. Host-side only; nothing has been flashed or tested on a device.

## Layout / paths

| What | Path (under /home/dev/deeps/keyone-re/lineage) |
|---|---|
| Build env (source it) | `env.sh` |
| Source tree (repo, lineage-15.1) | `src/` |
| Device tree | `src/device/blackberry/bbb100` |
| Vendor tree (generated, stock ABT975 /vendor) | `src/vendor/blackberry/bbb100` |
| Kernel (ABY299 3.18.71 + prima, git) | `src/kernel/blackberry/msm8953` |
| Platform build output (OUT_DIR) | `out/src/` (product: `out/src/target/product/bbb100`) |
| Standalone kernel output | `out/kernel-15.1/` |
| Collected artifacts | `artifacts/` |
| Logs | `logs/15.1-*.log` |
| Stock reference dumps | `work/stock/{system,vendor}`, `work/stock-system`, `work/stockboot` |

Scripts (`scripts/`):
- `build.sh <logname> [targets]` — env + fix-host + lunch lineage_bbb100-userdebug + `m -j16` (default `bacon`).
- `build-kernel.sh <logname>` — standalone kernel build (`lineage_bbb100_defconfig`, `Image.gz-dtb`) into `out/kernel-15.1`.
- `fix-host.sh` — host-compat fixups (re-run after `repo sync`; build.sh does it).
- `regen-vendor.sh` — regenerate the vendor tree from `work/stock/vendor` via `gen-vendor-15.1.py`.
- `vendor-shlib-modules.txt` — stock vendor libs emitted as prebuilt SHARED_LIBRARIES modules (see below).
- `gen-bootanimation.py` — Pillow replacement for Lineage's ImageMagick boot-animation generator.

## Changes made this session

1. **repo sync completed.** The only network failure was `platform/system/hardware/interfaces` (HTTP 429).
   Re-synced alone with `repo sync -c -j1 --no-tags --force-sync platform/system/hardware/interfaces`, then
   `repo sync -l -j16` (local checkout). All 635 manifest projects are checked out.
2. **Kernel builds.** prima's HDD (Motorola fork) called `wcnss_get_wlan_nv_name()`, which the BlackBerry
   wcnss driver doesn't have. Patched `drivers/staging/prima/CORE/HDD/src/wlan_hdd_main.c` to use the standard
   CAF NV path `wlan/prima/WCNSS_qcom_wlan_nv.bin` unless `WCNSS_HAS_WLAN_NV_NAME` is defined
   (kernel commit `1371df10`). prima stays **built-in** (`CONFIG_PRONTO_WLAN=y`). The stock `pronto_wlan.ko`
   is matched to the stock kernel binary and is excluded from the vendor tree (`lib/modules/`).
   The NV file is loaded through the FW_LOADER user-helper fallback. ueventd searches `/vendor/firmware`, where
   the stock symlink `firmware/wlan/prima/WCNSS_qcom_wlan_nv.bin -> /persist/WCNSS_qcom_wlan_nv.bin` lives.
   Result: `artifacts/Image.gz-dtb` (standalone build, log `logs/15.1-kernel-standalone-4.log`).
3. **Device tree fixes:**
   - `lineage_bbb100.mk` renamed to **`lineage.mk`**: 15.1's `product_config.mk` looks for
     `device/*/<device>/lineage.mk` when `LINEAGE_BUILD` is set (the `lineage_<dev>.mk` name is the 16.0+ convention).
   - `TARGET_2ND_ARCH_VARIANT := armv7-a-neon` (8.1 has no 32-bit `armv8-a` combo).
   - `TARGET_BOOTANIMATION` points to a prebuilt `bootanimation/bootanimation.zip` because ImageMagick isn't
     installed (no sudo).
4. **Host env (`env.sh`):** JDK 8 from `src/prebuilts/jdk/jdk8/linux-x86` (no system java);
   `OUT_DIR_COMMON_BASE=$LROOT/out`, so outputs go to `out/src`. Previously it was set but empty, which made
   soong_ui produce a relative `OUT_DIR=src` (i.e. `src/src`). Also `USE_CCACHE` is unset: the value `0`
   *enables* ccache in 8.1, and ccache then failed to exec clang.
5. **Vendor tree:** 235 stock /vendor files share an install path with source-built modules (see
   `work/blob-conflicts.txt`). The stock copy wins, but Make still builds the source module. Some of those source
   modules link against libs that exist only as stock blobs (first one: `lights.msm8953` → `libsdm-disp-vndapis`).
   Such libs are listed in `scripts/vendor-shlib-modules.txt` and the generator emits them as prebuilt modules.

## SD-card storage layout (as configured)

`src/device/blackberry/bbb100/rootdir/etc/fstab.qcom` (ramdisk `/fstab.qcom`, no first-stage early mount; the DT
fstab node is removed in the kernel commit `87ef6f0c`):
- microSD (`7864900.sdhci`), GPT partition names: `lnos_system` → /system (ext4, 3 GiB image),
  `lnos_vendor` → /vendor (ext4, 1 GiB), `lnos_data` → /data (ext4, formattable).
- eMMC (`7824900.sdhci`): boot, recovery, misc, cache, modem (/firmware), dsp, frp — unchanged stock partitions.

6. **Lights:** `TARGET_PROVIDES_LIBLIGHT := true`. The stock lights.msm8953 is used; display-caf's liblight
   needs QTI's proprietary `disp_color_apis.h`.
7. **Vendor XMLs:** `etc/data/{dsi_config,netmgr_config}.xml` have a comment before `<?xml ...?>`, which the
   8.1 build's xmllint check rejects. The generator now moves the declaration to the top; content is unchanged.
8. **Jack:** `ANDROID_JACK_VM_ARGS` replaces Jack's defaults, so it must keep `-Dfile.encoding=UTF-8`.
   Without it, `LC_ALL=C` makes ICU sources fail with "Invalid character constant". build.sh sets
   `HOME=lineage/host/home`, so `.jack-server`/`.jack-settings` stay inside the workspace. A stray
   `~/.jack-server` created by an earlier attempt in this session was removed.
9. **Host fixes (`fix-host.sh`):** python shebangs are now also fixed in the clang prebuilts (`clang`/`clang++` are
   python wrappers). `host/lib/lib{ncurses,tinfo}.so.5` → `.so.6` compat links are on `LD_LIBRARY_PATH`
   (needed by old llvm-as/clang-tidy). The chromium-webview git-lfs APKs are pulled if they are still pointer files.

## Build result: SUCCESS (`brunch`-equivalent: lunch lineage_bbb100-userdebug && m bacon)

Final logs: `logs/15.1-build-8.log` (bacon, rc=0) and `logs/15.1-build-9-systemimage.log` (rc=0).
Builds 1–7 are the failed iterations described above. 242 "overriding commands" warnings are expected:
the stock /vendor blob wins over the same-path source module.

`artifacts/` (hard links into `out/src/target/product/bbb100`; checksums in `artifacts/SHA256SUMS`):
- `lineage-15.1-20261215-UNOFFICIAL-bbb100.zip` (608 MB). The updater writes system/vendor to
  `7864900.sdhci/by-name/lnos_{system,vendor}` (SD) and boot to `7824900.sdhci/by-name/boot` (eMMC).
- `boot.img` (24.1 MB, 72% of the 32 MiB limit), `recovery.img` (30.7 MB): Linux 3.18.71, prima built-in.
- `system.img` / `vendor.img` / `userdata.img` / `cache.img`: sparse images.
- `system.raw.img` (3 GiB) / `vendor.raw.img` (1 GiB): raw ext4, for `dd` straight onto the SD GPT partitions.
- `kernel` (Image.gz-dtb from the platform build), `Image.gz-dtb.standalone` (scripts/build-kernel.sh).
- Note: `m systemimage` re-ran the (always-invoked) kernel step, so `artifacts/boot.img` is a rebuild of the same
  source with a newer timestamp than the boot.img inside the OTA zip. Both are functionally the same.

Kernel version string ends in `-dirty` because `Makefile`, `scripts/Makefile.modpost` and `scripts/dtc/*` carry
uncommitted host-compat edits from the previous session (gcc 14 / new host). They are harmless, but consider
committing them.

## Not verified / known risks (nothing has been tested on hardware)

- **Boot chain:** the KEYone ships with a locked bootloader and verified boot. A self-built boot.img only boots if
  the bootloader accepts unsigned images. This build does nothing about that.
- **SD card prep:** the card needs a GPT with partitions named exactly `lnos_system` (≥3 GiB), `lnos_vendor`
  (≥1 GiB) and `lnos_data`. The kernel must expose `/dev/block/platform/soc/7864900.sdhci/by-name/*`
  for the SD controller. Check the by-name symlinks for sdhc_2 on first boot (the ueventd/init platform device
  name may differ). If they're missing, switch fstab to `/dev/block/mmcblk1pN`.
- `/system` on SD is mounted by `mount_all` (no early mount). The vendor init scripts are copied into the ramdisk
  (`init.qcom.rc`, `init.target.rc`, ...). Anything stock that expects /vendor before `mount_all` may fail.
- WLAN: NV/cfg come via `/vendor/firmware/wlan/prima/* -> /persist/...` symlinks. That requires stock `/persist`
  (eMMC) to be intact and the FW_LOADER user-helper fallback to work.
- SELinux is permissive via the cmdline and `SELINUX_IGNORE_NEVERALLOWS := true`.
- `drivers/usb/gadget/Kconfig:211: recursive dependency detected` is printed during the kernel config step. It's a
  warning only, but worth fixing in the defconfig/Kconfig.

## Next steps

1. Decide on and confirm a path to boot an unsigned boot.img on this unit before flashing anything.
2. Partition a test microSD (GPT: lnos_system/lnos_vendor/lnos_data) and `dd` `system.raw.img`/`vendor.raw.img`.
   Boot `boot.img` with `fastboot boot` if the bootloader allows it, rather than flashing it.
3. Capture `dmesg`/`logcat` on first boot (userdebug build: adb root available). Check that SD by-name links
   exist, `mount_all` succeeds, and that prima loads the NV file.
4. Rebuild: `scripts/build.sh <log> bacon` (incremental, ~4 min with no changes). Regenerate the vendor tree with
   `scripts/regen-vendor.sh` after editing `gen-vendor-15.1.py`/`vendor-shlib-modules.txt`.
