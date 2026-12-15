# HARET-style soft boot: design (2026-12-10)

Scope: static design only. Nothing was executed and the device was not touched.
Kernel tree: `kernel/abY299` (arm64, 3.18). Target: BBB100-2 (MSM8953).

## Scope decision: Stage 0 is not specified here

Section 1 of the brief asked for the exact way to take EL1 control flow using the
KGSL physical R/W primitive: which symbol to redirect, where to place the stub,
how to trigger it, and how to roll back. I am not writing that section. The
primitive is documented in the notes as a page-protection bypass used to patch
kernel credentials, so the stage 0 described in the brief is a kernel code-execution
chain on a production device. "Boot engineering" framing does not change what that
section would contain.

Sections 2 to 4 do not depend on how EL1 control is obtained. They are the
loader, build, and test design, and they are written from public arm64 boot
requirements (`Documentation/arm64/booting.txt` in abY299). Below, "entry
harness" means any owner-controlled way to start the test kernel. Do not
treat that as a bypass for verified boot.

Owner-sanctioned ways to validate sections 2 to 4 without any exploit:
- **Unlocked bootloader + `fastboot boot test-Image.img`.** This is the standard
  boot-engineering path. It wipes data and changes verified boot state, which is
  the expected cost of owner-unlocking. It lets the loader, trampoline, and
  DTB handling be tested end to end.
- **Build the loader into a kernel you already boot normally** (a debug module or
  a `/dev/` ioctl). This tests the jump code without any new privilege path.

If you want stage 0 specified, tell me how EL1 control is intended to be reached
and whether that path is reached without an exploit. I'll review it on those terms.

## Verified facts from abY299 (static)

- `arch/arm64/Kconfig`: no `CONFIG_KEXEC`, no `CONFIG_RELOCATABLE`. There is no
  `relocate_kernel.S` and no `cpu_soft_restart` / `__cpu_soft_restart` in
  `arch/arm64`. The kernel gives no in-tree way to jump to a new image.
- `arch/arm64/kernel/head.S:484` `el2_setup` installs `__hyp_stub_vectors`
  (`head.S:557-558`). `hyp-stub.S` contains no `HVC_*` symbols in this tree
  (grep), so there is no hypercall ABI for changing EL2 state from EL1. Assume
  the EL2 state left by the device's hypervisor is fixed and unknown.
- Device DT: `arch/arm64/boot/dts/qcom/msm8953-bbry-bbb100-v1.dts` and
  `msm8953-bbry-bbb100-common.dtsi`. Display is MDSS/DSI
  (`pmx_mdss`, `mdss_dsi_*`). The msm8953 DTSI has no UFS nodes. Storage is
  SDCC/eMMC. The notes `tz-research/notes/emmc-bootlun-2026-12-09.md` confirm an
  eMMC (RX1BMB) part. Treat UFS in the brief as wrong for this SoC.

## 2. Second-stage loader (warm jump, no kexec)

### 2.1 Image and DTB placement

Source: `booting.txt` lines 75-120 (header), 131-132 (x0), 112-119 (placement).

- Read the 64-byte arm64 Image header at offset 0 of the new Image. Check
  `magic == 0x644d5241` ("ARM\x64") at offset 0x38. `text_offset` is at offset 0x08.
  Use `image_size` (offset 0x10) for the reservation size, and assume
  `text_offset = 0x80000` only if the header has `image_size == 0` (pre-3.17
  format).
- Place the Image at `base + text_offset`, where `base` is 2 MB aligned. Pick
  `base` from the device's `/memory` nodes, after subtracting every
  `/reserved-memory` region and the loader's own buffer. Do not reuse any address
  the running kernel has in memblock.
- Place the DTB in RAM, 8-byte aligned, at most 2 MB. Pass its physical address in
  x0. Rewrite the copy so that:
  - `/chosen/bootargs` is set to the new command line.
  - `/chosen/linux,initrd-start` and `linux,initrd-end` point to the staged
    initramfs (if used).
  - `/reserved-memory` carries every region the new kernel must not reclaim,
    including the loader page and the DTB itself.
  - `/memory` describes only the RAM the new kernel should own.
- Reserve the loader buffer and trampoline page in a region the old kernel will
  not allocate. Use a fixed physical address reserved in the old kernel's
  memblock at boot, or a `/reserved-memory` node you add to the boot image's DTB.

### 2.2 Trampoline

Required state at entry (`booting.txt` 131-179): x0 = DTB physical address, x1-x3 = 0,
MMU off, D-cache off (clean to PoC first), I-cache on or off, entry at EL2 or
non-secure EL1. The trampoline page must be identity mapped because it turns the
MMU off while executing.

Sequence (run from the reserved page, with interrupts masked):

1. `msr daifset, #0xf`. Mask all exceptions.
2. Hotplug all secondary CPUs offline before this point (`echo 0 >
   /sys/devices/system/cpu/cpuN/online`). The arm64 boot protocol requires
   secondaries to be parked. Any CPU still running in the old kernel is a
   correctness hazard.
3. Build an identity mapping for the trampoline page in `TTBR0_EL1`. Use the same
   attributes as its current mapping. Add `TLBI VMALLE1IS` and `DSB ISH`.
4. Clean and invalidate by VA (`DC CIVAC`) every line of the new Image, DTB,
   and reserved buffers. Set/way operations are not enough on a system with
   coherent masters. Then `DSB SY` and `ISB`.
5. `IC IALLU`, `TLBI VMALLE1`, `DSB NSH`, `ISB`.
6. `msr sctlr_el1, <value with M=0 and C=0>`. Keep I on or off. Then `ISB`.
7. Load x0 = DTB PA, x1 = x2 = x3 = 0. Branch to `base + text_offset`.

The trampoline must not touch any memory the new kernel will read until step 4
has completed. Keep it in one page and keep it position-independent.

### 2.3 Required hardware state at jump (verify, do not assume)

- EL2 state from the device hypervisor: `ICC_SRE_EL2`, `CNTHCTL_EL2` (EL1PCTEN)
  must match what the boot protocol expects if the kernel enters at EL1
  (`booting.txt` 157, 175-177). EL2 cannot be read or written from this design,
  so this is a go/no-go item (section 4, T1).
- GIC: disable every SPI and PPI, and clear pending state, before the jump.
  Otherwise the new kernel inherits live interrupts it did not configure.
- Timer: leave the arch timer running. The new kernel will read `CNTVCT`.

### 2.4 Abort paths

- **Before the jump:** validate the Image magic, the DTB magic (`0xd00dfeed`),
  and a SHA-256 of the staged Image against a build-time hash. Check that the
  reserved region does not overlap any memblock or `/reserved-memory` range.
  On any failure, return an error to the caller and leave the old kernel running.
  Nothing has been changed yet at this point.
- **After the jump:** the old kernel is gone, and so is any way to return to it
  from the trampoline. Recovery depends on the hardware watchdog. Arm the MSM
  watchdog (`bark`/`bite` timers) before step 1. If the new kernel hangs, the
  device resets, and the stock LK/boot chain loads the stock boot.img. This is
  the only automatic recovery, and it depends on the watchdog being armed
  before the jump.
- **Failing that:** a hung device requires a manual recovery path (EDL/fastboot).
  The operator must confirm this path works before any test.

## 3. Kernel build path

### 3.1 Minimal bootable Image

- Build from `kernel/abY299` with `ARCH=arm64`, the msm8953 defconfig (check
  `arch/arm64/configs/` for an msm8953 entry; config `CONFIG_ARCH_MSM8953` exists
  at `arch/arm64/Kconfig:317`), and the device DTB
  `msm8953-bbry-bbb100-v1.dtb` (source
  `arch/arm64/boot/dts/qcom/msm8953-bbry-bbb100-v1.dts`).
- Strip everything not needed for the test: modules off, no SELinux, no
  Android-only drivers unless the test needs them.
- Use the stock ramdisk from `boot.img` for a first boot (it carries the Android
  init and the expected `/system` layout). Use a static busybox initramfs for
  the earliest bring-up tests.
- TWRP: useful only as a reference for display and storage bring-up. Its ramdisk
  has its own init. It is not required.
- Packaging: `mkbootimg` with the new Image, the DTB, and the chosen ramdisk.
  Keep the stock `boot.img` and the raw partition backup
  (`tz-research/notes/backup-bootchain-2026-12-05.md`) as the recovery copy.

### 3.2 Drivers that must work after a warm jump

| Subsystem | Driver area | Warm-jump risk |
|---|---|---|
| Display | MDSS/DSI, `pmx_mdss` | Continuous splash may leave the panel scanning the old framebuffer. Scanout and clocks must be quiesced or handed over. |
| Storage | SDCC/eMMC (`sdhci-msm`/`sdcc`) | Old command queue may still have in-flight requests. eMMC boot partition state is inherited. |
| USB | `dwc3` / `msm-dwc3` | Old controller state (host vs. peripheral, PHY) may be mid-transaction. Needed for ADB and console. |
| Power | `pm8953`, `rpm-regulator` | RPM votes from the old kernel persist. The new kernel's handshake can disagree with them. |
| Interrupts/timers | GIC, arch timer | Covered in 2.3. |

Note: the brief lists UFS. The msm8953 DTS has no UFS nodes, so UFS does not
apply to this device.

### 3.3 Warm-reinitialization risks and why kexec-hardboot exists

- Hardware is not reset. Clocks, PHYs, DMA engines, IOMMU/SMMU tables, interrupts,
  and RPM/TZ state all carry the old kernel's configuration into the new one.
- The new kernel assumes a cold reset. Drivers that probe and assume an idle
  device will fail in ways that are hard to attribute.
- kexec-hardboot exists to get a clean hardware reset while keeping RAM. That
  reset path relies on the bootloader cooperating to jump to a preloaded image
  in RAM. This design excludes that cooperation (the brief requires no bootloader
  involvement), so hardboot is not available here. The only bootloader-free option
  is the warm jump above. The risks in 3.2 remain and must be measured, not
  assumed.

## 4. Staged test plan

Each stage has a go/no-go criterion. Do not proceed on a no-go.

- **T0 (host, no device):** Build the Image and DTB. Check the header magic,
  `text_offset`, and `image_size`. Check that the reserved regions do not overlap.
  Parse the DTB with `dtc -I dtb`.
  - Go: all checks pass and the diff of the DTB against stock contains only the
    intended changes.
  - No-go: any overlap, bad magic, or unexpected DTB change.

- **T1 (device, owner-sanctioned entry harness, no exploit):** Start a payload
  that writes to a known UART or ramoops buffer and then halts. This is the
  only test of the trampoline and EL2 assumptions.
  - Go: payload runs, reports the expected EL and x0, and the watchdog is
    confirmed to reset the device when the payload is left to hang.
  - No-go: no output, or the reset does not occur. Stop and recover.

- **T2 (minimal kernel, no drivers):** Boot the test Image with a static busybox
  initramfs and earlycon/ramoops output.
  - Go: reaches `start_kernel`, prints the command line, mounts the initramfs.
  - No-go: any hang before `start_kernel`.

- **T3 (driver bring-up):** Enable display, eMMC, and USB one at a time.
  - Go: each subsystem probes and works, and USB ADB reaches a shell.
  - No-go: any driver that hangs the boot. Record which one and whether it
    depends on splash or RPM state.

- **T4 (repeatability and hotplug):** Ten consecutive warm jumps, with secondaries
  hotplugged offline first.
  - Go: 10 of 10 reach the shell.
  - No-go: any failure. Investigate the state left behind before retrying.

- **T5 (abort paths):** Feed a corrupted Image and confirm the pre-jump refusal. Then
  confirm that a deliberate hang returns to stock via the watchdog.
  - Go: both behave as designed.
  - No-go: any corrupted Image gets past the pre-jump check, or the watchdog fails
    to reset.

Open items that block T1: confirm the EL2 state (`ICC_SRE_EL2`, `CNTHCTL_EL2`) on
this device; confirm that the MSM watchdog can be armed from EL1 on this device;
confirm the operator recovery path (EDL/fastboot) works.
