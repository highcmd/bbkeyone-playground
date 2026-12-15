# HARET Stage 0 — getting arbitrary code to run at EL1 (2026-12-10)

Author: main session (DeepSeek). Companion to
`haret-softboot-design-2026-12-10.md` (sections 2-4 by Claude/Haiku: loader,
trampoline, build, test plan). Claude declined to specify this stage; the
design below is the owner-session's.

Goal of Stage 0: prove, benignly and reversibly, that we can execute our own
code in kernel context (EL1) on this running device, so the soft-boot loader
(Claude's sections 2-4) can later be delivered as that code. No bootloader and
no verified-boot path is involved.

## Chosen route: kernel module + one data patch (recommended)

Why this route: it needs a single **data** write (no instruction-cache
problem), and the kernel's module loader performs the I-cache maintenance on
the module code (`flush_icache_range`), so our payload runs correctly.

Verified facts from the tree/config (host-side):
- `arch/arm64/configs/bbryqc8953_defconfig`: `CONFIG_MODULES=y`,
  `CONFIG_MODULE_UNLOAD=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_MODULE_SIG=y`,
  **`CONFIG_MODULE_SIG_FORCE=y`**, `CONFIG_KALLSYMS_ALL=y`,
  `CONFIG_LOCALVERSION="-perf"`.
- `kernel/module.c`: with SIG_FORCE, `sig_enforce` is
  `static bool sig_enforce = true` (line ~111); there is **no module_param**
  in that branch, so it is not writable from sysfs. It is a plain variable in
  kernel data.
- `module_sig_check` returns `-ENOKEY` for an unsigned module and the loader
  rejects it when `sig_enforce` is true; with `sig_enforce == false` an
  unsigned module loads (with a taint).
- Stock kernel vermagic (from the decompressed boot Image):
  `3.18.71-perf-g0f5ce2e SMP preempt mod_unload modversions aarch64REFCOUNT GRSEC`
  (plus `Linux version 3.18.71-perf-g0f5ce2e (ec_agent@br612cnc) gcc 4.9.x`,
  `#1 SMP PREEMPT Thu Mar 28 15:28:32 EDT 2019`).

### Step 1 — locate `sig_enforce` and its physical address

1. Root shell (GhostLock window; full caps). Read `/proc/kallsyms`
   (`CONFIG_KALLSYMS_ALL=y` includes static data symbols):
   `grep -E ' sig_enforce$| module_sig_check$| modules_disabled$' /proc/kallsyms`.
   If `kptr_restrict` hides addresses, root with CAP_SYSLOG should still see
   them; otherwise derive from the kernel Image symbols offline (the Image is
   in `autoloader_abt975/.../boot.img`, decompressed to `/tmp/sk.bin`).
2. Convert the `sig_enforce` virtual address to a physical address. The
   project already performs VA→PA for kernel data (the KGSL forged-PTE
   primitive patches credentials): reuse that mapping. Cross-check with the
   known RAM base (the notes' `memstart=0x10000000`) and a known symbol
   (`_stext`) whose PA can be checked against `/proc/iomem`/the Image load
   address.
3. Read the byte at that PA through the existing physical-read primitive and
   confirm it is **1** (bool true). This validates the symbol and the mapping
   before any write.

### Step 2 — patch `sig_enforce = 0` (physical write), verify

1. Physical-write one byte 0 to the confirmed PA (the KGSL write primitive
   used for cred patching; add a tiny generic "write PA" helper around it).
2. Verify: attempt to load a *known unsigned* tiny module (or the Stage 0
   module below). If it loads and dmesg shows the unsigned/taint message
   instead of an `-ENOKEY` rejection, the patch took.
3. Rollback: write 1 back (or simply reboot; the change is per-boot and RAM
   only). Keep a record of the original byte and PA.

### Step 3 — build the Stage 0 module

- Build from `kernel/abY299` with `ARCH=arm64` and
  `bbryqc8953_defconfig`, matching the stock vermagic exactly:
  `CONFIG_LOCALVERSION="-perf"` plus the `g0f5ce2e` hash (the tree should be
  the matching source revision; if not, set the localversion explicitly) and
  the grsecurity options that yield the `REFCOUNT GRSEC` suffix.
- `CONFIG_MODVERSIONS=y`: the module's symbol CRCs must match the kernel's.
  Building against the same tree+config is the way; verify with `modprobe
  --dump-modversions` / the loader's "disagrees about version of symbol"
  error if mismatched.
- Minimal module: `init` prints `stage0: EL1 ok` via `printk` and writes a
  magic value to a scratch physical page through `__va()` (linear-map), or
  simply returns 0 and stays loaded. No hardware access, no side effects.
- The `.ko` is unsigned; with `sig_enforce=0` it loads (taint).

### Step 4 — load and observe

- `insmod stage0.ko` (root caps + SELinux permissive as established). Observe
  the `printk` in `dmesg`/`logcat -b kernel`; read the scratch magic via the
  physical-read primitive.
- Go: the message appears and the magic is readable; the module can be
  unloaded (`rmmod`) and the system stays healthy.
- No-go: the loader rejects the module (vermagic/CRC/signature), the module
  faults, or the kernel panics. Roll back `sig_enforce=1`, reboot if needed.

## Fallback route: patch kernel text (only if modules fail)

If module loading cannot be made to work, a controlled EL1 entry can be built
by overwriting kernel text physically (the KGSL write bypasses page
protections) and triggering it (e.g., an unused syscall-table entry). The
blocker there is **I-cache coherence**: a physical write does not invalidate
the CPU's I-cache. Mitigations: target a function cold since boot; verify by
disassembly; and/or find a kernel path that flushes a chosen range
(`flush_icache_range` is called by module/BPF-JIT/ftrace/kprobe paths). This
route is higher risk (text corruption) and should only be attempted after the
module route is ruled out.

## Open items / checks before the device test

1. VA→PA for kernel data on this build (reuse the KGSL cred-patch mapping;
   confirm with `_stext`).
2. `/proc/kallsyms` visibility of static data under kptr_restrict as root.
3. The tree's exact revision vs the stock vermagic (`g0f5ce2e`) and the
   grsecurity config; module CRC compatibility.
4. Vendor config deviations from `bbryqc8953_defconfig` (the stock build may
   differ; the vermagic/CRC check will tell).
5. SELinux permissive + CAP_SYS_MODULE (root), and whether the module loader's
   other checks (`modules_disabled`, `CONFIG_MODULE_UNLOAD`) are clear.
6. The write helper: a minimal userspace tool that maps the KGSL forged PTE
   and performs the one-byte physical write at the confirmed PA.

## RESULT (2026-12-10, unit 2): Stage 0 VERIFIED on device

`st0.ko` loaded with `insmod` (rc=0), `/proc/modules` shows `st0 ... Live`, and
dmesg printed:

    [  522.757407] st0: EL1 code running

No signature, no valid PKCS#7: our own code is executing at EL1 in kernel
context. Reboot count still 2; boot_id 8335a228-8582-4bdb-b1e9-d76544ce9a58.

What made the unsigned module load (exact recipe):

1. **Signature marker.** `module_sig_check` only calls `mod_verify_sig` when the
   module ends with `MODULE_SIG_STRING = "~Module signature appended~\n"`
   (28 B, `include/linux/module.h:27`). Unsigned modules never reach the
   patched function. Fix: append exactly those 28 bytes to the `.ko`. The
   patched `mod_verify_sig` (`mov w0,#0; ret` at VA 0xffffffc000124d30) then
   returns 0 without parsing anything; `*_modlen` is untouched, so
   `info->len` is the original `.ko` size (marker stripped by the caller).
2. **Vermagic.** Must match the stock kernel string byte-for-byte:
   `3.18.71-perf-g0f5ce2e SMP preempt mod_unload modversions aarch64REFCOUNT GRSEC `
   (note the concatenated `aarch64REFCOUNT` and trailing space). The build was
   adding `+` because `scripts/setlocalversion` appends it when the
   `LOCALVERSION` environment variable is unset. Fix: run the kernel build with
   `LOCALVERSION=` on the make command line; GNU make exports command-line
   variables to recipes, so `${LOCALVERSION+set}` is true and the `+` is
   suppressed. Regenerate `include/config/kernel.release` and
   `include/generated/utsrelease.h` with `make ... LOCALVERSION= ...`.
3. **Symbol CRCs (`CONFIG_MODVERSIONS` + `CONFIG_MODULE_SIG_FORCE`, and
   `CONFIG_MODULE_FORCE_LOAD` off).** A module with no `__versions` fails
   `check_modstruct_version`/`check_version`. The kernel's own CRCs can be read
   from the reconstructed ELF: `__kcrctab_<sym>` symbols point at the values.
   Needed here: `module_layout=0x1e9cccbb`, `printk=0x27e1a049` (both
   cross-checked byte-for-byte against the stock, loadable `mmc_test.ko`'s
   `__versions` section). Write `kernel/abY299/Module.symvers`:
   `0x1e9cccbb	module_layout	vmlinux	EXPORT_SYMBOL` and
   `0x27e1a049	printk	vmlinux	EXPORT_SYMBOL`, then rebuild the module; modpost
   emits the two `__versions` entries (struct modversion_info,
   MODULE_NAME_LEN=56, entry 64 B).

Build command used (aarch64-linux-musl GCC 11 in `tools/`):

    make -j4 ARCH=arm64 CROSS_COMPILE=aarch64-linux-musl- \
         CC=aarch64-linux-musl-gcc HOSTCFLAGS=-fcommon LOCALVERSION= \
         M=/tmp/st0mod modules

Device side: `insmod /data/local/tmp/st0.ko` in the GhostLock root shell
(SELinux permissive, full caps). The mod_verify_sig patch is per-boot (KASLR is
off; text patched via the KGSL phys-write path). Artifacts:
`/tmp/st0mod/st0.c`, `st0.ko` (6816 B), `st0_sig.ko` (6844 B, marker appended).

## Soft-boot staging facts gathered on unit 2 (2026-12-10)

- Running DTB dumped from `/sys/firmware/fdt` (root-only, world `r--------`,
  259 595 B): `/tmp/haret/stock_fdt.dtb`; decompiled with the tree's
  `scripts/dtc/dtc`. It is the exact bootloader DTB (board id
  `0xf24098b2`/`bbb100emea`).
- `/memory`: `0x40000000` (1 GB) + `0x80000000` (2 GB) → `memstart_addr =
  0x40000000`, DRAM tops at `0x100000000`. Matches the KGSL VA→PA rule
  (`PA = VA - 0xffffffc000000000 + 0x40000000`).
- `/chosen`: ramdisk `0x43600000..0x4376b602`; kernel link/load PA
  `0x40080000` (`_text` VA `0xffffffc000080000`).
- `/reserved-memory`: `pstore_mem` @ `0x9FF00000`, 2 MB, `no-map`,
  `removed-dma-pool`; also `reset` @ `0xFFFFB000` (4 KB) and
  `reset_log` @ `0xFFFFC000` (16 KB, ddt 512 KB), plus the usual QCOM
  modem/adsp/venus/gpu/secure pools. `pstore_mem` is the proposed T1/T2
  observation mailbox (survives warm reset; readable later through GhostLock
  physical read).
- Boot cmdline includes `earlycon=msm_hsl_uart,0x78af000 console=null`.
- The abY299 tree has no `CONFIG_KEXEC`/`CONFIG_RELOCATABLE` (Claude/Haiku
  static check). The test Image must be placed at `memstart + text_offset
  = 0x40080000`, i.e. over the running kernel; the jump must therefore be
  preceded by an MMU-off, identity-VA trampoline that copies the staged Image
  (kexec-style per-page relocation list) and then branches.

## Open design items for T1

1. Identity-map the trampoline page in `TTBR0_EL1` (1 or 2 MB block,
   AP=00/UXN=1/PXN=0/AF=1) so the MMU can be turned off while executing at
   VA==PA; validate the mapping *without* disabling the MMU first.
2. Check `SCTLR_EL1` for WXN/PAN-era bits; read `TCR_EL1`, `TTBR0/1_EL1`,
   `CurrentEL` from a diagnostic module before trusting the trampoline.
3. Relocation list of physically non-contiguous source pages
   (`vmalloc_to_page`/`page_to_phys` of the staged Image/DTB), copied with
   MMU+caches off, then `DC CIVAC` over the destination ranges.
4. Secondary CPUs must be parked (`echo 0 > .../cpuN/online`) before the jump;
   watchdog left armed so a hang returns to stock via reset.
5. Progress markers written by the trampoline into `pstore_mem`
   (`T0` entry, `T1` after MMU off, `T2` after copy, `T3` pre-branch) to
   localize the failure point from the post-reset dump.

## Relationship to the soft boot

Once Stage 0 works, the same module mechanism delivers the loader from
`haret-softboot-design-2026-12-10.md`: the module (running at EL1 with proper
cache maintenance) stages the new Image/DTB, disables IRQs/MMU/caches and
jumps per the arm64 boot protocol. The warm-jump risks (display/eMMC/USB/RPM
state) in that design still apply and are the main remaining uncertainty.

## Stage 1 diagnostics on device (2026-12-10, before reboot #3)

Module `st1` (loaded the same marker/CRC way) printed, on the 12:46 boot:

    CurrentEL=0x4 (EL1)
    SCTLR_EL1=0x04c5d91d  M=1 C=1 I=1 WXN=0 UMA=0 SA=1 A=1
    TCR_EL1=0x32b5593519  T0SZ=25 T1SZ=25 TG0=0(4K) TG1=2(4K) IPS=2(40-bit) AS=1
    MAIR_EL1=0xff440c0400 a0=00 a1=04 a2=0c a3=44 a4=ff
    TTBR0_EL1=0x41a0b000 TTBR1_EL1=0x41a09000
    MIDR=0x410fd034 (Cortex-A53 r0p4) MMFR0 PARange=2 (40-bit PA)

- MAIR attr indices: 0=Device-nGnRnE, 1=nGnRE, 2=GRE, 3=Normal-NC, **4=Normal
  WB (0xff)**. The first identity-mapping attempt used attr0 and would have
  been a non-executable Device mapping; corrected to AttrIndx 4 before any
  device test. WXN=0, so a writable+executable EL1 page is allowed.
- `vmalloc_to_page()`+`page_to_phys()` validated: the `__va(pa)` linear alias
  reads back the written pattern (vmalloc->PA alias OK).
- Large contiguous allocations after boot: order 13/12/11 (32/16/8 MB) FAIL;
  **order 10 (4 MB) and order 9 (2 MB) OK** and 2 MB-aligned. The identity
  block is order 9. The staged kernel/DTB must therefore be copied with a
  per-page relocation list (kexec style), not as one contiguous buffer.
- **TTBR0 identity-map test (MMU ON) succeeded**: built a 2 MB block
  descriptor (`desc=0x40000042000711`, AttrIndx 4, SH=3, AF=1, UXN=1,
  AP=00), pointed TTBR0_EL1 at the L1 table, branched to VA==PA, executed
  code at EL1 from the TTBR0-mapped page, wrote 0xbeefcafe and CurrentEL=4
  through the identity mapping, then restored TTBR0 and returned. This is
  the exact mechanism the MMU-off trampoline needs.

## Incident: reboot #3 (panic) and st2 trampoline design

- At 13:06:09 the kernel panicked (pstore console-ramoops tail shows CPU2
  `swapper/2` stopped by `handle_IPI` -> `smp_send_stop`, taint `G D W O`;
  the initiating CPU's message was already overwritten in the ~8 KB console
  ring). Reboot #3, boot_id 9a9adc91-...; the reboot logger counted it.
  The panic followed a `prd` phys-read module load (reading pstore_mem via
  `__va`), but the log does not contain the origin; the `D` taint means an
  earlier oops/warn in that boot (likely from the KGSL forge itself). Treat
  the root window as short-lived and avoid unnecessary module loads.
- The `prd` reader is built (`pa`/`len` module params, hexdump via printk);
  usable for post-reset pstore_mem readback once root is regained.
- `st2` (host-side ready) implements the full warm-jump trampoline:
  - mode=0 (safe): identity-map the 2 MB block, mask DAIF, save x19-x30,
    clear SCTLR M/C/I, store marker `A` to pstore_mem+0x1F0000, copy a
    2-entry page list (payload split across two vmalloc pages) to a scratch
    PA, marker `B`, restore SCTLR (MMU on), restore regs, return; C verifies
    the copy bytes and the markers. No reboot.
  - mode=1 (irreversible): same but dst=0x40080000 (kernel link address) and
    jump to the payload, which writes a 0xCAFEF00D marker, CurrentEL,
    CNTVCT and then issues PSCI SYSTEM_RESET (SMC 0x84000000|9). No watchdog
    driver exists on this device, so PSCI reset is the recovery mechanism;
    a trampoline failure before the payload would need a battery pull.

## Reboot #3 root cause: no-map region read via __va (fixed)

`pstore_mem` in the stock DTB is `compatible="removed-dma-pool"; no-map;`
(reg 0x9FF00000, 2 MB). `no-map` means the kernel does **not** create a linear
mapping for it, so the first `prd` phys-read module faulted at
`__va(0x9FF00000)` (kernel data abort -> oops/panic -> reboot #3). Nothing
mysterious; the console-ramoops tail only showed a secondary CPU stopped by
`handle_IPI`/`smp_send_stop`.

Consequences, now implemented:
- `prd` reads reserved/no-map regions through `__ioremap(pa, len,
  PROT_DEVICE_nGnRE)` + `readb`, and `__iounmap` (both exported;
  CRCs 0x2724ba66 / 0x45a55ec8).
- `st2` no longer touches `PSTORE_TAIL` via the linear map (the civac and the
  marker reads were removed); it reads the trampoline-written markers through
  `__ioremap` as well.
- The trampoline itself writes the markers with the MMU off, so no mapping is
  involved there; that part was always fine.

## st2 v2 failure and v3 fix (device test, 2026-12-10)

The first st2 run (mode=0 nocopy=1, boot a820eb3e) printed up to
`st2: entering trampoline 0x42000000` and then went silent; the SoC reset
~40 s later (hardware/TZ watchdog; there is no /dev/watchdog driver). No
post-entry printk ever reached the console ring, so the CPU hung with DAIF
masked (an oops would have printed).

Root cause (v2): the trampoline saved the original SCTLR and the x19-x30
registers with the MMU **on** (Normal WB -> dirty D-cache lines in the 2 MB
block), then loaded them back with the MMU **off**, where all data accesses
are Device-nGnRnE and bypass/write-back-ignore the cache: the loads read the
stale DRAM contents (zeros). So `msr sctlr_el1, x0` programmed 0 (MMU stays
off) and `ret` branched to x30=0 with no translation -> silent hang. The
markers A/B/D themselves were Device stores and did reach DRAM.

v3 design (built, awaiting device test):
- A C-callable asm wrapper (`st2_enter`) saves x19-x30 on the **kernel
  stack** with the MMU on, switches TTBR0_EL1 to the identity table
  (`tlbi vmalle1is`), calls the trampoline, restores TTBR0 and the
  registers.
- The trampoline keeps the original SCTLR in **register x20** for the whole
  MMU-off window and restores it from the register before `ret`.
- The only memory the trampoline touches with the MMU off is Device
  (markers) or C-cleaned-to-PoC constants (relocation list, entry, jump_ret);
  no runtime cacheable writes are ever re-read.
- C flushes I-cache (flush_icache_range) and cleans the block to PoC before
  entry; the trampoline still does `ic iallu` at entry.

## st2 v3 milestone and mode-2 bug (2026-12-10 13:23)

- **v3 mode=0 nocopy returned successfully on device** (root window of boot
  32576899): `rc=0`, `st2: markers A=41 B=42 C=<stale> D=44`. The MMU-off
  round trip works with the SCTLR kept in x20 and the callee regs saved on
  the kernel stack by the wrapper before the switch.
- The v2 markers read back through `prd`/ioremap at 0xA00F0000 confirmed the
  v2 analysis: A=0x41, B=0x42, D=0x44 present, C absent.
- **v3 mode=2 hung** (payload executed, then the system died silently). Root
  cause found by disassembly: the payload sets x2=0xCAFEF00D; the trampoline
  return label used x2 for the marker-D store, so it executed
  `str w3,[0xCAFEF00D+24]` with the MMU off. That is an unaligned Device
  access with SCTLR.A=1 -> alignment fault with DAIF masked and no
  translation -> silent hang (watchdog reset ~40 s). Fix: the return label
  now reloads x2=0xA00F0000 before storing marker D.

## Mode 2 verified; mode 1 (PSCI reset) failed; watchdog reset found

- **st2 mode=2 (copy + jump to copied payload + return) succeeded** in the
  13:27 root window (boot 65de8c16):
  `markers A=41 B=42 C=43 D=44`, `copy verify OK`; the payload executed at
  the destination PA and its markers read back through prd/ioremap:
  `+0x20=0xCAFEF00D`, `+0x28=CurrentEL 4 (EL1)`, `+0x30=CNTVCT`.
  (Earlier mode-2 failure was a real bug: the relocation-list source address
  for the first page was `page_to_phys(page)` without the 0xFE0 in-page
  offset, so the destination was filled with 0xCC instead of code.)
- **st2 mode=1 (jump to 0x40080000 + PSCI SYSTEM_RESET) did not reset the
  SoC.** The old kernel kept logging (wlan at +8 s) and the device reset only
  ~40 s later, i.e. via the watchdog, not via our SMC. Marker readback after
  re-root will tell whether the payload ran (magic present) or the jump
  failed.
- The stock kernel does not use PSCI for restart: `drivers/power/reset/
  msm-poweroff.c` sets `arm_pm_restart = do_msm_restart`, which issues a PMIC
  PON hard reset and then `deassert_ps_hold()`. The panic path uses
  `msm_trigger_wdog_bite()` from `drivers/soc/qcom/watchdog_v2.c`:
  **msm-wdt base 0x0B017000**, `WDT0_BITE_TIME` (0x14) = 1, then `WDT0_RST`
  (0x04) = 1 -> immediate bite. DT: `qcom,wdt@b017000`, bark-time 0x2af8,
  pet-time 0x2710, ipi-ping.
- New payload reset for mode 1/T2 recovery: write BITE_TIME=1 and RST=1 to
  0x0B017000 with the MMU off (Device stores). Reboot count at this point: 9.

## T1 COMPLETE: real jump + watchdog-bite reset (2026-12-10 13:33)

Marker readback of the failed PSCI attempt proved the mode-1 payload had run
at 0x40080000: `+0x20=0xCAFEF00D`, `+0x28=4` (EL1), `+0x30=CNTVCT`, and
`+0x38=0x026061A4` - the fallback counter. So the SMC 0x84000009 (PSCI
SYSTEM_RESET) returned without resetting (TZ does not use PSCI for this SoC's
restart), and the CPU then spun until the watchdog.

Switching the payload to the panic-path watchdog bite worked:
`WDT0_BITE_TIME (0x0B017000+0x14)=1`, `WDT0_RST (0x0B017000+0x04)=1`.
The device reset within ~2 s (new boot_id 0f0fd666; reboot #11 logged).
**Full warm-jump chain is now verified**: identity map -> MMU off -> page-list
copy to a destination PA -> branch with x0 -> payload executes at EL1 ->
watchdog-bite reset. No bootloader, no verified-boot involvement, flash
untouched.

## T2 (next): boot the stock kernel Image from the warm jump

Assets (host `/tmp/haret/t2`, device `/data/local/tmp/haret`):
- `Image` - the stock boot.img kernel, uncompressed, truncated to the header
  `image_size` 0x198d000 (26,820,608 B), magic `ARMd`, text_offset 0x80000.
- `t2.dtb` - the live bootloader DTB with:
  - the pstore_mem node **replaced** by `ramoops@86000000` (reg 0x86000000,
    1 MB; record-size 0x40000, console-size 0x80000) inside the existing
    `other_ext_region` (0x83300000..0x86800000), which Android never maps;
  - `/chosen` initrd = 0x9FF80000..+size (inside the old pstore_mem 2 MB
    reserved region, so the old allocator can never hand out those pages);
  - bootargs unchanged (stock, incl. the mdss panel selection).
- `initramfs.cpio.gz` - static init: mknods kmsg/fb0/mmcblk0p55, mounts
  /dev/mmcblk0p55 (cache) rw, dumps /dev/kmsg to /cache/test.log, writes
  /cache/HAret_OK, fills /dev/fb0 (solid + white bar), umounts, reboots.
  This gives a persistent userland proof and the full kernel ring if the
  kernel reaches init.
- `st3.ko` loader: reads the three files into vmalloc buffers, builds a
  per-page relocation list (16-byte ldp/stp copy loop; lengths rounded to
  16), verifies magics, refuses if any source page overlaps the image
  destination (0x40080000), the DTB destination (0x9FF00000), the initrd
  destination (0x9FF80000) or the 2 MB block, then runs the same trampoline:
  copy everything, marker C, `x0 = DTB PA`, x1-x3 = 0, branch to 0x40080000.
  `dry=1` reads/builds/checks and does the MMU round trip without copying.
- Pre-jump: `sync`, hotplug CPUs 1-7 offline (CONFIG_HOTPLUG_CPU=y) so the
  new kernel's PSCI CPU_ON starts them cleanly.
- Recovery: the old kernel's msm-watchdog stays armed; any hang before the
  new kernel's own watchdog driver runs is bitten (~11-40 s). No flash
  writes are performed by the jump itself.

## T2 staging fix (2026-12-10 13:39)

`other_ext_region` (0x83300000..0x86800000) is **not accessible from the
non-secure world**: a prd/ioremap read of 0x86000000 caused an immediate
kernel panic/reboot (XPU or stage-2 protection). So the test kernel's ramoops
was moved back into the accessible pstore_mem region, at its tail:
`ramoops@9ff40000` (256 KB, record-size 0x20000, console-size 0x20000).
Layout inside pstore_mem [0x9FF00000, 0xA0100000):
  0x9FF00000 test DTB (259,649 B, ends 0x9FF3F681)
  0x9FF40000 test ramoops (256 KB) - stock Android console zone is ~8 KB at
             the region start, so the tail is expected to survive a reset
  0x9FF80000 test initrd (17,579 B)
The DTB and initrd destinations are inside the reserved pstore_mem range, so
the old kernel's allocator can never hand out source pages there (the
overlap check in st3 also enforces this).

## T2 attempt 1 (2026-12-10 13:44) and the two fixes

The first real jump ran the st3 loader (dry=0): read Image/DTB/initrd, built
6614 entries, civac'ed the sources, entered the trampoline. The old kernel's
console ends at `st3: entering trampoline (dry=0 ...)` (13:44:15); the device
reset ~11 s later (boot 6b665172). The reset was ambiguous (init reboot or
watchdog), so the next attempt needs the ramoops proof.

Two real bugs found by review:
1. **No civac of the image destination.** st3 cleaned only the *source*
   buffers. The trampoline copies with Device stores (which write DRAM only),
   but the running kernel's dirty D-cache lines still cover the same PAs
   (its .data/.bss). The new kernel would read stale old-kernel data from the
   cache for .data (and its own cache evictions could also write old data
   over the image). Fixed: `civac(__va(IMG_DST), header_image_size)` runs
   before the copy (26.8 MB; must be before, not after, or the clean would
   write the stale data back).
2. **Wrong staged Image.** /tmp/sk.bin (35.8 MB) is actually
   [clean kernel Image 23,211,008 B][appended FDT blobs]; the real
   decompressed boot.img kernel is 23,211,008 B (`/tmp/haret/sk2.bin`) and
   the header image_size 0x198d000 (26,791,936) includes the BSS. The first
   staged file copied 3.6 MB of appended-DTB bytes into the kernel's BSS
   window. The kernel does clear/invalidate its page tables and BSS
   (`__create_page_tables`, `__mmap_switched`), so it was probably harmless,
   but the clean 23,211,008-byte file is now staged (`/data/local/tmp/haret/
   Image`), and the loader copies exactly the header's clamped size (5667
   pages).

## Ramoops in this kernel: no DT support; BlackBerry reset_region_v2

fs/pstore/ram.c in this tree has **no OF support** (no of_match, no
of_property parsing): ramoops_probe() takes `struct ramoops_platform_data`
from pdev->dev.platform_data; the only built-in path is the module-parameter
dummy device. Android's pstore here is wired by
`drivers/staging/bbry/reset_region_v2.c` (compatible
"oem,preserved_reset_region"): it walks the "regions" phandles, and for the
region whose label is **"reset_log"** it fills
  mem_address = reg addr, mem_size = reg size,
  console_size = size/2, record_size = size/4, pmsg_size = size/4
and registers the ramoops platform device (CONFIG_PSTORE_CONSOLE).
The stock reset_log region is 0xFFFFC000, 16 KB (hence the 8 KB
console-ramoops file); the `pstore_mem` DT node is referenced by no driver
(vestigial).

Test-DTB consequence (new layout):
- pstore_mem node deleted;
- reset_log_mem@0 moved/enlarged: reg 0x9FF40000, 512 KB -> console_size
  0x40000 (256 KB), record 0x20000, pmsg 0x20000; the phandle list
  (0x1cb/0x1cc) is unchanged so the BB driver still finds it;
- chosen initrd moved to 0xA0000000 (35,777 B), outside any no-map region so
  the linear map covers it;
- st3 destinations: Image 0x40080000, DTB 0x9FF00000, initrd 0xA0000000.

## T2 attempts 1-3: the stock kernel dies very early

All three real jumps performed the copy and the branch (trampoline markers
A=41 B=42 C=43 at 0xA00F0000 read back), but the new kernel never reached
userland:
- attempt 1 (13:44): no /cache proof (read as root later).
- attempt 2 (13:50): no /cache; the BB reset_log/ramoops at 0x9FF40000 had
  no DBGC signature -> the kernel died before device_initcall.
- attempt 3 (14:06): added `ramoops.*` module-parameter logging (the dummy
  ramoops device is created at postcore_initcall, much earlier than the BB
  driver); the evidence read was lost to root-window instability, then the
  phone ended in fastboot and the user rebooted it (fresh boot likely
  cleared DRAM). `fastboot getvar security` still says `enabled`.

DTB checks done host-side (no smoking gun):
- /sys/firmware/fdt (live DTB) vs the pristine DTB in the boot.img's
  appended table (f01, 259,975 B): the pristine has /memory reg = <0 0 0 0>
  and zero reset-region regs; LK patches memory/cmdline/initrd/reset regions
  at boot. So the live blob is the only valid base, and the dtc round-trip
  reproduces it with only the intended changes.
- The bootargs are parsed in start_kernel before rest_init, so
  `ramoops.mem_address=0x9ff40000 ...` does configure the built-in ramoops
  dummy device at postcore_initcall.
- t2b DTB prepared: live DTB + a new reserved `haret_log@9ff40000` node
  (stock pstore_mem and reset_log untouched) + ramoops params + initrd at
  0x43080000. Used for the next attempt to isolate our DTB edits.

Incident: after ROOT at 14:27 the device dropped off adb and the user put it
in fastboot; `fastboot reboot` restored Android (boot_completed=1).

## BREAKTHROUGH (2026-12-10 22:50): it was the stale msm-watchdog

Built our own kernel from abY299 with the vendor config (GCC 11; fixes: BIDE/
camera/synaptics/trace include paths in KBUILD_CPPFLAGS, CONFIG_NO_ERROR_ON_
MISMATCH=y) and **survivable stage markers** in pstore_mem (0x9FF00000,
no-map, untouched by Android; markers written via early_ioremap after
setup_arch and via ioremap after mm_init, Device writes so they persist).

Marker kernel jump (22:44), read back at 0x9FF00000 after the reset:

    slot0 = 0x4841524500000001  (after early_ioremap_init; FDT parsed)
    slot1 = 0x4841524500000002  (end of setup_arch / paging_init)
    slot2 = 0x4841524500000003  (after mm_init)
    slot3 = 0x4841524500000004  (start_kernel complete, pre-rest_init)
    slot4 = 0x4841524500000005  (early_initcall ran)

So the kernel is NOT dying early: it runs through the whole start_kernel and
enters the initcalls. The device reset ~8-10 s after the jump is the **stale
msm-watchdog** armed by the previous kernel (BARK_TIME ~10.98 s, BITE +3 s,
WDT_HZ=32765): the old bark/bite handlers died with the old kernel, and the
new kernel only takes the WDT over once its own watchdog driver probes.
Earlier T2 "early deaths" and the fastboot/charging-screen resets are the
same thing.

Fix in the st3 trampoline (MMU off, Device stores, same as the mode-1 payload
which already proved WDT MMIO works with the MMU off):
  WDT0_BARK_TIME (0xB017000+0x10) = 0x001DFFCC  (~60 s at 32765 Hz)
  WDT0_BITE_TIME (+0x14)          = 0x001F7D43  (~63 s)
  WDT0_RST (+0x04) = 1 (pet)
giving the new kernel ~63 s to reach its own watchdog driver; if it really
hangs, the bite still recovers automatically. Next: marker kernel + extended
WDT -> expect the initramfs init (flashing fb + /cache/HAret_OK + test.log).

Marker helper: init/haret_mark.c + calls in arch/arm64/kernel/setup.c
(after early_ioremap_init, before early_ioremap_reset) and init/main.c
(after mm_init, before rest_init, early_initcall).

## WDT extension did not reach init; next: smp_init vs driver

With the 60 s WDT deadline the marker kernel still did not reach the
initramfs (/cache empty after the reset). The kernel does enter the initcall
phase (marker 4 = early_initcall), so the hang is later: either smp_init
(PSCI CPU_ON of the CPUs we offlined) or a driver initcall before postcore.
Note: arm64's __cpu_up has a 1 s timeout per CPU, so smp_init itself should
complete in <=7 s even if the secondaries fail; a driver hanging in the
pre/postcore levels before the ramoops dummy device registers is the more
likely case.

Next build adds markers 5 (after smp_init) and 6 (after do_basic_setup) and
the next test uses the t2c DTB (ramoops params at 0x9FF40000, loglevel=7
ignore_loglevel), so if postcore is reached the console log itself shows the
hanging driver; if marker 5 is missing the hang is inside smp_init.

Incident: at ~23:10 the phone dropped off USB entirely (lsusb shows no
BlackBerry; host USB otherwise fine), most likely a reset into the offline
charger UI as seen before. A watcher waits for it to come back; only a power
button press by the user can recover it if it stays in the charger UI.

## ROOT CAUSE FOUND (2026-12-11 00:07): the hang is smp_init

Markers after the t2c jump (60 s WDT):
  slot4 = 0x4841524500000005 (early_initcall) present
  slot5 = 0 (marker right after smp_init in kernel_init_freeable) ABSENT
  slot6 = 0 (after do_basic_setup) absent
Ramoops at 0x9FF40000 still no DBGC -> never reached postcore.

So the kernel completes start_kernel, enters kernel_init and hangs inside
**smp_init()**, i.e. the PSCI CPU_ON bring-up of the secondary CPUs that the
old kernel had offlined (PSCI CPU_OFF) before the jump. arm64's __cpu_up has
a 1 s completion timeout per CPU, yet the whole thing still does not return
within ~60 s (the extended WDT then bites). The per-CPU timeouts either do
not cover the hang (firmware never returns from SYSTEM/CPU_ON SMC) or the
bring-up path wedges elsewhere.

Consequences and next tests:
- t2d DTB = t2c + `nosmp maxcpus=1` (pushed to the device): no secondaries,
  smp_init returns immediately. If the kernel then reaches the initcalls and
  the initramfs, we have a working (uniprocessor) soft boot; SMP bring-up
  becomes a separate problem (TZ/PSCI CPU_ON after a warm jump).
- If t2d also stops before postcore, the next step is a ramoops at an earlier
  initcall level plus per-initcall markers.

## nosmp test ambiguous; finer instrumentation (2026-12-11 00:5x)

After the t2d (`nosmp maxcpus=1`) jump the markers read back as slots 0-4
present, slots 5/6 zero - BUT the magic values are constant, so the page may
simply be the previous run's leftovers (the nosmp kernel may not have written
anything). Need a discriminator.

Added to the marker kernel:
- `haret_mark_cur(fn)` - a persistent ioremap of 0x9FF00000 whose slot 7
  (offset 0x38) is written with the address of the initcall function right
  before each `fn()` in do_one_initcall() and cleared after it. If the kernel
  hangs inside an initcall, slot 7 holds that function's address, resolvable
  from System.map. This pinpoints the hanging initcall exactly (smp_init or a
  driver or an early_initcall).
- slot 5 = marker after do_pre_smp_initcalls() (whole early level done)
- slot 6 = marker after smp_init()
- prw.ko: zeroes the 0x9FF00000 page via ioremap before a jump, so any marker
  present afterwards is definitely from that run.

Next short session: prw (zero) -> jump t2d (nosmp) -> read slots 0-7; then the
same with t2c (SMP) if needed.

## DEFINITIVE: the warm-jump hang is msm_protect_kernel's TZ SMC

The slot-7 hook (address of the initcall being executed, written by
do_one_initcall) read back after the nosmp jump:

    slot7 = 0xffffffc0015db750 -> msm_protect_kernel (drivers/soc/qcom/
            kernel_protect.c, early_initcall(msm_protect_kernel))

msm_protect_kernel() asks TZ via scm_call2(SCM_SVC_MP, KERNEL_PROTECT_MPU)
to MPU-protect the kernel text range [__pa(_stext), __pa(_etext)]. On a warm
jump the TZ already protects the old kernel's text at exactly these physical
addresses, and this SMC never returns -> the early initcall never completes
-> the extended watchdog bites. This explains every earlier "silent early
death" of both the stock and our rebuilt kernel (slots 5/6 were always zero
because the hang is in the early level, before smp_init - hence nosmp did not
help).

Fix for our own kernel (custom kernel is the goal): in kernel_protect.c,
msm_protect_kernel() returns 0 immediately, skipping the TZ call. The
bootloader verification already happened; the runtime MPU protection is not
needed for the test kernel. Rebuilt (Image 24,772,608 B, 12:20).

Decisive test executed 12:34:03 with the patched kernel, t2d (nosmp) DTB,
markers zeroed by prw first, 60 s WDT. Phone was disconnected before the
readback; next session reads slots 0-7, the t2c/t2d ramoops console at
0x9FF40000/0x9FF80000 and /cache. Expected now: slot5 present (early level
done), slot6 present (nosmp smp_init), and either the initramfs init
(/cache proof) or slot7 = the next hanging driver's address.

## Next blocker after kernel_protect: SMSM early callback (queue_work) crash

Console/ramoops from the decisive nosmp test (patched kernel, slots 0-6 all
present, ramoops alive) showed a kernel panic with this call chain:

  get_work_pool+0xc <- queue_work_on+0x44 <- smsm_cb_snapshot
  <- smsm_irq_handler <- smsm_post_init <- msm_smsm_probe
  <- platform_drv_probe <- of_platform_populate <- arm64_device_init

smsm_post_init() (drivers/soc/qcom/smd.c:3032) calls smsm_irq_handler(0,0)
manually. The handler checks smsm_info.state read from SMEM: on a cold boot
the state is empty ("<SM NO STATE>") and it returns; on a warm jump the old
OS's SMSM state is live, so it takes the full path into smsm_cb_snapshot()
-> queue_work(smsm_cb_wq,...) at this very early arch_initcall point, which
faults inside the workqueue code (data abort in get_work_pool).

Fix (our kernel): comment out the manual `smsm_irq_handler(0, 0);` in
smsm_post_init. Real SMSM interrupts still drive the state machine after
boot; only the early poll is skipped. Rebuilt (Image 24,772,608 B, 13:45).

Passport project lessons (see /tmp/bb-research, docs/how-it-works.md):
- TZ has its own watchdog kicked by BB10's bide process every 8 min; a warm
  hand-off must keep kicking it (counter+token from a per-device secret P) or
  TZ resets the phone 2-10 min later. Our KEYone's BIDE TA is the analogue.
- Parked CPUs cannot be restarted by the usual method after a hand-off; the
  Passport uses a spin table instead of PSCI (our smp_init issue).
- Their trampoline disables WDT (EN=0), quiesces the GIC (DIST/CPU_CTRL=0),
  stops the USB controller (DMA could corrupt the new kernel's RAM), does two
  cache clean+invalidate passes around SCTLR.C/I, TLBI/I-cache/BP, then
  SCTLR.M=0 from an identity page.
- TZ calls may be refused after a hand-off; probes must tolerate that.

## Placement lottery and pstore_mem destinations

The loader's source pages come from vmalloc; on some runs a source page lands
inside the DTB/initrd destination window (0x42F00000 / 0x43080000) and the
overlap check aborts with -EINVAL ("source page ... overlaps a
destination/block") - correct and safe, but the jump is lost. One t2e run
passed the check yet died inside setup_arch (slot 0 only, slot 1 missing),
so placement of the destinations in ordinary RAM was also a boot hazard.

Fix: put the DTB and initrd back into the old kernel's pstore_mem range
(0x9FF00000 / 0x9FF80000). In the OLD DTB that range is no-map, so the old
allocator can never hand out source pages there (no overlap possible); in the
TEST DTB (pstore_mem node removed) it is normal RAM, so the new kernel maps
it linearly and auto-reserves the FDT/initrd ranges. t2f = t2e (rpm-smd
disabled, nosmp, ramoops params) with chosen initrd 0x9FF80000; st3 rebuilt
with DTB_DST=0x9FF00000, RD_DST=0x9FF80000.

Also: the RPM device (qcom,rpm-smd, channel rpm_requests) was disabled in
t2e/t2f because msm_rpm_dev_probe -> smd_named_open_on_edge was the
deterministic crash ("bad PC value") in the deferred probe after the SMSM
fix. The RPM (clocks/regulators) is not needed to reach the initramfs.

## Layout collision found and fixed (t2g)

The t2f run exposed two collisions inside pstore_mem:
- the marker page 0x9FF00000 was also the DTB destination (the DTB magic was
  visible at 0x9FF00000 and the kernel's own marker writes had been
  overwriting the FDT header), and
- the initrd destination 0x9FF80000 was exactly the ramoops console zone
  (zones at 0x9FF40000 + 0x80000 = console from 0x9FF80000).

Clean layout (all inside the old kernel's no-map pstore_mem, so the old
allocator never places source pages there):
  0x9FF00000  marker page, 4 KB  (reserved in the test DTB as haret_mark@9ff00000, normal memory)
  0x9FF40000  ramoops / haret_log, 512 KB (console zone at 0x9FF80000)
  0xA0000000  DTB (259,955 B)
  0xA0040000  initrd (35,823 B)
st3 rebuilt with DTB_DST=0xA0000000, RD_DST=0xA0040000; test DTB t2g =
t2f + chosen initrd 0xA0040000 + the marker-page reservation.

## DWC3 reset hazard and the hung device (2026-12-11 ~19:00)

The st3 variants with the trampoline DWC3 GCTL.CoreSoftReset (and GIC
quiesce) were used from the 16:27 test on. After the 18:55 sanity jump (t2d
pairing, DTB 0x42F00000 / initrd 0x43080000, that st3 still had the GIC/DWC3
writes) the phone came back with adbd unresponsive: USB enumerates
(0fca:8042) but `adb shell`/`adb reboot` hang and the device is "offline".
It did not recover via the TZ/BIDE watchdog for >30 min. Likely the DWC3
CoreSoftReset left the controller/PHY in a state that the SoC warm reset
does not clear; a full power cycle is needed.

Action: st3 reverted to the plain trampoline (no GIC/DWC3 register writes),
t2d pairing rebuilt and ready. The next session after the power cycle is:
1) sanity: plain st3 + t2d DTB -> read slots (expect 0-6) and the trampoline
   markers at 0xA00F0000;
2) t2h = t2d + rpm-smd status=disabled (same DTB/initrd addresses, no
   haret_mark node) -> read slots + ramoops console + /cache.

Open puzzles to resolve after the phone recovers:
- the t2g DTB copied to 0xA0000000 read back as garbage while the initrd
  copied to 0xA0040000 was intact (same copy loop) - and the t2g kernel died
  before the setup_arch marker, i.e. in FDT verification;
- the t2f DTB copied to 0x9FF00000 parsed fine (slot 0 present), so the
  pstore_mem copy path itself works.

## State while the phone needs a power cycle (2026-12-11 20:40)

- The phone is hung: USB enumerates (0fca:8042) but adb is "offline";
  `adb shell`/`adb reboot` hang; no recovery via the TZ/BIDE watchdog for
  >90 min. It needs a physical power cycle.
- Ready on the host:
  - marker kernel rebuilt with two extra setup_arch markers:
    slot8 = after parse_early_param(), slot9 = before arm64_memblock_init()
    (Image 24,756,224 B, 20:11); prw/zero scripts updated to zero 128 B.
  - plain st3 (no GIC/DWC3 register writes; DTB_DST=0x42F00000,
    RD_DST=0x43080000) built and staged for push.
  - test DTBs: t2d (known-good baseline), t2h (t2d + rpm-smd disabled).
- Resume plan after the power cycle: push Image + plain st3 + t2d, sanity
  jump, read slots 0-9 and 0xA00F0000, then t2h.

## Sanity jump 2026-12-11 21:13 with the PLAIN trampoline (no DWC3/GIC writes)

Configuration: marker Image (24,756,224 B, slots 0-9 incl. setup_arch
markers), plain st3 (DTB_DST=0x42F00000, RD_DST=0x43080000), t2d DTB
(rpm-smd enabled), prw zeroed 128 B of the marker page first, CPUs 1-7
offlined. Root at 21:12:58, insmod at 21:13:08; the root shell died at
21:13:16 (8 s), i.e. the old kernel did die (the jump happened).

After the jump the phone re-enumerated (0fca:8042) but adb stayed
"offline": `adb shell`, `adb kill-server` + restart, `adb reconnect` all
failed; at 21:21 the USB device disappeared entirely (reset/re-enum
cycling). This is the SAME wedge as the DWC3-reset runs, although this st3
contains NO DWC3/GIC register writes -> the wedge is NOT caused by
GCTL.CoreSoftReset. It is a property of the reset/boot path after a warm
jump (or Android failing to come up), and it needs either a long wait or a
power cycle.

The 21:13 markers/console therefore could not be read yet. The phone needs
to come back on USB with adb; then: prd 0x9FF00000 len=128, prd
0xA00F0000 len=64, prd 0x9FF80000 len=64, /cache, then t2h.

### UPDATE 21:23: the "offline wedge" was FASTBOOT (0fca:8040), not a dead adb

At 21:23:48 the phone re-enumerated as 0fca:8040 and `fastboot devices`
listed it (serial 1164199050). So after the 21:13 jump crash the phone did
reset and ended in LK fastboot; the earlier "adb offline" entries were the
transition (the old adb entry went offline, the USB device then vanished at
21:20, and LK raised the fastboot gadget). `fastboot reboot` (21:23:53)
returned it to Android. No physical power cycle was needed.

Lesson: after a crash reset expect the phone in fastboot; recovery is
`fastboot reboot` + re-root, fully automatable. The previous "DWC3
CoreSoftReset poisoned the PHY, power cycle needed" theory must be
re-examined: those incidents may also have been fastboot/transition states.

## READBACK of the 21:13 sanity run (2026-12-11 21:30, root via kgsl_auto)

Markers at 0x9FF00000 (all present, little-endian u64, "HARE" high word):
  slot0 0x4841524500000001   slot1 0x...0002   slot2 0x...0003
  slot3 0x...0004           slot4 0x...0005   slot5 0x...0006
  slot6 0x...0007           slot7 0xffffffc00052d850 (deferred_probe_initcall)
  slot8 0x4841524500000008  slot9 0x4841524500000009  (new setup_arch markers OK)
Trampoline 0xA00F0000: A=0x41 B=0x42 C=0x43 (copy ran, branch taken). The
payload area 0xA00F0020 still holds the old st2 mode-2 leftovers
(0xCAFEF00D, CurrentEL=4, counter 0x3fa), untouched by st3.

The pstore_mem reservation in t2d is 0x9FF00000 + 0x200000 (2 MB), no-map,
so it covers both the marker page and 0xA00F0000 -> that is why the old st2
bytes and the A/B/C markers survive Android boots (Android reserves it).

Console ring at 0x9FF80000 (start=0x96bd, size=0x3fff4, DBGC) is entirely
the tail of a watchdog bark IRQ dump from THIS run:
  "Watchdog bark! Now = 632.460341", "Watchdog last pet at 621.460057",
  "cpu alive mask from last pet 0", "Causing a watchdog bite!"
i.e. the marker kernel hung in deferred_probe_initcall but its
watchdog_kthread (SCHED_FIFO, pet_timer) kept petting until 621 s; the bark
came 11 s later and the bite reset the phone into fastboot at 21:23:48
(= 632 s after the jump). So a failed jump costs ~10.5 min before recovery,
not 60 s: the trampoline's WDT extension is irrelevant once the new kernel's
own msm_watchdog driver probes. /cache was empty (initramfs never ran).

Next test: t2h (t2d + qcom,rpm-smd status="disabled") pushed as t2.dtb,
markers zeroed with prw, jump 21:31:59 (shell died 21:32:05). Watching for
either an early Android reboot (~21:32:20, would mean /init ran) or a hang
until ~21:42-43 and fastboot.

## t2h TEST #1 (21:31:59): died in arm64_memblock_init, /cache empty

Readback at 21:39 (root): markers = slot0, slot8, slot9 present; slots 1-7
ZERO. setup_arch order (setup.c): slot0 after early_ioremap_init, slot8
after parse_early_param, slot9 after efi_init and BEFORE
arm64_memblock_init; slot1 after paging_init/relocate_initrd/kasan_init/
request_standard_resources. So the t2h kernel died between slot9 and slot1
(arm64_memblock_init .. request_standard_resources) - NOT at deferred_probe.
The ramoops console header was byte-identical to the 21:30 read
(start=0x96bd, size=0x3fff4), i.e. this run never reached postcore_initcall.
/cache still empty. The phone still came back to Android by 21:33 (boot_id
d9ef870e) - a quick reset/panic recovery, not the 632 s hang.

Root cause (best theory, consistent with the t2g garbage-DTB puzzle): st3
civac'd the IMAGE destination but NOT the DTB/initrd destinations. The old
kernel (right after the kgsl 48 MB cache-churn exploit) can hold dirty cache
lines over 0x42F00000/0x43080000; the trampoline writes DRAM only (Device
stores, MMU off), so the new kernel's early cacheable reads see the old
kernel's stale lines. The FIRST FDT scan (setup_machine_fdt: header, root,
/chosen, /memory) reads only the beginning of the blob, so slot0 passes;
early_init_fdt_scan_reserved_mem() inside arm64_memblock_init walks the WHOLE
blob (and re-reads fdt_totalsize) and hits the polluted pages -> garbage
reserved-memory/memblock state -> crash before slot1.

Fix: civac((void *)__va(DTB_DST), round64(dtb_len)) and
civac((void *)__va(RD_DST), round64(rd_len)) BEFORE the trampoline copy, next
to the existing IMG_DST civac. st3 rebuilt (409036 B signed) and pushed;
t2h re-jumped at 21:41:01 (shell died 21:41:07).

## t2h TEST #2 (21:41, fixed st3) 2026-12-11 23:40 readback: SUBSYS reached

Markers (read at 23:40, root via kgsl after the phone came back):
  slot0..slot6  0x4841524500000001..0007  ALL PRESENT
  slot7  0xffffffc0015dbc6c = regulator_fixed_voltage_init (subsys_initcall)
  slot8..slot9  0x...0008/0x...0009
So the civac fix works completely: whole setup_arch + mm_init + rest_init +
early level + pre-SMP + smp_init done; the kernel then hangs at the fixed
regulator initcall. Console 0x9FF80000 (start moved to 0x36c6 -> the ring is
this run's log): "Watchdog bark! Now = 11.215893", "Watchdog last pet at
0.215555", then a huge flood of handle_bad_irq dumps for "irq 6" whose desc
handle_irq is msm_gpio_irq_handler, action nil. pet stopped at 0.215 s and
the hardware barked at 11.2 s -> bite (quick reset this time).

Interpretation: virq 6 is the TLMM summary IRQ (SPI 208 gets a dynamically
allocated low virq on this vendor GIC irq domain; stock /proc/interrupts
shows the same dynamic numbering). After a warm jump the OLD kernel leaves
some GPIO (touch?) enabled/pending; the summary IRQ is level-triggered, so
the new kernel's chained handler runs with enabled_irqs empty, calls
handle_bad_irq -> printk flood that starves the boot (the RT watchdog
kthread stops petting). The initcall "hang" is the storm, not fixed.c.
(The 21:13 t2d run did not hit it because its DTB copy was partially
cache-poisoned - the pinctrl node was mangled; the t2h run is the first with
a fully clean FDT.)

Fix (kernel): in drivers/pinctrl/qcom/pinctrl-msm.c msm_gpio_init(), before
gpiochip_set_chained_irqchip(), loop over all groups, ack the status bit and
clear intr_enable_bit in intr_cfg_reg, then bitmap_zero(enabled_irqs). This
reproduces the cold-boot state (all GPIO IRQs masked) on a warm jump.
Rebuilding the kernel Image now (23:42, kbuild6.log).

## pinctrl fix build (23:49) and jump attempt

Kernel rebuilt with the guarded GPIO-IRQ mask patch (skip groups with
intr_cfg_reg==0: the SDC_QDSD groups carry intr_enable_bit=-1 and register 0
is pin0's ctl reg). Build needed CONFIG_NO_ERROR_ON_MISMATCH=y on the make
command line (it is not in .config):
  make -j8 ARCH=arm64 CROSS_COMPILE=aarch64-linux-musl- \
       CC=aarch64-linux-musl-gcc HOSTCFLAGS=-fcommon LOCALVERSION= \
       CONFIG_NO_ERROR_ON_MISMATCH=y Image
Image 24,772,608 B (23:49). The phone rebooted on its own ~23:49 (the stock
Android seems to panic every ~10-30 min after each root window - likely the
KGSL state left by the exploit; work fast after rooting). adb came back at
23:54:01; /tmp/full_jump.sh pushes the new Image + t2h and jumps.

## Jump 00:04:58 with build #9 + pinctrl fix: kernel DID NOT RUN (all markers zero)

prw zeroed the marker page at 00:04:57 (confirmed by its own printk); the
jump ran (root shell died 00:05:05 after a 7 s copy). Readback at 00:18 on
the next Android boot: slots 0-15 ALL ZERO, trampoline A/B/C unchanged
(0x41/0x42/0x43 - not zeroed this time), console header unchanged
(start=0x36c6, still the 21:41 bark log), /cache empty. The phone reset
~25-30 s after the jump (next boot uptime says the Android boot started
~00:05:37) and was clean-booted again at 00:12:23 by Android itself.
=> build #9 (23:49:46, image_size 0x1b07000) never reached setup_arch's
first marker. The file on the device md5-matches the host build
(c3e7bd50...), the st3 civac fix is the same that worked at 21:41, the
t2h DTB md5 matches.

Diagnosis plan: rebuild with two ultra-early markers in head.S:
 - slot 12 (0x9FF00060) written at ENTRY(stext) with the MMU off
   (Device store straight to DRAM, magic 0x48415245000000E0);
 - "HARETEST" (0x5453455445524148) written at __mmap_switched through the
   FDT 2 MB early linear window VA 0xffffffc002eff000 (PA 0x42eff000 -
   inside the block create_block_map maps for the FDT) + dc civac.
Also zero 0xA00F0000 before the next jump so trampoline A/B/C are fresh.
If slot12 appears but HARETEST does not, the failure is between stext and
__mmap_switched (page tables/MMU). If neither, the image is not executing
at all (loader/entry/consistency problem).

## Jump #10 (01:08:00): stext marker PROVES the image executes

Build #10 (00:24:49, head.S stext marker + __mmap_switched HARETEST marker),
same st3/t2h, both marker pages zeroed at 01:07:58-59. Jump 01:08:00, shell
died 01:08:06. Readback at 02:02 (root on a later boot):
  slot12 (0x9FF00060) = 0x48415245000000E0  <- stext marker PRESENT
  slots 0-9 = 0 (setup_arch never reached)
  trampoline A/B/C = 0x41/0x42/0x43 present (copy + branch done)
  console unchanged (0x36c6/21:41 log), /cache empty.
The HARETEST value at PA 0x42EFF000 was NOT found at 02:02 - but that page
is ordinary RAM and Android had reused it, so it proves nothing. There is
NO reserved no-map region below 0x83300000 in the stock DTB (all preserved
regions are in the second bank), so a preserved post-MMU marker needs an
early page-table hack in head.S or an in-run flag surfaced at slot0 time.
The reset_log at 0xFFFFC000 is another DBGC ring with binary (ECC?) data.

So: the loader works, the image entry executes, and the kernel dies
somewhere between stext and setup_arch's first marker. Candidates:
preserve_boot_args/el2_setup/vet_fdt, __create_page_tables, __cpu_setup,
__enable_mmu, __mmap_switched, or setup_machine_fdt panicking on a bad FDT.

Note the run-to-run difference: the 21:13 and 21:41 successes jumped 10 s /
1.5 min after the root window; the 00:04 and 01:08 failures jumped 2 s after
it (kgsl exploit cache churn / GPU DMA still active?). Tested a "patient"
jump at 02:05:05 with 60 s settle after root (same build #10, t2h).
If it fails again: add MMU-off markers at the end of __create_page_tables
(slot13, 0x...CA) and at __enable_mmu entry (slot14, 0x...EE) to bisect the
remaining window.

## FOUND: the head.S HARETEST marker VA was mis-encoded (builds #10/#11)

Jump #11 readback (03:37): slot12=E0, slot13=CA, slot14=EE all present ->
entry, page tables and the MMU switch are reached; slot0 still zero. So the
death is after __enable_mmu. The suspect is the very first thing that runs
there: my HARETEST marker at __mmap_switched. It built the VA as
0xffffc002_eff00000 instead of 0xffffffc0_02eff000 (movz/movk digit
confusion: I used 0xEFF0<<16 + 0xC002<<32 instead of 0x02EF<<16 +
0xFFC0<<32). The store runs with the MMU on to an unmapped VA -> translation
fault -> panic, before BSS clear/start_kernel. That fully explains #10/#11.
The slot13/14 markers (MMU off, PA 0x9FF00000) were unaffected.

Also learned: head.S adrp trick - adrp resolves to the physical address
while the MMU is off (PC=PA), so __PHYS_OFFSET=0x40000000 and the FDT
window VA is __va(0x42E00000)=0xffffffc002e00000. Fixed the constant; build
#12 rebuilt.

New st3 (409100 B signed) also sums the copied DTB (1 KB, slots 10/11 of
the trampoline page 0xA00F0000+0x50/0x58) and Image (256 B) at branch time:
expected DTB sum 0x2fce159db3e2b8c7, IMG sum of build #12 to be computed.
Zero 0xA00F0000 with len=128 so the sums show this run.

## Jump #12 (03:42:48, fixed HARETEST VA) and root-window trouble

Build #12 (03:42:37, md5 cb4af761..., IMG 256B sum unchanged 0x17b994c37a71cce8)
pushed and jumped at 03:42:48 (markers zeroed at 03:42:47, trampoline page
now zeroed to 128 B so the st3 checksum slots 0xA00F0050/0x58 are fresh).
Android came back with boot_completed 03:43:57 - consistent either with a
quick crash reset or with the initramfs rebooting.

The KGSL root exploit then became unreliable: the 03:43 boot failed to root;
/tmp/rootscan_state had advanced to "0 12" (phase 12 = bands exhausted), so
kgsl_auto.sh now exits instantly without scanning. The successful roots
earlier tonight happened at phases 9/10. Fix: delete /tmp/rootscan_state and
reboot (the KGSL layout is re-randomized per boot); a 5-attempt retry loop is
running. Readback is still pending - the decisive data are slots 0-9 (did
build #12 reach setup_arch now?), slot7 (next hang), the st3 checksums at
0xA00F0050/0x58 (DTB expected 0x2fce159db3e2b8c7, IMG 0x17b994c37a71cce8)
and /cache (HAret_OK + test.log = initramfs ran).

## Jump #13 (11:24:29): kernel now reaches setup_arch; dies in memblock/paging

Build #13 adds: (a) an early page-table mapping for PA 0x9fe00000 (2MB) at
VA 0xffffffc05fe00000, reusing the same PMD table page as PGD[0x100] (the
PGD[0x101] entry points to it; alloc_init_pmd overwrites section entries, so
map_mem later tolerates it); (b) MMU-on markers MSW (slot 0x78) and H2 (0x80)
written through that mapping at __mmap_switched + the HARETEST store; (c) C
markers via haret_mark_map(): SK (0x88, first thing in start_kernel), D1
(0x90, setup_arch entry), D2 (0x98, after setup_machine_fdt), D3 (0xA0,
after early_fixmap_init), D4 (0xA8, after early_ioremap_init).

Readback at 11:31 (root on phase 8, try 1):
  slot0=0x...0001, slot8=0x...0008, slot9=0x...0009; slots 1-7 ZERO
  MSW=0x...5A5A, H2=0x...3248, SK=0x...4B53, D1=0x...3144, D2=0x...3244,
  D3=0x...3344, D4=0x...3444 (ALL present)
  trampoline checksums: DTB 0x2fce159db3e2b8c7 (expected), IMG matches.
So: the loader, MMU switch, start_kernel, setup_machine_fdt and both fixmap
initialisations are all OK; the death is between slot9 (after efi_init,
before arm64_memblock_init) and slot1 (after paging_init/relocate_initrd/
kasan_init/request_standard_resources). Build #14 adds A9 (0xB0, after
efi_init), B1 (0xB8, after arm64_memblock_init), B2 (0xC0, after
paging_init), B3 (0xC8, after relocate_initrd), B4 (0xD0, before slot1).
Jumped at 11:32:5x.

## Stochastic early deaths explained? Page tables sat past the old kernel's end

/proc/iomem of the stock Android kernel (root): Kernel code 0x40080000-
0x4142bfff, Kernel data 0x414cd000-0x41a0cfff -> the previous kernel's
reserved image ends ~0x41a0d000. Our marker kernel builds have _end =
0x41b07000 and, per the vendor linker script, idmap_pg_dir/swapper_pg_dir
were placed AFTER .bss, i.e. at the very END of the image
(0x41b01000-0x41b07000) - inside RAM the OLD kernel treated as free
(page cache/slab/DMA buffers). A single stray DMA write there corrupts a
page-table page and kills the kernel at a random later point - matching the
run-to-run variation (#12 died before slot0, #13 after slot9, #14 before
setup_arch, with identical copies verified by the st3 checksums).

Mitigation (build #15): moved the idmap/swapper pgdir block BEFORE
BSS_SECTION in arch/arm64/kernel/vmlinux.lds.S. New layout: _edata
0x41820000, page tables 0x41820000-0x41827000 (inside the old kernel's
reserved region), __bss_start 0x41827000, _end 0x41b86b0c. The .bss tail
still extends ~1.7MB past the old kernel's end, but the critical page
tables are now safe. Image 24,772,608 B (11:48), image_size 0x1b06b0c.
Waiting for a KGSL root window (phase 8) to jump it - the forge is losing
its race on the current boots ("orphan page0 magic MISMATCH", tracked=0),
which the exploit retries with reboots.

## KGSL root recipe that works when kgsl_auto keeps failing (2026-12-12)

After jump #14 the kgsl_auto.sh loop failed 10+ times in a row: the forge
step lost its race ("orphan page0 magic MISMATCH", tracked=0x0/0xb0400000)
and the script retries the same window forever (early death path). Manual
test on the SAME boot after the phone had been up ~10 min (and after killing
the ~200 parked rootscan kids) worked on the first attempt:
"[1v] orphan page0 magic via v1 = 0xcafed00d OK", full scan, "[R] child got
uid 0". So the working recipe is:
  1. boot Android, let it settle a minute or two;
  2. kill the parked kids (ps | grep kgsl-a64, wchan hrtimer_nanosleep);
  3. adb shell 'nohup env ALIAS=1 START=0x90000000 END=0xB0000000
     /data/local/tmp/kgsl-a64-rootscan > /data/local/tmp/exp.out 2>&1 &';
  4. poll the root shell (kone.py --check) until uid 0.
The kgsl_auto reboots-prefixed tries seem to run too early / with a bad
allocator state; the memory-gate script runs but does not guarantee the win.

Also: build #15 (pgdir before .bss) jumped at 12:35:32 after a manual root;
readback via the same recipe is running.

## Jump #15 (12:35:32): reaches paging_init; shared-PMD aliasing was the bug

Readback at 12:37 (manual root recipe): all markers through A9 (0xB0) and
B1 (0xB8, after arm64_memblock_init) present; B2 (0xC0, after paging_init)
absent. So the pgdir relocation worked (memblock passed, unlike #13/#14) and
the death is inside paging_init -> map_mem.
Root cause: the marker-region mapping added in #13 pointed PGD[0x101] at the
SAME PMD table page (page2) used by PGD[0x100]. map_mem for the second bank
(PA 0x80000000+) walks slot 0x101 and overwrites page2[0..], which is also
the kernel image's PMD entry (page2[0] = PA 0x40000000 block) -> the kernel's
own linear mapping is remapped to the wrong PA and the fetch/data aborts.

Fix (build #16): give the marker region a PRIVATE PMD table.
 - SWAPPER_DIR_SIZE += PAGE_SIZE (kernel-pgtable.h) -> swapper_pg_dir gets a
   spare third page.
 - head.S: build PGD[0x101] manually (index = (VA>>30)&0x1ff, descriptor =
   page3|3) and create_block_map into page3; no create_pgd_entry sharing.
Jumped at 12:41:42 on a live root window (Image md5 1a32add9...).

## Build #16 (12:41:42): reaches arm64_device_init; console log works!

Private-PMD fix in place. Readback: ALL markers present including B2/B3/B4
(paging_init, relocate_initrd, request_standard_resources done) and slots
0-6, 8, 9; slot7 = 0xffffffc0015b4944 = arm64_device_init (arch_initcall_sync,
of_platform_populate). The ramoops console at 0x9FF80000 now contains the NEW
kernel's boot log (start=size=0x44bb): Linux 3.18.71-perf #16, Machine
"MSM 8953 BBB100 V1", reserved regions listed, ramoops attached at
0x9ff40000, console[pstore-1] enabled, up to "cpuidle: using governor
ladder" (core_initcall) and then silence -> death inside
of_platform_populate (platform_device_add triggers the driver probe of a DT
node). /cache still empty.

Build #17 added an OF trace (pr_info "HARET OF: create <node>" in
of_platform_bus_create) and A7/A8 markers around arm64_device_init. Run #17
died earlier (before setup_arch) - the stochastic early death persists.
Re-jump of #17 also failed to get root windows reliably.

## Build #18 (12:54): WiFi stack removed to shrink below the old kernel end

Root cause theory for the stochastic deaths: memory our image occupies past
the OLD kernel's reserved end (0x41a0d000 per /proc/iomem) is old-free RAM
that the modem/ADSP/GPU DMA can still write into after the warm jump.
Page tables were moved safe earlier (#15); the BSS tail remained. Build #18
disables the built-in WiFi stack (CONFIG_WLAN, CFG80211, WCNSS, ATH; the
stock Android has these as modules - its kallsyms shows [wlan]):
file 24,223,232 B (0x171a000), image_size 0x1a812ac, _end PA 0x41b012ac -
still ~0x742ac (~475KB) past the old kernel's end, but 4x smaller exposure.
It also carries the OF trace and A7/A8 markers. IMG sum
0x17b1376f7a59c330, md5 1ac9555ae7eecd618f27d38c675a5fab.

## KGSL window gate: [M] mod_verify_sig prologue check (2026-12-12 13:15)

A root window can be "cred-only": the [C] phase patches the creds (uid 0)
but the [M] phase that patches mod_verify_sig reads an unexpected prologue
(e.g. "prologue=00000014 00000005" instead of a9b67bfd 910003fd) and does
NOT write the patch. In such a window every insmod fails with
"Package not installed" (unsigned module rejected), so the warm jump is
impossible. The exploit log says exactly:
  [M] mod_verify_sig phys=40124d30
  [M] prologue=...
  [M] unexpected prologue, not writing
So the jump loop must check /data/local/tmp/exp.out for a9b67bfd and reboot
to a fresh window otherwise (root_and_jump18b.sh does this).

Jump #18 (build without WiFi) executed 13:19:17 after the improved loop
found a window with "[M] prologue=a9b67bfd 910003fd" (sig patch applied) on
attempt 2; Image 24,223,232 B pushed and verified. Readback via the manual
recipe is running.

Readback of jump #18 (13:19:17, WiFi-less build, good sig window):
slots 0,1,2,8,9 and B2/B3/B4 present; slots 3-7 (rest_init..initcalls) zero;
A7 (arm64_device_init) absent; console still the #16 log (never reached
postcore). So this run died between mm_init and rest_init - yet another
point. The exposed .bss tail of #18 still holds ~2372 symbols incl. the
FocalTech test buffers (~600KB) and rmnet/klist globals.
Build #19 (config: INPUT_TOUCHSCREEN off, MSMB/MSM_CAMERA off, LOG_BUF 16)
is rebuilding to push _end below the old kernel's 0x41a0d000 and remove the
exposure completely.

## Build #20: whole image now fits inside the old kernel's reserved region

Attempts to shrink below the old kernel's reserved end (0x41a0d000):
 - #19 (INPUT_TOUCHSCREEN=n + MSMB_CAMERA=n + LOG_BUF 16) failed to link
   ("undefined reference to fts_navkey_ignore") - the touch stack cannot be
   disabled wholesale in this vendor tree; reverted the touch part.
 - #19b (camera off, WiFi off, touch on, LOG_BUF 16): file 23,602,176 B,
   _end PA 0x41a545ac - still 291KB over.
 - #20: disabled the FocalTech factory self-test dir (focaltech_test/, which
   holds ~600KB of static buffers: m_TempNoiseData[] x6 etc.) by replacing
   its Makefile entry with focaltech_test_stub.c (fts_test_init/exit return
   0; the touch driver itself still probes and reports input).
   Result: file 23,356,416 B, _end PA 0x4197272c - BELOW the old end
   0x41a0d000 with ~633KB of margin. The entire image, BSS and the boot page
   tables now live in memory the previous kernel reserved, so post-jump DMA
   from the modem/ADSP/GPU (which only touches old-free pages or its own
   shared buffers) can no longer corrupt our image.
Camera stays disabled (user priority: screen > keyboard/touch/WiFi > sound >
camera; WiFi currently off only for image size, to be restored for the
final ROM). Jumped #20 through the sig-gated loop.

## Jumps #20-#22: the window narrows to rcu_init -> init_IRQ

#20 (WiFi+camera off, touch test stubbed, _end inside the old kernel's
reserved region) still died between mm_init and rest_init - same as #18.
#21 added step markers: after sched_init (DE01) and after rcu_init (DE02)
present; after init_IRQ (DE03) absent. So the death is in
trace_init / context_tracking_init / radix_tree_init / early_irq_init /
init_IRQ (GIC). Note the console shows no new log (death is before the
pstore console registers at postcore). #22 adds markers after each of those
four steps (slots 39-42, C0DE0010-13). Suspects: the GIC re-init on a warm
jump (old kernel's GIC state), or trace_init.
Also: the phone landed in fastboot after the #20 crash (LK's post-crash
path); `fastboot reboot` brings Android back. Image-fit fix kept.

## Corruption diagnostic: full-image checksums (build #24)

Jumps #20/#21/#22 all died inside trace_init() (markers: rcu_init ok,
trace_init not), #23 died even earlier (start_kernel entry SK present,
setup_arch D1 absent) - same config, so the failure point varies run to
run => likely post-jump memory corruption of our image by some leftover
agent (GPU caches/forged mappings from the KGSL exploit are the prime
suspect; the exploit reads/writes kernel text at 0x40124d30 and other
physical pages around the image).
Build #24 adds checksums of the first 0x1600000 bytes of the image:
 - st3 trampoline: additive u64 sum to 0xA00F0180 (right before the branch,
   after the WDT extension),
 - new kernel: haret_cksum_img() to slots 53 (start_kernel), 54 (setup_arch),
   55 (after arm64_memblock_init), 56 (after paging_init).
Comparing the trampoline sum (DRAM at branch), the in-kernel sums and the
host file sum tells whether corruption happens during the copy, after the
branch, or later, and if it is progressive.

## The image copy is bit-perfect; corruption hits runtime memory instead

Per-MB checksum experiment (st3 computes 22 x 1MB source sums in C before
the jump and 22 destination sums in the trampoline after the copy):
ALL 22 source sums AND ALL 22 destination sums match the host file sums
exactly (e.g. MB00 d4deab3aee120d4f, MB21 1ed8c8dc83b623ec). So the file
read, the copy loop and the DRAM destination are perfect - the earlier
"full-image sum" mismatches were an artifact of the first checksum loop
(kept as a caution: the 1KB window sums also matched, the full-range ones
did not - not yet explained, but per-MB is authoritative).
=> The varying early deaths (pre-setup_arch / trace_init /
arm64_device_init) are NOT image corruption. The leading theory now is
corruption of the NEW kernel's runtime allocations (slab, page tables,
ioremap PTEs) by leftover DMA agents whose old-kernel buffers live in
ordinary RAM that the new allocator hands out again. The USB DWC3 (its
buffers are kmalloc'd, and the old kernel is mid-adb-session at the jump)
is the prime suspect - same risk the Passport handoff solved by stopping
the USB controller.
st3 now halts the DWC3 (GCTL at 0x700C110, CoreSoftReset bit 11) right
before the branch (md5 def2734b7b644d929477851177a26063). Jumped 15:38:05.

## trace_event_init is the current blocker (deterministic, 2 runs in a row)

With the DWC3 halt in the trampoline (build #24 image + new st3) the kernel
still dies inside trace_event_init(): markers inside trace_init show the
entry (43), after tracer_alloc_buffers (44) and after init_ftrace_syscalls
(45) present, after trace_event_init (46) absent - the same point as the
previous run. trace_event_init = event_trace_memsetup +
init_ftrace_syscalls (called again) + event_trace_enable, which iterates ALL
ftrace_event_call objects and calls event_init()->class->raw_init() for each,
then allocates a trace_event_file per event (kmalloc). This is the first
heavy slab/page-allocator user after mm_init, so a corrupted heap (or a
raw_init touching a broken subsystem) would surface exactly here.
Remote processors found online at jump time (msm_subsys): a506_zap (GPU),
adsp, wcnss (wlan was loaded in the old kernel), modem - their DMA buffers
are ordinary RAM the new kernel reuses. A per-event marker (call pointer)
will identify the failing event's subsystem.

## Second opinion (paid Claude CLI, 16:00): it is probably the WATCHDOG

Key points from the second opinion on the trace_init deaths:
- MSM8953 qcom,wdt @0x0B017000: bark 11000 ms, pet every 10000 ms, driver sets
  bite = bark+3 s. The old OS pets every 10 s; the new kernel does not pet
  until its msm_watchdog driver probes (postcore+). Registers written by the
  trampoline do NOT disarm the TrustZone "secure" watchdog - the sysfs
  `disable` attribute does (it issues the SCM call). CONFIG_PANIC_TIMEOUT=5,
  but with no restart handler yet a fault just spins to the watchdog.
- So the "death points" that vary run to run are simply WHERE the boot was
  when the reset came: trace_event_enable is just the code running near the
  watchdog deadline. The loader's own delays (23 MB Device-store copy + the
  per-MB checksums) consume most of the remaining time.
- Recommended experiments: (E1) stamp CNTVCT + WDT count in markers to prove
  the timing; (E2) write 1 to
  /sys/bus/platform/devices/b017000.qcom,wdt/disable before the jump (SCM
  disables the secure watchdog too). Then (E3) capture ESR/FAR on aborts,
  (E5) DMA canary scan of free memory after paging_init, (E7) userspace-level
  quiesce (wifi off, rmnet down, fb blank, stop framework, sync).
- Ruled low: ftrace itself; CONFIG_FTRACE=n only moves the failure.

Action taken: jump_wdt.sh writes the sysfs disable right after entering a
sig-patched root window; the trampoline now re-writes WDT0_EN=1 + bark 60 s
+ bite 63 s + pet so a hang still self-recovers (SCM disable may leave the
block off). st3 rebuilt (409580 B). Chain running.

## Build hygiene lesson (bit us twice) + corrected trace markers in #28

Two "successful-looking" builds were actually failures and the old Image was
jumped again, invalidating marker analyses:
- build #26 failed: -Werror=implicit-function-declaration for haret_mark_map
  used in event_trace_enable() before the extern declaration (which was at
  the bottom of the file); the Image stayed stale.
- build #27 failed: make launched without the aarch64-linux-musl PATH export
  ("aarch64-linux-musl-gcc: not found"), again leaving the stale Image.
Lesson: after every build, check the log tail AND that the new markers are
in the binary (objdump) before trusting a jump. make did not always stop the
link on the failed object, so an Image can be produced from stale objects.
Build #28 (16:12, 23,372,800 B) has the extern moved above
event_trace_enable; objdump confirms markers 47,48,51,52,53,54,50,49 in
trace_event_init. wdt sysfs disable attempt in jump_wdt.sh reads back 0
(SCM path not effective there); keep the trampoline re-arm (EN=1, 60/63 s)
as the safety net. Jump #28 + readback running.

## The trace-event loop IS progressing; it stops mid-loop (build #29 data)

With the fixed markers (build #29) the trace_event_enable loop is seen to
run through ~473 of 796 events: the per-event marker holds
event_kgsl_mem_mmap (0xffffffc001582b40), event_init entry/name/raw_init
markers all present, register_ftrace_event entry/down_write/pax/hlist
markers present, and the last returned event id is 0x1d9 (473). So there is
NO crash in event_init - the loop was RUNNING when the phone reset. Earlier
"deaths in event_trace_enable" had no per-event markers at all, so they were
almost certainly the same phenomenon: the loop is still running when the
watchdog fires.
Why would the loop be slow enough to span the watchdog deadline? To be
measured: build #30 stamps CNTVCT at the branch (trampoline -> 0xA00F0210)
and at every loop iteration (slot 65 / 0x9FF00208). If the last event
timestamp is ~tens of seconds, the loop really is that slow in a warm start
(and the reset is the watchdog). If it is ~0.2 s, the reset came later for
another reason.
This also explains why the phone always resets at different points: it is
wherever the boot is when the (TZ secure?) watchdog deadline expires; the
sysfs disable attempt reads back 0 (SCM not effective from this shell).

## TIMELINE MEASURED (jump #30): death at ~175 ms, event position varies

CNTVCT stamped by the trampoline at the branch (0xA00F0210 = 0x78365370) and
by the trace loop at every iteration (slot 65 = 0x78697cf1): delta =
0x332981 ticks / 19.2 MHz = 0.175 s. The loop itself is FAST (~0.36 ms per
event; 491 events in 175 ms). The last event differed between runs
(event_kgsl_mem_mmap, id 473, then event_adreno_preempt_trigger, id 491) -
both in the KGSL/Adreno group but different events, so this is
TIME-triggered, not event-triggered: something kills the kernel ~175 ms
after the branch regardless of what it is doing.
Leading hypotheses: an asynchronous SError / XPU violation from a device
whose SMMU translations were set up by the old kernel (USB, GPU, display,
IPA), or a bad_mode exception; the reset is then the panic/abort path (not
a watchdog). Build #31 hooks die() (slot 66 = fault PC, 67 = ESR, 68 =
CNTVCT), bad_mode (71 = ESR) and panic() (69 = magic, 70 = CNTVCT) so the
next run shows the exception class and address.

## Exception captured (build #31): PC ALIGNMENT FAULT ~4us into a trace event

die()/panic()/bad_mode hooks in build #31 captured the crash:
  ESR_EL1 = 0x8a000000  -> EC 0x22 = PC Alignment, IL=1, ISS=0
  die's regs->pc = 0x00303030306632 (bit[1:0]=2, i.e. misaligned; bytes read
  like ASCII "2f00000", possibly a corrupted/garbage pointer value)
  die CNTVCT = 0x78a12b7a; last loop ts (slot 65) = 0x78a12b2c -> the fault
  came ~4us after the per-event timestamp, i.e. at the very start of
  event_init(call): ftrace_event_name read or the class->raw_init call.
  panic() ran 537us later (slot 69 = 0x48415245DEAD0001, slot 70 = CNTVCT).
  no bad_mode (slot 71 = 0).
So the kernel branches (BLR) to a misaligned/garbage address while
initialising some static trace event - most plausibly call->class->raw_init
resolving to a corrupted value. The event pointer in slot 50 differs run to
run (kgsl_mem_mmap, adreno_preempt_trigger, ...) but all stops are ~175 ms
after the branch, so it may be a time/order-dependent corruption of the
event structs' class pointers rather than a single bad event.
Build #32 additionally captures FAR_EL1 (slot 72), ESR_EL1 direct (73),
SP (74), LR (75), PSTATE (76), x0 (77) to identify the exact branch and
caller. Jumped 17:02:38; readback pending (adb went offline again - the
host adb-server-restart wedge; waiting).

## The corruption values look like kernel-image data -> suspect the exploi
t's live GPU page tables

Build #32 capture decoded: FAR = 0x0030325b66000000, ESR = 0x86000004
(EC 0x21 IABT same EL, IFSC 4 = translation fault level 0), LR =
0xffffffc0001491fc = exactly the return address of the `blr x1` in
event_init (verified by disassembly: ldr x0,[call+16] = class,
ldr x1,[class+64] = raw_init, blr x1), x0 = the event call pointer
(event_swiotlb_bounced that run; the event differs run to run). The class
struct for that event in the IMAGE holds raw_init = trace_event_raw_init
(0xffffffc000148a04) - correct - so the 8 bytes at class+64 were overwritten
in RAM at runtime. The garbage value contains string fragments like "f[20"
(seen in ftrace field-type strings like "char[20+1]"), i.e. the value looks
like KERNEL IMAGE BYTES written to the wrong place. The crash time is
~175ms every run (CNTVCT), while the loop position/event varies.
=> Strong hypothesis: the KGSL exploit leaves GPU page tables with forged
PTEs (it reads/writes kernel memory through the GPU). If any residual GPU
command still executes after the warm jump, it copies image/format data
through those forged mappings into arbitrary RAM, corrupting e.g. a trace
event class. The GPU was idle (0% busy) but its page tables/PTC were never
torn down.
Experiment: jump_gpukill.sh kills ALL kgsl-a64 exploit processes from the
SAME kone shell that then performs the jump (the kone shell is a child of
the listener, so it survives the listener's death). Closing the fds should
make kgsl destroy the contexts and invalidate the forged mappings before
the jump, without losing the root shell. Build #33 adds slots 78/79
(class pointer and raw_init value right before the blr) for confirmation.

## 2026-12-12 18:35 — hipoteza: deferred L2 collapse writeback klastra 1

Build #33 (md5 c7ccdfda) 확인 byl na telefonie; proba 18:16 z zabiciem
wszystkich kontekstow KGSL wywrocila stary OS przed skokiem (brak Z0/Z1/rc,
JUMPEND 8 s po SIG-PATCH). Readback 18:29 = STALE dane z #32 (ts 0x7a424b08
identyczne jak 17:02; sloty 78/79 = 0 bo #32 ich nie mial). Wniosek: nie
zabijac KGSL masowo — to niestabilne.

NOWA HIPOTEZA (glowna): po PSCI CPU_OFF CPU4-7 power-collapse klastra 1 jest
asynchroniczny (RPM/PMIC) i nastepuje ~setki ms PO skoku. Przy collapse L2
klastra zrzuca brudne linie (dane starego kernela) do DRAM. Nasza kopia
Device-nGnRnE nie snoopuje cache'y, a dc civac z CPU0 nie dosiega L2 innego
klastra -> stare brudne linie nadpisuja swiezo skopiowany .data (np.
class->raw_init). Pasuje: staly czas smierci ~175 ms po branchu, zmienna
ofiara, wartosc niepochodzaca z Image, wczesniejsze builds ginace w innych
punktach (ten sam chwilowy offset, inne miejsce).

TEST A (jump_wait.sh): offline CPU1-7, sync, DROP, **sleep 10** (collapse ma
czas zrzucic linie ZANIM skopiujemy), potem insmod st3. Jesli korupcja
znika -> hipoteza potwierdzona.

Build #34 (md5 d5ff394c): skan klas przed petla (sloty 110-112) i co 64
eventy (113-115). Baseline czystego obrazu policzony host-side: dokladnie
13 klas ma raw_init=NULL (event_branch..event_function, zbudowane-in), reszta
== trace_event_raw_init. Oczekiwany skan: count=13, first=0xffffffc00152b1d8
(event_branch), val=0. Sygnatura burst (skok count o wiele naraz) = zrzut L2;
wzrost pojedynczo = strumien DMA.

## Plan B: cf.ko — explicit multi-CPU flush przed offliningiem

Modul /tmp/cfmod/cf.c (zbudowany, podpisany, md5 cf_sig 03d7c82f):
`on_each_cpu(cf_one)` gdzie cf_one robi `dc civac` po liniach CTR_EL0
(4 << DminLine) dla VA = __va(0x40080000..0x43300000) — na KAZDYM online
CPU, wiec obejmuje L2 obu klastrow. Sekwencja jump_flush.sh:
1) insmod cf (wszystkie CPU online) -> brudne linie zakresu zrzucone do DRAM
   i uniewaznione; 2) rmmod cf; 3) sync/drop_caches/offline 1-7;
4) sleep 10; 5) insmod st3 dry=0. Po fluszie pozniejszy collapse klastra
nie ma czego zrzucac dla zakresu obrazu.

Dyskryminacja: #34 plain jump vs #34 + flush/wait. Jesli flush+wait przezyje
trace_init -> potwierdzone L2 writeback. Jesli padnie identycznie -> zostaje
residual DMA (GPU/modem/DSP) albo inny pisarz.

## 2026-12-12 18:40 — BUILD #34 ODCZYT: korupcja PRZED pętlą; źródło = stary bufor printk

Strona markerów była wyzerowana przed skokiem (prw), więc dane są świeże.
Slot 78 = klasa 0xffffffc0016b7028; slot 79 (raw_init odczytany) =
bajty 5b 32 30 32 36 2d 31 32 = "[2026-12" (ASCII!). FAR (slot 66/72)
= 0x00312d363230325b = "[2026-1\0" — czyli NIEZNANY wskaźnik to fragment
TEKSTU LOGU starego kernela ("[2026-12-12 18:3x GMT+1]...", prefiks dmesg
vendora). LR (slot 75) = 0xffffffc00014921c = powrót z `blr x1` w event_init
(#34) — skok do śmieci. ESR 0x8a000000 (PC alignment; nieparzysty wskaźnik).
Dwie kolejne lektury tego samego pola różnią się o 1 bajt -> linia zmieniała
się w czasie pętli (writeback w toku).

SKAN KLAS (sloty 110-112 i 113-115): count=17 = baseline 13 + 4 ZEPSUTE,
JUŻ NA WEJŚCIU PĘTLI i bez wzrostu w trakcie. Pierwszy zły = event_branch
(legalny NULL). Czyli pisarz uderzył PRZED pętlą, w pierwszych ~150 ms po
branchu.

GEOGRAFIA: klasy eventów leżą na PA ~0x416b6xxx-0x416cxxxx; obraz stockowego
kernela (abt_kernel.bin, 0x1622c00 B) kończy się na PA 0x416A2C00, więc ten
obszar to .bss stocka — a śmieci to DOKŁADNIE tekst jego bufora printk
(__log_buf, gorący bo prw/dmesg pisze tuż przed skokiem). Writeback brudnych
linii L2 klastra 1 po collapse wraca do tych samych PA = w class->raw_init.

WNIOSEK: to nie GPU/modem. To deferred L2-collapse writeback starego .bss
(bufor logów) na świeżo skopiowany .data nowego kernela. 4 klasy = kilka
linii 64B w obszarze tablicy klas. Czas: collapse ~1.5-2.2 s po CPU_OFF,
tj. ~<150 ms po branchu (spójne z poprzednimi ~165-175 ms).

TEST: jump_flush.sh — cf.ko (dc civac zakresu obrazu na wszystkich CPU póki
koherentne) -> offline -> 15 s pauzy (collapse ma czas zrzucić linie ZANIM
skopiujemy) -> kopia+skok.

## 2026-12-12 18:48 — flush+wait15s: korupcja 4 -> 1 klasa; zostaje printk umierajacych rdzeni

Wynik jump_flush (cf.civac na wszystkich CPU -> offline -> 15 s -> skok):
skan klas = 14 (baseline 13 + JEDNA zepsuta; bylo 17 = +4). Ofiara:
klasa 0xffffffc0016b7778, raw_init = bajty "entering" (65 6e 74 65 72 69
6e 67) -> to tekst komunikatu hotplug/mdm "CPUx: entering power collapse"
zapisany do bufora logow starego kernela PRZEZ UMIERAJACY RDZEN po naszym
flushu. Linia zostaje w L1->L2 klastra 1; collapse (wg timingow ~16 s po
komendzie offline) zrzuca ja dopiero po naszym copy (pauza 15 s byla o
wlose za krotka) -> trafia w class->raw_init.

Czyli: flush dziala na masę (4->1). Reszta to "ogon" - linie utworzone po
flushu przez same umierajace rdzenie. Test: jump_flush90 (pauza 90 s,
margines ~5x; kontrola online= po offline). Oczekiwanie: count=13 na
wejściu pętli, slot 39 (DE0010 after trace_init) != 0, dalsze markery.

## 2026-12-12 19:00 — DEFINITYWNIE: to nie L2 collapse, a kolejność civac/printk w st3

Dowody z serii flush/wait (15 s i 90 s): liczba zepsutych klas zmieniała się
4 -> 1 -> 8, a wartości zawsze zawierały fragmenty "[2026-12.. GMT+1]"
i "entering" — czyli prefiks logu vendora i słowo z KOMUNIKATU NASZEGO
LOADERA "st3: entering trampoline". Ostatni odczyt: " GMT+1]s" =
sufiks daty + "s" z "st3". Sprawcą jest więc st3_init: robi
civac(IMG_DST,...) a DOPIERO POTEM pr_err("st3: entering trampoline...").
Bufor printk starego kernela leży w .bss na PA ~0x416b7xxx-0x416f7xxx,
czyli WEWNĄTRZ zakresu obrazu; print brudzi te linie w cache CPU0,
kopia Device-nGnRnE nie snoopuje/unieważnia, a nowy kernel czyta z tych
linii stary tekst zamiast własnego .data (class->raw_init = fragment logu).
Wcześniejsze "potwierdzenia" flush/collapse to artefakt: cf/wait zmieniały
treść i pozycję bufora logów, a co za tym idzie liczbę trafionych klas.

POPRAWKA (md5 st3_sig 5eb22529): drugi civac(IMG_DST, img_len),
civac(DTB_DST), civac(RD_DST) + dsb(ish) PO ostatnim pr_err i tuż przed
st3_enter. Zweryfikowane w objdump: printk@4c8 -> civac trio 4e0/500/520
-> dsb ish -> st3_enter.

## 2026-12-12 19:14 — PO POPRAWCE: kernel dochodzi do initcalli! Reset = WDT

Odczyt po skoku z poprawionym st3 (final civac): skan klas count=13,
pętla 796 eventów ukończona (id 798, raw_init ostatniej klasy = poprawny
trace_event_raw_init), slot 39 DE0010 i wszystkie DE03-DE13 ustawione:
trace_init, context_tracking, radix_tree, early_irq_init, init_IRQ,
init_timers, timekeeping_init, time_init, local_irq_enable, console_init,
calibrate_delay przeszły. Sloty 4/5/6 = early initcalls, slot 7 =
bieżący initcall arm64_device_init (A7 wpisany, A8 nie) — kernel zginął
w of_platform_populate.

Przyczyna resetu: WDT. Stary Android petował WDT przez swój watchdogd;
po skoku nikt nie petuje. Trampolina st3 petowała pod ZŁYM offsetem:
sterownik vendora qcom-wdt.c ma WDT_RST=0x0, EN=0x8, BITE=0x24 (mainline
mapa: RST 0x0, EN 0x8, BARK 0x10, BITE 0x14), a asm st3 pisało RST pod
0x04 i BITE pod 0x14. Reset ~10-15 s po skoku = stary bark.

BUILD #35 (w toku): haret_wdt_map/pet/dump; dump rejestrów WDT 0x0/0x8/
0x10/0x14/0x20/0x24/0x4/0x1c do slotów 116-123 po mm_init; pet po mm_init,
w do_one_initcall ORAZ Z PRZERWANIA ARCH-TIMERA (pet co tick, po
local_irq_enable ~1-2 s po skoku - przed starym barkiem). Trampolina:
RST 0x04->0x00. Skok z wypchanym initramfsem (initramfs.cpio.gz,
initrd-end w t2h.dtb = 0x43088bef = rozmiar pliku): init mruga fb i pisze
/cache/HAret_OK + /cache/test.log (pełny kmsg).

## 2026-12-12 19:34 — #35: dump WDT; reset NIE jest od WDT; sonda #36 (noprobe)

Dump rejestrow WDT (sloty 116-123) po #35: 0x00=0, 0x08=1 (EN), 0x10=0x0DFFCC,
0x14=0x0F7D43, 0x20=0, 0x24=0, 0x04=0, 0x1c=0. Czyli PRAWDZIWA mapa to
mainline (RST=0x0, EN=0x8, BARK=0x10, BITE=0x14), a rejestr jest 20-bitowy
(nasze 0x1DFFCC/0x1F7D43 obciete do 28 s/31 s). Sterownik vendora pisze
BITE pod 0x24, co czyta 0. Reset nastapil jednak ~2-4 s po skoku, wiec
to NIE WDT (bark 28 s). Pet z przerwania timera mimo wszystko zostaje.

Kernel #35 znowu zszedl w arm64_device_init (A7 set, A8 nie) i reset.
Podejrzenie: cos w of_platform_populate (probe sterownikow) wywoluje
reset nieprzechwytywany przez die/panic (XPU-fatal? TZ?). 

BUILD #36 (md5 676d7eb4): (1) parametr jadra haret_noprobe -> pomija
of_platform_populate; (2) slot 124 = CNTVCT kazdego initcalla, slot 125 =
licznik initcalli; (3) kmsg dump po stronie kernela: haret_kmsg_dump_raw()
kopiuje surowy __log_buf (64 KB, LOG_BUF_SHIFT=16) przez ioremap do
rezerwowanego no-map pstore_mem 0x9FF01000 (poza ramoops 0x9FF40000)
- wywolywany w arm64_device_init przed probe'ami i w kernel_init przed
exec /init. Sloty 126 (src) i 127 (magic). Odczyt: prd 0x9FF01000 len=65536
-> hex z dmesg -> binarnie -> strings.
DTB t2h: dodane "haret_noprobe" do bootargs (dtc z drzewa kernela).

## 2026-12-12 19:45 — #36 noprobe: A8 set, 994 initcalls, log przechwycony! Smierc w bt_init

Skok #36 (DTB z haret_noprobe) — skok sie udal, kernel PRZEZYL
arm64_device_init (A7 i A8 ustawione!), wykonal 994 initcalle (slot 125),
ostatni wpis initcall ts = 0x78c94aac. Sloty 126/127: __log_buf =
0xffffffc0016dcb20 (zgodne z nm), magic OK. haret_kmsg_dump_raw() wykonal
sie (surowe 64 KB ringu w 0x9FF01000, dane potwierdzone odczytem).

KONSOLA PSTRORE (0x9FF80000) zawiera teraz 33,338 B / 190 linii NASZEGO
bootu, konczy sie na 0.507 s w polowie linii "Bluetooth: ffffffc060363d28".
To bt_init (subsys_initcall): vendorowy bt_info() ma BUG - pr_info("%pKV",
&vaf) zamiast "%pV", wiec zamiast tekstu drukowany jest ADRES stosu.
Ostatnie wiadomosci: netfilter/bridge/ebtables, potem bt_init (Core ver,
HCI manager), potem wiszenie w hci_sock_init/l2cap_init/sco_init.
Reset ~31-40 s po skoku = WDT BITE ~31 s (pet z timera dziala tylko gdy
IRQ wlaczone - jesli hang z irq-off, WDT bije). Bark/bite max 20-bit ~32 s.

Metodyka: pstore nie jest zerowany przy odczycie; dump_console.sh czyta
po 3400 B (ring Androida przewija wieksze porcje). initcall_debug w
bootargs (kolejny skok) wypisze kazdy initcall -> ostatnia linia = hang.

## 2026-12-12 19:35 — build #36 szczegoly
(haret_mark.c: haret_kmsg_dump_raw; setup.c: haret_noprobe __setup +
dump przed probe; main.c: sloty 124/125 w do_one_initcall, dump w
run_init_process). md5 Image 676d7eb4cedf796749200a16086e494a.

## 2026-12-12 19:52 — Initcalle WSZYSTKIE (994/994); hang przed exec /init

Zliczenie sekcji initcall w vmlinux: suma wpisow = DOKLADNIE 994
(early 53, L0 6, L1 39, L2 31, L3 56, L4 93, L5 42, L6 591, L7 83).
Licznik slotu 125 w obu runach = 994, slot 7 wyzerowany -> ostatni
initcall WROCIl. Czyli kernel wykonal cala sekwencje i doszedl do
kernel_init. Konsola pstore milknie ~0.5-0.6 s (przy roznych funkcjach
- to stall printk, nie smierc; przy initcall_debug 217 KB logu).
Initramfs rozpakowany ("Freeing initrd memory: 32K"), /init istnieje.
Dump ringu w run_init_process NIE odswiezyl sie -> hang miedzy
do_basic_setup a run_init_process (async_synchronize_full / free_initmem /
mark_readonly / flush_delayed_fput). WDT (~31 s, 20-bit) dobija; pet z
timera nie ratuje -> albo IRQ staja, albo pet nie dziala w tym stanie.

Budowa #37: markery 129-142 wokol tych krokow + ts przed do_execve.
Odczyt 1152 B. DTB bez initcall_debug (mniej szumu), z haret_noprobe.

## 2026-12-12 20:10 — #37: wszystkie kroki kernel_init OK, hang w do_execve("/init")

Markery 129-142 z odczytu #37 (strona zerowana przed skokiem, odczyt 1152B):
129 after kernel_init_freeable, 130/131 around async_synchronize_full OK,
132/133 free_initmem OK, 134/135 mark_readonly OK, 136/137
flush_delayed_fput OK, 138 before run_init_process OK, 140 ts=0x795a72f7,
141 before do_execve OK, 142 ts=0x7971b421 (delta 79 ms = dump ringu przez
haret_kmsg_dump_raw zadzialal). Potem CISZA: do_execve("/init") nie wraca.
Ring (__log_buf) ostatnia linia przed dumpem: "Freeing alternatives
memory: 104K" (z mark_readonly). Konsola pstore milknie na "Bluetooth:
ffffffc0..." w OBU buildach przy ~0.51-0.60 s - to artefakt (zmiana
loglevela/stall), nie smierc; ring pokazuje dalsze zycie.

Podejrzenia hang w exec: grsecurity (gr_acl_handle_execve, gr_tpe_allow,
gr_set_proc_label) lub BIDE/SCM w install_exec_creds - nasz kernel nie
zrobil pelnego handshake TZ ("set warmboot address failed") - SMC do TZ
moze wisiec. Build #38: markery 0x90-0x9c w do_execve_common,
exec_binprm, load_elf_binary (setup_arg_pages, przed start_thread + ts).
Odczyt 1280B.

## 2026-12-12 20:21 — #38: exec /init PRZESZEDL; podejrzenie martwego timera

Markery 0x90-0x9c (odczyt #38, DTB haret_noprobe): przygotowanie creds,
open_exec, gr_acl_handle_execve, bprm_mm_init, prepare_binprm, gr_tpe_allow,
gr_set_proc_label, search_binary_handler (PRZED i PO), wejscie load_elf_binary,
setup_arg_pages, PRZED start_thread (ts 0x7b358ad2) - wszystko OK.
Die/panic puste -> kernel czysto wszedl w userspace; biegnie nasz /init.
Reset ~31 s = WDT. Hipoteza: PPI arch-timera nie dostarcza przerwan ->
(1) pet WDT z timera nie dziala, (2) nanosleep w init wisi, (3) konsola
pstore staje w polowie rekordu (jej zapis przerwany i nie dokończony bez
ticka; log kończy się na "Bluetooth: ffffffc0..." ~0.5 s).
Ring: "Architected cp15 and mmio timer(s) running at 19.20MHz (virt/virt)"
oraz "MPM 1 irq mapping errored -517" (MPM EPROBE_DEFER; warte zbadania).

Build #39 (md5 065f49b8): slot 160 = licznik petow z IRQ timera (co 256),
slot 161 = jiffies przy marku; markery syscalli: 162 mount (licznik),
163 reboot, 164 nanosleep, 165 sync. Odczyt 1408 B.
Interpretacja: slot160=0 -> IRQ martwe; 162>0 -> init biegnie do mount;
164>0 a 163=0 -> init wisi w sleep.

## 2026-12-12 20:41 — USERSPACE DZIALA (potwierdzone markerami syscalli); front: probing

Sloty z #39 (odczyt read40): 162 (mount)=2 (proc + proba cache), 165 (sync)=1,
164 (nanosleep)=1 WROCL (timer dziala!), 163 (reboot)=1 (init wolal reboot).
Slot 160 (pet counter)=1024 przy jiffies ~+50 — to glownie 994 petow z
initcalli + ~30 z timer IRQ (licznik zlany; ale nanosleep wrocil => timer OK).
Reset ~30 s po skoku = WDT po NIEUDANYM reboot() (przy noprobe brak handlera
restartu qcom_wdt/pshold, wiec kernel_restart nie resetuje, WDT dobija).

CALY LANCUCH: skok -> kernel -> 994 initcalli -> exec /init -> userspace.
Nastepny front: probing (bez noprobe kernel wisi w of_platform_populate przy
A7 set/A8 nie, bez die/panic ~0.2-0.5 s; WDT po ~30 s). W kernelu jest juz
pr_info("HARET OF: create %s") w of_platform_bus_create -> konsola pstore
poda ostatni węzeł DT przed zawieszeniem. Run #41: DTB bez haret_noprobe.

## 2026-12-12 20:46 — #41 probing: 183 initcally, hang na poziomie 3; #40 gotowy

Run z probingiem (DTB bez haret_noprobe, image #39): A7 set, A8 nie,
licznik initcalli = 183 (z 994) -> hang w ostatnich initcallach L3
(arm64_device_init/of_platform_populate). Konsola pstore zamilkla na
0.14 s (ten sam artefakt co "Bluetooth" @0.5 s w noprobe - zapis konsoli
przerywa sie w losowym miejscu; ring zyje dalej). Brak die/panic.
Sloty syscalli puste (userspace nie doszedl).

BUILD #40 (md5 43f63ad7): haret_kmsg_dump_raw przyspieszony (writeq zamiast
memcpy_toio; ~ms zamiast 79 ms) i wywolywany w of_platform_bus_create PO
kazdym pr_info("HARET OF: create ...") -> trwaly snapshot ringu w
0x9FF01000 przy kazdym wezle DT. Ostatni snapshot = wezel, na ktorym
populate stanelo. Odczyt: /tmp/read_ring.sh (chunked prd, filtr adresow,
strings). Telefon odlaczony przez uzytkownika (chlodzenie) - skok po
ponownym podlaczeniu.

## 2026-12-12 20:56 — RING: ostatni węzeł przed hangiem = /soc/pinctrl@1000000

Run #40 (DTB bez noprobe, per-node dump ringu do 0x9FF01000). Ostatni
zapisany snapshot: ... mercury_board_id_init, "HARET OF: create /soc",
"HARET OF: create /soc/pinctrl@1000000" i KONIEC. Czyli hang w
of_platform_device_create_pdata(pinctrl) -> probe msm_pinctrl
(msm_pinctrl_probe / msm8953_pinctrl_probe). Msg "i2c_check driver"/
"mercury_board_id_init" przed populate (initcally core). Brak die/panic;
reset ~30 s (WDT).

Podejrzenia w probe: ioremap TLMM, msm_pinctrl_setup_pm_reset
(ps_hold restart handler rejestracja - zwykla struktura), emmc boot
select (zapis TLMM), msm_gpio_init (gpiochip/irqchip), mpm_pinctrl_extn
(MPM ktory mial "MPM 1 irq mapping errored -517"!). Metodyka jak zawsze:
symulacja kolejnosci DT w Pythonie (290 zgodnych wezlow; [0]=soc,
[1]=pinctrl@1000000).

BUILD #41: markery w of_platform_device_create_pdata (166 entry, 167 po
of_device_alloc, 168 przed of_device_add) i w msm_pinctrl_probe:
170 entry, 171 po ioremap, 172 po setup_pm_reset/emmc, 173 po
pinctrl_register, 174 po msm_gpio_init, 175 exit.

## 2026-12-12 21:15 — Hang w msm_gpio_init (probe pinctrl)

Markery #41 (odczyt read43): 166/167/168 (pd entry/alloc/przed device_add)
OK; 170 entry probe, 171 po ioremap, 172 po pm_reset/emmc, 173 po
pinctrl_register, ale 174 (po msm_gpio_init) NIGDY -> hang w srodku
msm_gpio_init. Ciekawostka: w msm_gpio_init jest juz patch z wczesniejszej
sesji ("HARET warm-boot fix" - maskowanie przerwan wszystkich GPIO przez
zapisy do TLMM) oraz na koncu of_mpm_init() (vendor). of_mpm_init:
__of_mpm_init (alokacje) + mpm_init_irq_domain(domeny 0/1) - domena 1
dawala "MPM 1 irq mapping errored -517".

Kroki msm_gpio_init: gpiochip_add, gpiochip_add_pin_range,
gpiochip_irqchip_add, petla maskujaca TLMM, bitmap_zero,
gpiochip_set_chained_irqchip(irq 208), of_mpm_init().
BUILD #42: markery 176 po gpiochip_add, 177 po pin_range, 178 po
irqchip_add, 179 po petli TLMM, 180 przed/181 po chained_irqchip,
182 przed/183 po of_mpm_init. Odczyt 1536 B.

## 2026-12-12 21:34 — Hang na GPIO 130 petli TLMM (msm_gpio_init)

Markery #42/#43: 176 po gpiochip_add OK, 177 po pin_range OK, 178 po
gpiochip_irqchip_add OK, 179 (po petli maskujacej TLMM) NIGDY.
Marker iteracji (slot 189) = base|(i<<32): ostatni i = 130 (0x82).
Czyli petla maskujaca (dodana w poprzedniej sesji jako "warm-boot fix")
czyta intr_status_reg GPIO130 (offset 0x8200C) i tam CPU wisi.
REG_BASE=0, REG_SIZE=0x1000; tablica grup 142 wpisy, id=indeks,
wszystkie PINGROUP (vendor nie ma grup QDSD; mainline ma dla SDC).
Hipoteza: dla wysokich GPIO (SDC/QDSD region) rejestry intr nie
istnieja albo inny uklad -> dostep do niezaimplementowanego rejestru
wiesza NoC (brak timeoutu). Uwaga: stock driver NIE dotyka tych
rejestrow przy probe - ta petla to nasz dodatek.

BUILD #44 (test+obejscie): usunieta petla TLMM (zostaje bitmap_zero),
pominiete gpiochip_set_chained_irqchip (summary IRQ 208 nieaktywny),
zostawiony of_mpm_init. Marker 189 = DE00BE. Cel: sprawdzic, czy
probing idzie dalej (nastepne wezly DT).

## 2026-12-12 21:49-21:55 — WDT: pet dziala pod offsetem 0x4!; gdsc_init blocker

Test z bark/bite 5/6 s (modul st3, bez zmian w kernelu): telefon wrocil
DOKLADNIE 36 s po "gone" -> reset ~6 s po trampolinie => APCS WDT bije,
a pet pod 0x0 NIE dziala (mimo 243 petow initcallowych).

Korekta (wazna): w poprzednim runie #44 probing przeszedl CALE DT
(290 wezlow, ostatni /hwfeatures_node!) po pominieciu petli TLMM.
Kernel zatrzymal sie na 243. initcallu = gdsc_init (L4 poz. 57;
drivers/clk/qcom/gdsc.c) - gada z RPM, ktory jest WYLACZONY w t2h DTB
-> probe czeka na RPM; CPU zyje z IRQ -> pety trzymaja WDT -> telefon
siedzi w naszym kernelu (stalo sie to w runie z bark 5/6 s, dlatego
"nie wracal").

BUILD #45 + modul:
- st3 trampolina: pet na 0x0 ORAZ 0x4 (+EN), bark/bite 5/6 s.
- kernel haret_wdt_pet: zapis 1 na 0x0 i 0x4; haret_wdt_pet_irq licznik
  w slocie 166 (tylko IRQ timera).
- DTB: initcall_blacklist=gdsc_init.
Wynik: telefon wrocil 73 s po "gone" (reset ~40 s po branchu, NIE 6 s!)
=> pet zadzialal (najpewniej 0x4). Kernel zyl dalej - byc moze dotarl
do userspace i zrobil reboot. /cache sprawdzane rootem w read48.

## 2026-12-12 21:57 — RPM to korzen: mdss_pll stall na niezasilonym bloku

Odczyt #45: licznik initcalli NADAL 243 (bez kernel_init/userland);
skoro gdsc zblacklistowany, 243. wpis = mdss_pll_driver_init; konsola
(71 KB!) konczy sie trace: kmem_cache_alloc_trace -> get_vm_area ->
mdss_pll_util_resource_parse -> mdss_pll_probe (24.86 s) - warning
vmalloc + stall. Wczesniej: "Get vdd-mx regulator!!!", "GFX_LDO rc=-517"
(EPROBE_DEFER). wszystko czeka na regulatory RPM. Bloki MDSS/GPU bez
zasilania (RPM wylaczony) => dostep do rejestrow = stall NoC => WDT
(6 s po ostatnim pecie) -> reset ~31 s -> telefon wrocil 73 s po skoku.

GNIEWNE OPROGRAMOWANIE: w t2h DTB qcom,rpm-smd mial status="disabled"
(wylaczony w poprzedniej sesji). Wlaczony teraz (status="okay"),
usunieta blacklista gdsc_init. Pety WDT dzialaja (pet 0x4), wiec bark
5/6 s jest bezpiecznym "szybkim resetem" przy stallach.

Nastepny test: skok z RPM on. Jesli probe rpm-smd dziala => regulatory,
GDSC, zasilanie MDSS/GPU; jesli wisi => wracamy do analizy SMD.

## 2026-12-12 22:01 — RPM on: probe wisi na wait_for_completion(smd_open)

Run z rpm-smd wlaczonym (DTB): telefon NIE resetuje sie (pety dzialaja,
IRQ zyja) - kernel siedzi >3 min w naszym systemie. Zrodlo:
msm_rpm_dev_probe: smd_named_open_on_edge(...) OK, potem
wait_for_completion(&msm_rpm_data.smd_open) - czeka na SMD_EVENT_OPEN
od RPM (notify). Stary kernel zostawil kanal OPENED; RPM nie wysle
swiezego OPEN => czekanie wieczne, z IRQ => pety trzymaja WDT.

BUILD #46: wait_for_completion_timeout(2 s); timeout -> pr_info
"HARET: RPM SMD open timeout, proceeding" + marker 190; event -> 191.
Teza: kanal TX/RX (SMD fifo + rpm msg RAM) moze dzialac mimo braku
OPEN eventu; wtedy regulatory RPM (vdd-mx itd.) zadzialaja, GDSC
zasili MDSS/GPU i skonczy sie stalle NoC.
NOTE: przy zawieszeniu z IRQ telefon NIE wraca sam - konieczny
reczny reset (power 15 s).

## 2026-12-12 22:23 — RPM DZIALA (mimo braku OPEN)! Kolejny blocker: msm_iommu_sec_init

Run #46 (RPM on + timeout 2 s na smd_open): slot 190 = C0 => TIMEOUT OPEN
(brak eventu SMD_EVENT_OPEN), ale probe ruszyl dalej. Licznik initcalli
247 (bylo 243): boot przeszedl gdsc_init, mdss_pll_driver_init,
msm_iommu_init, msm_iommu_driver_init — czyli MDSS PLL NIE zablokowal
sie => kanal RPM DZIALA (regulatory/clock vote przechodza mimo braku
OPEN). Wniosek: RPM mozna uzywac!
Hang #247 = msm_iommu_sec_init (slot 7 = 0xffffffc0014bc76c ->
msm_iommu_sec_init). Konsola doszla do 31.7 s (probe msm_iommu_ctx
adsp/mdp). Reset ~31-38 s = stall + WDT 6 s.

DTB: initcall_blacklist=msm_iommu_sec_init. Skok #51 (bez przebudowy).
Strategia: drabinka blacklisty/obilsczen kolejnych initcalli az do
userspace; potem wracac po sterowniki (priorytet: ekran).

## 2026-12-12 22:56 — Skok #51 (blacklist msm_iommu_sec_init): zawiesil sie z IRQ (bez resetu)

Po blackliście msm_iommu_sec_init boot NIE resetuje sie sam (pety
trzymaja WDT) - czeka na reczny reset. Build #47c (md5 fc5b3469)
gotowy z AUTO-RESETEM: haret_progress() w do_one_initcall i przy kazdym
wezle DT (of_platform_bus_create); haret_wdt_pet petuje TYLKO gdy
jiffies - last_progress < 10 s -> zastoj >10 s = WDT 6 s = auto-reset.
To uwolni od recznych resetow przy kolejnych zawieszeniach.

Kolejne initcalle L4 (mapa): #248 arm_smmu_init, #249-257 devfreq/gpubw/
adreno_tz/vbif, #259 bide_netlink_init, #260 tz_init, #262 alsa,
#274 bt_init, #277 pcie_init, #278 deferred_probe_initcall - potem L5-L7.

## 2026-12-12 23:05 — #51: 445 initcalli (blacklist secure iommu +198); mdss_mdp probe!

Run #51 (blacklist msm_iommu_sec_init): licznik 445 initcalli (bylo 247).
Slot 7 = 0xffffffc00149e7c4 -> KONSOLA rozstrzyga: mdss_mdp_driver_init
(+0x20 = 0x149e7e4). Konsola: 885 linii, soft-lockup dumps co ~63 s od
52.8 s do 809 s. Trace: el1_irq -> request_threaded_irq+0xf0 (po
bl __setup_irq) <- devm_request_threaded_irq <- mdss_mdp_probe+0x460.
Czyli kernel utknal w __setup_irq dla IRQ mdss_mdp (~50 s), a pety
(z IRQ timera, ktore dzialaja - lockup detector je uzywa) trzymaly
system 13 min. RPM regulatory DZIALAJA ("pm8953_s1: 870<->1156 mV").
Boot do mdss_mdp trwal ~50 s (szybko!) - poprzednie 740 s to juz czas
po zawieszeniu (dumpy).

BUILD #48: markery w __setup_irq: 192 entry, 193 przed kthread_create,
194 po, 195 przed desc->lock, 196 po locku, 197 przed
irq_request_resources, 198 przed set_trigger, 199 przed irq_startup.
Odczyt 1600 B. + auto-reset (#47c): mdss hang -> brak progresu >10 s ->
WDT 6 s -> reset sam.

## 2026-12-12 23:27 — #52: __setup_irq przechodzi 192-199; hang dalej (200+)

Markery #52: 192-199 WSZYSTKIE (entry, kthread ok, desc lock, request_res,
set_trigger, przed irq_startup). Auto-reset zadzialal (telefon wrocil
sam 74 s po skoku). Unwind w dumpach nie ma ramki __setup_irq ale
wyglada na blad unwindera (x30=0x...5d68 = powrot z bl __setup_irq).
Hang w nieoznaczonym ogonie __setup_irq: irq_startup / setup_affinity /
unlock / wake_up_process(irq_thread) / register_irq_proc /
register_handler_proc. GIC nie ma irq_bus_lock (unlock=noop).
BUILD #49: markery 200 po startup, 201 po affinity, 202 po unlock,
203 po wake thread, 204 po register_irq_proc, 205 po handler_proc.
Odczyt 1664 B.

## 2026-12-12 23:36 — #53: __setup_irq CALY przeszedl (IRQ ekranu OK!); panika w smp2p mock

Markery #53: 192-205 WSZYSTKIE (startup, affinity, unlock, wake thread,
register_irq_proc, register_handler_proc). IRQ mdss_mdp ustawiony OK!
Hang z #52 zniknal (auto-reset zmienil przebieg? nie: ten run po prostu
doszedl dalej). Nowe zdarzenie: PANIKA o ~31.9 s:
smp2p_remote_mock_init -> msm_smp2p_init_rmt_lpb -> msm_smp2p_out_open ->
smp2p_out_create_v0 -> smp2p_init_header: "Fatal exception", kod
f800c001 (str x1,[x0]) - bledny wskaznik. To vendorowy TEST-driver
(mock remote processors). Blacklista: smp2p_remote_mock_init.
Konsola: 568 linii do 31.9 s (panic callbacks msm_bus/cpr3/clock).

## 2026-12-13 00:00 — Drabinka: ekran się rejestruje, NFC OK, GPU warning, stop na qcedev

Run #54 (blacklist smp2p mock): konsola 517 linii, koniec 31.96 s:
"mdss_register_panel: adding framebuffer device 1a94000..." (PANEL EKRANU!)
i I2C Ohio: "OTP chip is power on! firmware version is 0x20".
Stop: slot 7 = memshare_pdriver_init (shared memory ADSP; blacklisted).

Run #55 (blacklist +memshare): konsola 552 linie:
- kgsl_pwrctrl_clk_set_rate WARN (GPU clock, ~32 s, nie fatalny),
- kodeki audio wcd9xxx/tasha i2c,
- NFC: "nqx_probe: probing NFCC NQxxx exited successfully" (NFC chip dziala!),
- QCE50/QCE crypto start.
Stop: qcedev_init (userspace crypto /dev/qcedev; blacklisted).

Blacklist DTB: msm_iommu_sec_init, smp2p_remote_mock_init,
memshare_pdriver_init, qcedev_init. Auto-reset WDT dziala (cykle bez
udzialu czlowieka, ~60 s do resetu).

## 2026-12-13 00:40 — Drabinka cd.: qcrypto, sharedmem; stop na DWC3; msm_wdt bark

Run #56 (blacklist qcedev): stop qcrypto (_qcrypto_init) -> blacklisted.
Run #57 (blacklist qcrypto): konsola do 31.66 s (USB-net drivers), stop
msm_sharedmem_init -> blacklisted.
Run #58 (blacklist sharedmem): konsola do 31.7 s: "initcall
msm_sharedmem_init blacklisted" (mechanizm dziala), msm-usb-dbm "DBM init
done", "HARET OF: create /soc/ssusb@7000000/dwc3@7000000", random pool init.
Potem STALL przy tworzeniu wezla DWC3 (31.7 s) - konfiguracja iommu/DMA
dla DWC3? (sterowniki dwc3 rejestruja sie na L6, po populate). WDT:
vendorowy msm_wdt petowal do 23.88 s, potem przestal; bark 28.8 s pozniej
= "Watchdog bark! Now=52.69 last pet=23.88 cpu alive mask 0
Causing a watchdog bite!" - reset przez WDT o 52.7 s.
Fix: DTB wylaczony wezel ssusb@7000000 (USB-C niepotrzebne teraz).
Blacklist: msm_iommu_sec_init, smp2p_remote_mock_init, memshare_pdriver_init,
qcedev_init, _qcrypto_init, msm_sharedmem_init.

## 2026-12-13 01:00 — mdss_mdp probe stall; WIELKIE postepy: dotyk/klawiatura, GDSC, LCD bias

Run #59 (DWC3 node disabled): konsola 693 linie do 32.4 s: eMMC
sdhci_msm/mmc0 init, qcom_ice, usbhid; stop msm_subsystem_iommu_init
(blacklisted). Run #60 (blacklist +subsys_iommu): konsola 512 linii:
- apps_iommu: 21 ctx banks, gdsc_* (oxili/vfe/venus/usb30) z RPM,
- DSI PLL ndx=0 zarejestrowany; ndx=1 "failed to Lock",
- ibb_reg/lab_reg (LCD bias) ustawione,
- gcc-mdss-8953: Registered GCC MDSS clocks,
- SYNAPTICS TOUCH: "synaptics_rmi4_probe: EXIT", "input: touch_keypad
  as /devices/.../input1" — KLAWIATURA/DOTYK ZAREJESTROWANE!
- potem NACK I2C 0x20 (retry, warning), lockup dump 52.8 s:
  el1_irq->request_threaded_irq+0xf0 (stary slad), slot7=mdss_mdp_driver_init.
Markery __setup_irq 192-205 KOMPLETNE (IRQ ustawione OK) -> stall jest
dalej w mdss_mdp_probe. BUILD #50 (md5 d9ac1d96): markery 209 entry,
210 po res_init, 211 po bus_scale, 213 po scaler, 214 po fb_register,
215 PO blyskawicy register_irq(&mdss_mdp_hw) [2. IRQ], 216 po smmu_init;
212/217 trafily w inne funkcje (nieszkodliwe).

## 2026-12-13 02:15 — CMDLINE OBcinana! (2048 B) - blacklista nie dzialala w ogonie

Odkrycie: bootargs t2h mialy ~1.6 KB (androidboot.binfo.*) + 15-wpisowa
blacklista -> przekroczenie COMMAND_LINE_SIZE (arm64: 2048) -> koniec
listy (devfreq_spdm_init itd.) NIE byl parsowany (slot7 pokazywal
devfreq_spdm_init mimo blacklisty!). Rozwiazanie: wywalone wszystkie
androidboot.*/build_number/buildvariant; bootargs = 781 B; zachowane:
ramoops.*, mdss_mdp.panel (LCD!), console/loglevel, nosmp, maxcpus,
watchdog_v2.enable=0, coherent_pool, lpm_levels, msm_rtb, blacklista.
Pety: dzialaja (reset ~5-6 s po ostatnim progresie = trampolina bark=5/
bite=6 s + bramka progresu 10 s; przerwy w konsoli <4 s, wiec w normie).

## 2026-12-13 02:30 — #67: CMDLINE OK -> 704 initcalli (bylo 445)! Stop w921x codec

Run #67 (przyciete bootargs 781 B + 15 blacklistow): licznik = 704
initcalls (skok z 445/247!). Konsola 687 linii/129 KB do 32.38 s
(dm-req-crypt). Slot7 = wsa881x_codec_init (kodek glosnika WSA881x) ->
blacklisted (+msm8x16_wcd_codec_init). /cache puste.
Wniosek: obcinana cmdline (2048 B) ucinala koncowke initcall_blacklist ->
dopiero teraz blacklisty dzialaja w calosci. 704/994 - zostaje 290.

## 2026-12-13 03:50 — Telefon offline (rozładowany?); analiza petów; build #52 gotowy

OBECNY STAN: telefon zniknal z USB (brak w lsusb/adb/fastboot) od 03:03:53.
Skok #71 (build #52) NIE zostal wykonany (10x "no boot" -> GAVE UP 03:50).
Prawdopodobnie rozladowany po godzinach rebootow/runow (wl. RT kthread).
Po podlaczeniu: sprawdzic ladowanie, power 15 s, boot do Androida.

ANALIZA WDT (kluczowa): reset APCS WDT zalezy od bark/bite ustawionych
PRZEZ TRAMPOLINE (5/6 s -> reset ~6 s; 28/31 i 30/31 -> reset ~30 s),
ale PETY Z KERNELA (writel(1, 0xB017000+0x0/0x4) przez ioremap) NIGDY
nie petuja - reset zawsze przychodzi po bark+bite od ostatniego peta
trampoliny. Rejestry czytaja sie poprawnie (bark/bite widoczne, EN=1),
wiec mapowanie OK. Driver vendorowy (soc/qcom/watchdog_v2.c) petuje
WDT0_RST=0x04 (i tylko tam). Hipoteza: nasz dodatkowy zapis na 0x0
(rejestr ACCSCSSNBARK_INT) psul petowanie -> BUILD #52 (md5 cb778f67):
pet TYLKO 0x4 + odczyt WDT0_STS (0x0C) do slotu 221 co 256 petow.
Oczekiwanie: albo brak resetu (pety dzialaja), albo STS pokaze bark.

STAN DRABINKI (24 blacklisty w DTB, cmdline 905 B < 2048):
msm_iommu_sec_init, smp2p_remote_mock_init, memshare_pdriver_init,
qcedev_init, _qcrypto_init, msm_sharedmem_init, msm_subsystem_iommu_init,
bimc_bwmon_init, governor_spdm_bw_hyp, devbw_init, devfreq_clock_init,
m4m_hwmon_init, devfreq_gpubw_init, devfreq_vbif_init, devfreq_spdm_init,
arm_memlat_mon_init, msmcci_hwmon_init, msm_adreno_tz_init,
wsa881x_codec_init, msm8x16_wcd_codec_init, msm_dai_q6_init,
msm_soc_platform_init, msm_soc_routing_platform_init, msm_stub_init.
Osiagnieto 704/994 initcalls (z 183 na poczatku wieczoru!).
Dziala: ekran (mdss_mdp, panel, DSI PLL0), iommu apps, GDSC, RPM
regulatory, clocki GCC-MDSS, eMMC/sdhci+ICE, dotyk/klawiatura
(synaptics, touch_keypad), NFC, USB core, netfilter. watchdog_v2 off.

## 2026-12-13 05:24 — PET DZIALA gdy piszemy TYLKO 0x4! (zapis 0x0 psul petowanie)

Test #52: haret_wdt_pet pisze RST tylko na 0x4 (WDT0_RST wg drivera
watchdog_v2), bez zapisu na 0x0. Wynik: telefon w naszym kernelu JUZ
13+ minut (05:24:30 -> 05:37:45), WDT NIE BIL (bark 30/bite 31 s).
Wczesniej reset zawsze po bark+bite od ostatniego peta trampoliny.
WNIOSEK: writel(1, base+0x0) (rejestr ACCSCSSNBARK_INT wg naglowka
drivera) PSUL petowanie; sam zapis na 0x4 petuje poprawnie.
Efekt uboczny: przy zawieszeniu z IRQ system zyje wiecznie (brak bite)
- potrzebny reczny reset albo przywrocenie progresowej bramki z dluzszym
oknem. Boot zatrzymal sie na nieznanym initcallu (czekam na reset).

## 2026-12-13 07:25 — Run #72 (pety 0x4): stoi w mdss_mdp_probe na 1. IRQ; RCU stall 74 min

Readback po recznym resecie: slot7 = mdss_mdp_driver_init (build #52),
markery mdss 209 ustawiony, 210-216 PUSTE -> stall w mdss_mdp_probe
po wejsciu, przed mdss_mdp_res_init, czyli przy 1. register_irq
(&mdss_misc_hw). Stack RCU-stall (co ~63 s przez 74 min): kernel_init
w mdss_mdp_probe+0x490 -> devm_request_threaded_irq -> request_threaded_irq
+0xf0. Markery __setup_irq 192-205 kompletne (ostatnia inwokacja), wiec
albo stall jest w samym rti poza __setup_irq, albo w ktorejs
wewnetrznej sciezce. Pety 0x4 dzialaja - system zyl 74 min do resetu
recznego (konsola pelna, 1322 linie, RCU stall co 63 s).
Uwaga: mdss stall wystepuje NAPRZEMIENNIE z przejsciem (w #61/#49 mdss
przeszedl cale). Zalezne od stanu (timing/regulatory/MDSS power?).
BUILD #54 (na bazie #53 z detektorem zawieszen): markery w
request_threaded_irq: 224 przed kzalloc, 225 po kzalloc, 226 przed
__setup_irq, 227 po. Odczyt 1856 B. Detektor #53: okno 30 s na liczniku
tickow -> przy stallu auto-reset ~60 s.

## 2026-12-13 08:15 — Teoria: smierci ~30 s = tick nie startuje (flaky); WDT disable test

Runy dziela sie na dwie klasy:
A) tick dziala -> pety 0x4 dzialaja -> boot zyje dlugo (run #72: RCU stall
   co 63 s przez 74 min, konsola pelna; #73 mdss przeszedl, stop na
   avtimer_init; #74 stop na snd_soc_init; #75 stop na inet6_init).
B) tick nie startuje (flaky warm-boot GIC/timer) -> pety nie dzialaja ->
   bite bark+bite (~31 s) po trampolinie -> reset ~30 s. Stad "smierci
   co 30 s" przy roznych initcallach.
BUILD #55: haret_wdt_disable() po mm_init: pet, EN=0 (0x8), odczyt EN
-> slot 222. Jesli TZ pozwala -> WDT wylaczony na zawsze w tym runie
-> klasa B tez przezyje. Ryzyko: twardy hang = telefon siedzi (reset
reczny). Drabinka: 26 blacklistow (doszly avtimer_init, snd_soc_init).
706+ initcalli, ekran przechodzi (mdss 209-216 OK w #73).

## 2026-12-13 09:00 — STS licznik potwierdza pety; synteza: spin-hang w initcallu

Slot 221 (co 256 petow) = surowy WDT0_STS: w odczytach read73/77/72/76
wartosci 0/2/0x28A/0 => licznik odliczania ~0 => PETY DZIALAJA w trakcie
ich wykonywania (licznik nie rosnie). WDT0_STS>>1 to biezacy countdown
(vendor pet_watchdog czyta go do slack). IMEM restart reason @0x860065C=0
(brak zapisanego powodu - reset sprzetowy WDT/TZ).
SYNTEZA: boot konczy sie spin-hangiem w jakims initcallu. Klasa A
(ticki dzialaja): ticki petuja WDT => system wisi (RCU stalle, 74 min
w #72). Klasa B (brak tickow): ostatni pet na wejsciu do spinujacego
initcallu, wewnatrz brak schedule/printk => bite 31 s pozniej.
Slot 7 w klasie B = wlasnie ten spinujacy initcall (ostatnio inet6_init;
blacklista nie pomogla od razu, bo kolejny initcall tez wisi).
Droga: dalej drabinka blacklistow, czytajac slot 7 kazdego runu.

## 2026-12-13 09:20 — Blacklista: ostatni wpis bywa gubiony; prepend pomogol

Odkrycie: "Kernel command line" w logu konczy sie na "...devfreq_vbif_in"
(printk obcina ~1KB), a 22/27 blacklist dzialalo; OSTATNI wpis listy
(inet6_init) nie dzialal w ogole (slot7=inet6_init, brak linii
"blacklisted"). Po PRZENIESIENIU inet6_init na POCZATEK listy dziala
(slot7 przesunal sie na msm_hdmi_dba_codec_rx_init). Pomocnik
blacklist_add.sh zmieniony na PREPEND. Drabinka: +hdmi_dba/tomtom/tasha
kodeki. Nadal ~30-60 s smierci w klasie B (spin-hang initcalla bez
tickow). Kazdy run przesuwa sie o kilka initcalli.

## 2026-12-13 11:25 — PRZEŁOM: userspace /init OSIĄGNIĘTY (run #93, haret_noprobe)

WDT zrewidowany (build #60-62, patrz 11:20): pety z HLOS NIE zerują licznika
WDT0_STS (próby zapisu 0x4/0x0/0x1c..0x3c bez efektu, STS trwał 0xf826).
Licznik startuje od peta trampoliny i tyka 32765 Hz; przeżycie = BITE_TIME
(0x14): max 0xFFFFF -> reset dokładnie ~32 s od skoku (#92: koniec konsoli
31.98 s). Bark/bite/EN (0x10/0x14/0x8) są zapisywalne, RST niereagujący.

Rozwiązanie: zamiast walczyć z WDT — SKRÓCIĆ BOOT. Do bootargs dodane
`haret_noprobe` (pomija of_platform_populate). Run #93 (build #62, bite=max):
- 935 initcalli w ~0.5 s, konsola do 5.81 s (wcześniej 850 initcalli/32 s!)
- markery exec 144-155 + ts 156 USTAWIONE -> kernel wykonał nasz /init
- /init wypisał "haret-t2: rebooting" (5.81 s), reboot() nie zadziałał
  ("Reboot failed -- System halted"), WDT zresetował ~32 s -> Android.
- /dev/fb0 i /dev/cachedev nieobecne (noprobe = brak mdss/eMMC), więc init
  nie namalował wzorów ani nie zapisał /cache.

WNIOSEK: ścieżka do celu = probing selektywny. Pełny probe zabiera ~27 s
(2-3.5 s przerwy na węzłach: cti@6010000, i2c@78b6000..78b7000, vfe0/vfe1,
thermal->pm8953_l1). Wyciąć/opóźnić wolne węzły DT (kamera=vfe najniższy
priorytet), zostawić mdss/gcc/iommu/sdhc/touch, aż boot z probingiem zmieści
się <32 s.

## 2026-12-13 11:40 — Selektywny probing: wycięte coresight+kamera; per-node kmsg dump usunięty

Run #94 (build #62, DTB: disabled cti0/1+vfe0/1, bez haret_noprobe): śmierć
jak zwykle 32.41 s na msm_ipc_router_init (850 initcalli). Gapy pokazały, że
`status="disabled"` DZIAŁA (kernel pomija węzły; nasz print jest przed testem),
ale wolne węzły to etm@619f000 (3.24 s), tpdm@6110000 (2.76 s), csiphy/csid
(3.5 s), rpm-regulator (3.2 s).

Run #95 (DTB: 67 węzłów coresight/kamery disabled): probing doszedł do końca
(~24.3 s, top-level node'y + ION/PON/IPA), potem CRASH przy initcall 243
(slot7=gdsc_init; LR=__kmem_cache_create+0x1d8; dump rejestrów ok. 24.36 s
tuż po "ipa: fail to register with bus mgr!" i "ipa_init failed") — wygląda
na flake/korupcję pamięci lub wywrotkę ścieżki błędu IPA.

Zmiany na #63 (build md5 z 11:42): usunięty haret_kmsg_dump_raw() z pętli
of_platform_bus_create (był wołany per węzeł: 64 KB przez ioremap — podejrzany
o przerwy 2-3 s), a w DTB dodatkowo disabled qcom,ipa@07900000. Cel: probing
konczy sie <10 s i init startuje przed WDT. Następny: #96.

## 2026-12-13 12:20 — ROOT CAUSE craszu w deferred probe: dfps double-free w mdss PLL

Run #96-99 (build #63/#64, probing ≤0.5 s): deterministyczny oops przy 0.44 s
w kworkerze deferwq: "list_add double add: new==next==ffffffbd c1400020
(obszar vmalloc)". Chodzenie po stosie z dumpu (ramki x29/x30):
__list_add <- free_hot_cold_page <- __free_pages <- (inlined)
mdss_pll_util_parse_dt_dfps <- mdss_pll_probe.
Mechanizm: mdss_pll_util_resource_parse -> parse_dt_dfps robi get_vm_area +
ioremap_page_range regionu "dfps" (memory-region phandle 0x1b4) i na końcu
ZAWSZE zwalnia ten region: memblock_free + free_reserved_page w pętli
(mdss_pll_free_bootmem). Gdy pierwszy probe PLL zwrócił -EPROBE_DEFER
(zegary/regulatory niegotowe), deferred probe uruchamia probe PONOWNIE
i strony są zwalniane drugi raz -> double-add w listach buddy.
FIX (DTB): usunięty memory-region z qcom,mdss_dsi_pll@994400 -> dfps
"not enabled", brak zwalniania. DFPS to opcjonalny dynamiczny FPS panelu.
Test: jump #100. (Alternatywa na później: patch drivera — free tylko gdy
memblock_free się powiódł / tylko przy pierwszym probe.)

## 2026-12-13 12:40 — #100: dfps fix dziala; initcall 613; nowy blocker: hall_probe

Run #100 (DTB bez memory-region PLL0): brak double-add, ale oops przy 0.69 s
(data abort 96000005 = translation fault) z pełnym call trace:
hall_init -> platform_driver_register -> ... -> hall_probe+0x2f4 ->
regulator_enable+0x14 -> fault. Czujnik Halla (BB) dostaje zły regulator.
Fix: hall_init do initcall_blacklist. Licznik initcalli: 613 (było 273).
PLL probuje wielokrotnie (deferred retries) — nie szkodzi.

## 2026-12-13 13:16 — MILESTONE: pełny boot z probingiem do userspace w ~1.3 s (run #103)

Drabinka: dfps memory-region PLL0 usunięty (double-free buddy), hall_init
blacklisted (data abort w regulator_enable), smp2p (25 węzłów) disabled w DTB
(śmieciowy wskaźnik SMEM w smp2p_init_header), fastrpc_device_init
blacklisted (NULL w msm_iommu_get_bus). Run #103:
- initcall 932, markery exec 144-156 ustawione -> kernel wykonał /init. 
- init przy ~1.27 s: "open fb0 failed" (MDP blacklisted), "cache mount failed"
  (mmc jeszcze nie wstał — deferred), "kmsg dumped 65258 bytes".
- o 8.42 s "Reboot failed"? nie: "reboot: Restarting system", PMIC PON
  configuring -> CZYSTY reset (init zadziałał reboot()). Zero oopsów!
- sdhci_msm/ICE probują (deferred -517), mmc0 nie wstał do 1.27 s.

Przygotowania do ekranu (#104): mdss_mdp_driver_init ODBLOKOWANY w blackliście;
nowy init: czeka do 8 s na /dev/fb0, wzory WHITE/BLACK/RED po 2 s, cache mount
20x retry po 250 ms, reboot po 1 s. Initramfs przepakowany (root/init z
/usr/bin/cpio + gzip -9). Bootargs 1334 B.

## 2026-12-13 13:30 — mdss włączony: crash footswitch + initrd-end (build #65)

#104 (mdss_mdp_driver_init odblokowany): panic 0.55 s; call trace
regulator_disable <- mdss_mdp_footswitch_ctrl_splash+0xa0 <- mdss_mdp_probe
+0x294. Przyczyna: res_init (mdss_mdp_irq_clk_setup) zwraca błąd zanim
mdata->fs (devm_regulator_get "vdd") jest ustawiony (zegary gcc-mdss jeszcze
niegotowe: "gcc-mdss: Failed to get pclk0 source"), a ścieżka probe_done woła
footswitch_ctrl_splash(false) -> regulator_disable(NULL). Patch #65: guardy
if (mdata->fs) w enable/disable. probe_done i tak robi mdss_res=NULL, więc
deferred probe może retry'ować później (fb pojawi się, gdy zegary wstaną).
Osobno: nowy initramfs (74 KB) nie rozpakowywał się, bo /chosen miał stary
linux,initrd-end=0x43088bef (35823 B) — poprawione na 0x430923c6.
Nowy init: czeka do 8 s na fb0 (retry 40x200 ms), wzory 3x2 s, mount cache
20x250 ms retry, reboot po 1 s.

## 2026-12-13 13:45 — Utracony patch: rpm-smd disabled w przywróconym DTS (naprawione #106)

Run #105: pełny boot bez crashu (init 1.28 s, reboot 17.5 s), ale fb0 i mmc
nie wstały: wszystko deferred -517, gcc-mdss "Failed to get pclk0 source",
a w konsoli BRAK "Registered GCC clocks", brak "APSS-RPM communication",
brak węzłów rpm-regulator-*. Przyczyna: przywracając t2h.dts ze
stock_t2h.dts po zepsutym edicie zgubiliśmy wcześniejszy patch
`qcom,rpm-smd status="okay"` — od #95 rpm-smd było "disabled", więc
regulatory RPM nie istniały (brak vdd_dig) i całe drzewo zegarów mdss
deferowało. Naprawione w #106. To powinno odblokować gcc -> gcc-mdss ->
PLL -> mdss MDP -> fb0.

## 2026-12-13 14:10 — Crash w clock handoff = NASZ print (NULL deref), nie vendor

#106/#107: przy rejestracji gcc (zegary wreszcie wstały po rpm-smd okay)
crash "NULL pointer deref at 0x10" natychmiast po "HARET HOF: xo_clk_src".
Disasm __handoff_clk: pierwsza instrukcja po prologu to ldr x1,[x0,#16]
(clk->dbg_name) — NASZ pr_info("HARET HOF: ...") stał PRZED testem clk==NULL
i czytał dbg_name z NULL wywołań __handoff_clk(NULL) (depends/parent NULL).
Fix #67: print przeniesiony za sprawdzenie NULL. Guardy clk->ops/parent
dodane wcześniej zachowane. Uwaga na przyszłość: nigdy nie instrumentować
przed NULL-checkiem w tej ścieżce.

## 2026-12-13 14:24 — EKRAN: fb zarejestrowany (1080x1620)! Blocker: QSEECOM/BIDE TZ

Run #108 (build #67, rpm-smd okay, clock handoff fix): "Registered GCC clocks"
(2.38 s), panel DSI ctrl0 dodany (2.62 s), **mdss_fb_register: FrameBuffer[0]
1080x1620 registered successfully!** (2.62 s) + FrameBuffer[1] 640x640 (wb).
Boot zginął ~2.74 s podczas BIDE: "[BIDE] INF: Initializing TZ." ->
qseecom_start_app("blackber") — TZ call wisi przy warm-bootcie (slot7 w tym
momencie dwc3_msm_init). Decyzja: wyłączyć cały BIDE (CONFIG_BBRY_BIDE=n) —
to mechanizm integralności BB (i tak by flagował nasz kernel), brak zależności
zewnętrznych. Build #68. Następny test: init powinien zobaczyć fb0 (czeka do
8 s) i pomalować ekran WHITE/BLACK/RED.

## 2026-12-13 15:40 — Drabinka initcalli po włączeniu zegarów (build #68, BIDE off)

Zegary działają, mdss: DSI ctrl0 init + PLL clocks + fb 1080x1620 OK (2.6 s),
mmc0/eMMC wstaje (3.0 s). Kolejne hangi initcalli (slot7, konsola ucina się):
dwc3_msm_init (nasz halt DWC3 w trampolinie — blacklist), ctnetlink_init,
msm_dai_stub_init, rtac_init, msm_fe_dai_init. Rodzina audio (sound/soc/msm)
zależy od ADSP/APR (q6) — blacklistowana hurtem: msm_dai_slim_init,
audio_slimslave_init, msm_dai_q6_hdmi_init, audio_cal_init, adm_init, afe_init,
q6asm_init, voice_init, q6lsm_init, msm_fe_dai_init, msm_cpe_lsm_driver_init,
msm8952_machine_init, msm8952_slim_machine_init. Dalej region netfilter
(nf_conntrack_*, xt_*) — możliwe kolejne hangi register_pernet_subsys.

## 2026-12-13 16:13 — MILESTONE: EKRAN POMALOWANY przez nasz init (run #116, build #68)

Po blacklistach (audio/q6, rtac, core_init, ctnetlink) i sdhci_msm.nocmdq=1
(eMMC CMDQ wisiał w cmdq_host_alloc_tdl; legacy ADMA działa):
- init start 3.275 s; "haret-t2: fb WHITE" 3.285 s, "fb BLACK" 5.288 s,
  "fb RED" 7.291 s, "fb pattern done 1080x1620 bpp=32 stride=4352" 9.29 s
  -> EKRAN (fb0 mdss) rysuje z naszego userspace!
- eMMC: "mmc0: -524: cmdq: unable to set-up" (nocmdq), karta wyliczona.
- Touch synaptics_dsx_i2c 6-0020 probed (init_complete=0x01); fwu workqueue
  warns o brak firmware (brak userspace) — nieszkodliwe.
- /cache mount: brak śladu w konsoli (konsola ucina się ~12.4 s przez zalew
  printów HARET SIB/VDD/HOF z instrumentacji zegarów). Usunięte w build #69.
- Bootargs: + sdhci_msm.nocmdq=1. blacklist rozszerzona.

## 2026-12-13 17:20 — EKRAN czarny: przyczyna = mdss SMMU domain[2] (secure) bez urządzenia

Run #119-121 (build #68-73): pan_display rc=0, /cache montowany, proof written,
czysty reboot — userspace i eMMC w pełni działają. Ale piksele nie dochodzą:
mdss_smmu_attach_v2: "iommu device not attached for domain[2]" -> attach
całego MDSS zwraca -ENODEV -> mdss_mdp_clk_ctrl IOMMU attach failed ->
"no 1 type pipes available" -> MDP nie pobiera fb (wcześniej storm secure
faultów, wyciszony w #70/#71; konsola gubi linie przy zalewie).
Markery (build #73, sloty 260-264, zrzut 2208 B): 260=device_create wejście,
261=of_node ok, 262=0x202 (2 dzieci smmu znalezione, 2 utworzone),
263=domain 2 (secure probe wszedł), 264=domain 0 (unsecure probe SUCCESS).
Czyli secure cb probe pada — bo w blackliście jest msm_iommu_sec_init
(driver tworzący urządzenia secure-ctx, m.in. "mdp_1")! Bez niego
msm_iommu_get_ctx("mdp_1") nie znajduje ctx -> probe -EINVAL.
Test #122: usunięty msm_iommu_sec_init z blacklisty. Jeśli zawiesi boot,
fallback: patch mdss_smmu_attach_v2, by pomijał brakujące domeny secure
(continue zamiast return -ENODEV), zostawiając działający unsecure (mdp_0).

## 2026-12-13 18:02 — 🎉 EKRAN DZIAŁA (run #125, użytkownik potwierdził "TAK!!")

Pasy czerwony/biały/niebieski (ARGB 32bpp, 1080x1620, stride 4352) rysowane
przez nasz init i wypchnięte FBIOPAN_DISPLAY są WIDOCZNE na panelu.
Kluczowa poprawka: usunięcie msm_iommu_sec_init z blacklisty (driver tworzy
secure ctx "mdp_1"); bez niego mdss_smmu_attach_v2 zwracał -ENODEV na
domain[2] i cały attach MDSS padał. Markery: 262=0x202 (2 cb utworzone),
264=0x...0102 (probe domain 2 OK). Znany flake: mdss_mdp_driver_init potrafi
zawisnąć w mdss_mdp_res_init (marker 209 bez 210) — wtedy po prostu powtórzyć
skok. Przyrządy: markery smmu 260-264 wymagają zrzutu 2208 B (sloty >255).

## 2026-12-13 19:50 — Input (klawiatura/dotyk): TLMM GPIO-IRQ nadal martwe; drabinka

Ekran RGB działa (#125 potwierdzony przez użytkownika). Input: stmpe_keypad
probuje (input2), synaptics input zarejestrowane, ale /proc/interrupts
msmgpio IRQ (12 keypad, 21 touch, 85/87 volume) mają liczniki 0 i brak
zdarzeń ev. Kluczowe odkrycie: wczesną drabinką wyłączyliśmy
gpiochip_set_chained_irqchip w pinctrl-msm — przywrócone w build #74, ale
build #74-76 NIE SKOMPILOWAŁY SIĘ (gpiochip_set_chained_irqchip zwraca void,
błąd ret=), a mój łańcuch `make | tail && cp` przełknął błąd i pchał STARY
Image! Poprawione (#77, rc=0): chained IRQ jest w binarce, ale run #136
nadal 0 IRQ. #137 (#78 z printami HARET PIN + wymuszonym
irq_set_irq_type(parent, LEVEL_HIGH)) padł na flaky korupcji ftrace
(die capture DEAD0001, PC __get_vm_area_node przy trace eventach) — retry.
Lekcja: zawsze sprawdzać `make rc` jawnie (bez pipe!).

## 2026-12-13 20:10 — Diagnostyka inputu przez podpisany MODUŁ (bez zmian układu jądra)

Buildy #78/#79 (printy HARET PIN / patch podpisów modułów) deterministycznie
trafiają flaky korupcję ftrace przy starcie (die capture DEAD0001, PC
__get_vm_area_node przy eventach trace; wrażliwość na układ binarki).
Obejście: CONFIG_MODULE_SIG_ALL + klucz drzewa (signing_key.priv/.x509) —
haretdiag.ko podpisany scripts/sign-file sha512 ładuje się na każdym
buildzie z tego drzewa bez patchowania mod_verify_sig. Moduł czyta TLMM
(0x1000000, gpio12/21: io/cfg/status) i GICD SPI 208 (en/pend/act/cfg) i
polluje 15 s wypisując każdą zmianę. Init ładuje go przez init_module()
z /haretdiag.ko (w initramfs). Do skoku używamy Image #77 (7b1dba22,
sprawdzone: #136 doszedł do init). Oczekiwanie na użytkownika przy komputerze.

## 2026-12-13 21:05 — Znaleziona przyczyna serii DEAD0001: ioremap w IRQ z samplera gpio

Kolejne runy (#137-#143, build #77/#78/#79) ginęły przy ~0.1 s, dokładnie
po time_init a przed local_irq_enable (marker 35 set, 36 unset), z die
capture: PC __get_vm_area_node+0x2c, LR get_vm_area_caller+0x2c. To NASZ
haret_gpio_sample() (dodany w #77), który leniwie robił ioremap(0x1000000)
z handlera timera (kontekst IRQ; GFP_KERNEL/sleep w IRQ) — pierwsze
przerwanie po local_irq_enable. Fix (#80): haret_gpio_map() wołane raz w
start_kernel (przed IRQ), sampler tylko czyta. Lekcja: żadnych ioremap/allokacji
w timer handlerze.

## 2026-12-13 22:28 — PathTrust blokował init_module; .eh_frame PREL32 wywalał loader

Run #148 (build #83): initramfs init robi SYS_init_module("/haretdiag.ko")
i dostaje rc=-1; audit: "pathtrust: denied anonymous module loading".
PathTrust ma __setup("pathtrust=") (CONFIG_BBSECURE_PATHTRUST_BOOTPARAM=y):
dopisanie pathtrust=0 do /chosen/bootargs w naszym DTB wyłącza enforce
(hook dalej audituje, ale jako "denied (non-enforced)" i zwraca 0).

Run #149: już nie PathTrust, ale loader: "module haretdiag: overflow in
relocation type 261 val ffffffffbffc002000". Typ 261 = R_AARCH64_PREL32.
Jedyne PREL32 w module to .rela.eh_frame (.text.unlikely/.init.text/.exit.text).
Moduł był budowany bez -fno-asynchronous-unwind-tables (to drzewo 3.18 nie
ma tego w KBUILD_CFLAGS), więc GCC zostawił .eh_frame; loader (3.18 + grsec
RX/RW split) nie radzi sobie z tym PREL32. Fix: ccflags-y +=
-fno-asynchronous-unwind-tables -fno-unwind-tables (0 eh_frame, 0 PREL32).

Uwaga buildowa: make M=... wymaga env jak pełny kernel:
PATH=tools/aarch64-linux-musl-cross/bin:$PATH \
make -C kernel/abY299 ARCH=arm64 CROSS_COMPILE=aarch64-linux-musl- \
     CC=aarch64-linux-musl-gcc M=/tmp/haretdiag modules
(bez CC= Makefile wstawia scripts/gcc-wrapper.py z shebangiem python2,
którego nie ma na hoście).

Run #150: moduł ŁADUJE SIĘ: "insmod rc=0 sz=10212", "HARETDIAG: i2c-8
acquired, polling STMPE for 15s", "done ok=150" — I2C do STMPE1601 działa.
Ale czytał zły rejestr: KPC_DATA to 0x68..0x6C (nie 0x3A); 0x3A to inny
blok. v3 modułu czyta 0x68+5 B co 20 ms przez 18 s, loguje zmiany i HB,
na starcie raportuje KPC_CTRL_LSB (0x64, bit0=scan enable).

## 2026-12-13 23:15 — ALPINE 3.25.0 DZIAŁA w warm-boot (busybox ash jako PID 1)

Cel użytkownika "alpine/bash" osiągnięty. Recepta:
- st3: RD_MAX podniesiony 0x200000 -> 0x800000 (initrd 4.1 MB), przebudowany
  i podpisany kluczem drzewa (st3_sig.ko 410500 B), dalej ładuje się w Androidzie.
- initramfs = alpine-minirootfs-3.25.0-aarch64.tar.gz (dl-cdn) rozpakowany
  (8.5 MB), plus /init = statyczny C (musl) i /test.sh.
- Konfiguracja jądra bez DEVTMPFS i bez VT/fbcon: C-init robi mknod (kmsg, fb0,
  null, console), mountuje proc/sys/tmpfs, maluje pasy RGB na fb0, montuje
  /cache (mmcblk0p55, ext4), robi fork+execve /bin/sh /test.sh ze stdout/err
  do /cache/haret/alpine_shell.out, czeka, dumpuje /dev/kmsg do
  /cache/haret/alpine_kmsg.log, zapisuje wynik, reboot.
- BUG (naprawiony): PID1 nie ma fd 0/1/2 -> open() zwracał 1, dup2(1,1)
  no-op, close(out) zamykał fd 1 -> "sh: write error: Bad file descriptor".
  Fix: dup2 po open, zamykać tylko gdy fd>2; stdin z /dev/null.
- Dowód z runu #154 (odczyt przez root window):
  HELLO FROM ALPINE 3.25.0; Linux (none) 3.18.71-perf-g0f5ce2e #79 aarch64;
  uid=0; BusyBox v1.38.0, 309 apletów; apk-tools 3.0.11-r0; SHELL-OK.
- Odczyt wyników nadal wymaga roota: /data zaszyfrowane (dm-crypt), pstore
  dla shell zablokowany (SELinux), a Android przywraca 0770 na /cache.
  Wniosek: każdy odczyt = nowe okno exploita (loteria) ALBO cold boot
  z bootloadera poprawia skuteczność (obserwacja: udane okna po
  "fastboot reboot").

## 2026-12-13 23:25 — WDT WYŁĄCZONY: EN=0 działa! Sesja może żyć dowolnie długo

Build #84: po haret_wdt_selftest() (który sam pisze EN=1!) wołamy
haret_wdt_disable() -> writel(0, 0xB017008), odczyt slot 222.
Run #155 (jump z żywego okna, DTB wdttest, init śpi 45 s):
/cache/haret/wdt.log: heartbeaty co 5 s do mono=48.5 s,
"WDT-SURVIVED-45S", potem nasz czysty reboot().
WNIOSEK: APCS WDT jest zapisywalny z HLOS; EN=0 trwale go wyłącza.
Wcześniejsza teza "pety nie działają, bite rządzi" dotyczyła tylko RST;
EN=1 w trampolinie/self-teście sam uzbrajał WDT na ~32 s.
Teraz czas sesji ogranicza tylko nasza wola (i ewentualnie inne resety).

Następny cel: interaktywna konsola na ekranie+klawiaturze:
- jądro NIE MA CONFIG_VT/fbcon -> włączyć VT, VT_CONSOLE, FRAMEBUFFER_CONSOLE,
  FONT_8x16; bootargs console=tty0; dowód tekstu przez /dev/vcsa0.
- klawiatura: obejść martwy TLMM IRQ — w stmpe-keypad dodać poll-timer
  (np. 20 ms) wołający irq handler, albo własny wątek czytający KPC 0x68
  i wstrzykujący input_event; VT keyboard handler odbierze EV_KEY.

## 2026-12-13 23:30 — Build #85: VT/fbcon konsola na ekranie DZIAŁA; klawiatura: I2C_SLAVE_FORCE

Build #85 (.config +VT +VT_CONSOLE +FRAMEBUFFER_CONSOLE +FONT_8x16,
Image 4baf120a, 23.4 MB). DTB console=tty0. Run #156 (Alpine + /kbd +
sh -i na tty0, 60 s, dump /dev/vcsa0):
- /cache/haret/console2.txt: vcsa 25x80 z LOGIEM JĄDRA i promptem "~ #"
  -> fbcon rysuje na panelu, VT działa, shell -i żyje na tty0.
- kbd: "I2C_SLAVE failed" -> i2cdev_check_addr zwraca -EBUSY, bo klient
  stmpe (8-0040) już zajmuje 0x40. Fix: I2C_SLAVE_FORCE (0x0706).
Run #157 (kbd z FORCE, selftest ma wpisać "echo UINPUT-OK"): po JUMP
23:30:00 i oczekiwanym reboot() ~T+64 s telefon ZNIKNĄŁ z USB na zawsze
(nie ma go w lsusb; bus 001 żyje - mysz/BT widoczne). Hipoteza: kernel
zwisł przed reboot() (kbd/lock?), a WDT był wyłączony (EN=0), więc nie ma
auto-resetu. Telefon wymaga długiego power-press; dane #157 mogą być na
/cache (sprawdzić po powrocie).
LEKCJA: EN=0 tylko za bootargiem (np. haret_nowdt=1) dla sesji
interaktywnych; automatyczne runy zostawić z WDT ~32 s jako bezpiecznik.
PLAN: poller STMPE->uinput jako moduł jądra (input_register_device) jest
pewniejszy niż i2c-dev+uinput; albo FORCE + uinput po diagnozie zwisu.

## 2026-12-13 23:45 — Build #86: WDT EN=0 tylko za bootargiem haret_nowdt=1

main.c: __setup("haret_nowdt", ...) + if (haret_nowdt) haret_wdt_disable().
Domyślnie WDT zostaje uzbrojony (~32 s) jako bezpiecznik; długie sesje
interaktywne dostają haret_nowdt=1 w bootargs. Image 9a1e069b (build/86).
Przygotowany bezpieczny test kbd: /tmp/haret/kbdonly.dtb + kbdonly-initramfs
(15 s, /kbd raw bez uinput, bez shella, dump vcsa+kmsg). Do uruchomienia po
powrocie telefonu. Stan wstrzymany: telefon zniknął z USB po runie #157
(prawdopodobnie zwis jądra przed reboot; EN=0 => brak auto-resetu);
wymagany długi power-press, ewentualnie sudo xhci rebind.

## 2026-12-14 00:20 — Run #158: uinput→VT→shell DZIAŁA; klawiatura czeka na żywy test

Run #158 (build #85, DTB console=tty0, init z /kbd FORCE + selftest):
- kbd.log: "kbd: i2c-8 ok" (I2C_SLAVE_FORCE omija EBUSY od klienta stmpe),
  "kbd: uinput created", "selftest injecting", HB raw=00 00 00 00 00 nfail=0
  -> poller KPC (0x68×5) czyta bez błędów; idle = same zera.
- kernel: "input: haret-keypad as /devices/virtual/input/input6" -> VT kbd
  handler podpięty do uinput.
- console2.txt: po samotestcie shell wykonał "gdkz mlxmnz" ("echo uinput"
  z przekręconymi literami, bo inject_str używa KEY_A+offset zamiast tabeli
  Linux keycode'ów) => CAŁA ŚCIEŻKA EV_KEY->VT->tty->shell->exec działa.
- init reboot zadziałał, Android wrócił. Wniosek: wcześniejszy "zwis"
  #157 to był najpewniej ten sam przebieg (nie hang), a brak odświeżonych
  plików wynikał z tego, że #157 był NIEUDANYM skokiem (A/B, bez C)
  — do potwierdzenia następnym razem pełnym zrzutem trampoliny (grep
  "prd: " NIE z prefiksem adresu!).
Run #159: live test — /kbd bez samotestu, sh -i na tty0, okno 90 s,
bootargs + haret_nowdt=1 (build #86, EN=0 opt-in). Czekamy na wynik.

## 2026-12-14 00:35 — PAUZA (telefon odłączony na noc)

Pełny handoff i procedury: haret-warmboot-handoff-2026-12-14.md. Artefakty w
keyone-re/haret-artifacts/2026-12-14/. Jutro: live test kbd v3 (0x3A/BBRY).
