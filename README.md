# BlackBerry KEYone (BBB100-2 / ABT975) — root & bootloader research

Security research on a **BlackBerry KEYone BBB100-2 (ABT975)**: trying to obtain
root and (if possible) unlock the bootloader to run an alternative OS.
Everything here is tested on the owner's own, disposable device.

## Status at a glance

| Thread | State |
|---|---|
| Bootloader unlock | **Blocked by design.** Fused production BlackBerry trust anchor (verified), AuthBoot with `AUTH_EN`, RTAS token server required. See `tz-research/`. |
| Transient root (GhostLock) | Worked: `uid 0` with `CapEff=0`, per boot, no persistence. Archived in `exploits/root-key1/`. |
| Root via kernel bug (KGSL) | **Works (confirmed 2026-12-02), per boot.** CVE-2021-1905 gives arbitrary physical R/W; the in-place `cred` patch makes the targeted child `uid 0` with the shell SID preserved. The same primitive zeroes `selinux_enforcing` (Permissive) and `pathtrust_enforce` (root may exec from `/data`). |
| Authenticated BIDE replay | **Works (confirmed 2026-12-02), per boot.** The TEE session nonce is read from the kernel `bide_tz` ctx and replayed from a userspace QSEECom client: `2002` with the device BIDE key store returns status 0 with a TEE report hash and ECDSA signature. |
| Demo / proof | Rooted process writes `/sdcard/root_id.txt` and (best effort) serves a root shell on `127.0.0.1:4444`. |

## Warm-booting LineageOS 15.1 from microSD

The warm-boot port (KGSL root window -> `st3.ko` jump -> LineageOS 15.1 with
system/vendor/data on the SD card) has a self-contained toolkit in
[`warmboot/`](warmboot/README.md):

```bash
./warmboot/build.sh              # kernel Image, initrd.gz, t2.dtb, rootscan, modules
./warmboot/build-images.sh       # optional: rebuild Lineage system/vendor raw images
./warmboot/prepare-sd.sh /media/$USER/SDCARD
./warmboot/run.sh                # with the phone in stock Android + adb enabled
./warmboot/pull-logs.sh          # after returning to stock
```

See [`warmboot/README.md`](warmboot/README.md) for prerequisites, target
specifics, vendor binary patches and recovery notes.

## Device profile

- SoC: Qualcomm MSM8953 (arm64 kernel, 32-bit ARM userspace exploit)
- Kernel: Linux `3.18.71-perf-g0f5ce2e` (built 2019-03-28), Android 8.1, SPL 2019-04-05
- Hardening observed: KASLR **off**, `CONFIG_DEBUG_LIST=y`, PAN/UAO, HARDENED_USERCOPY,
  grsecurity (`gr_set_role_label`, `GRSEC_SETXID`), `panic_on_oops=1`, `panic_timeout=5`
- SELinux enforcing; exploit processes stay in the `u:r:shell:s0` domain

## Repository layout

```
tools/
  kgsl-a64-kread3.c     userspace exploit source (KGSL SVM double-map -> forged PTEs)
  gen_rootscan.py       generator: injects gw_window(), children, physical task scan,
                        in-place cred patch and the demo root-shell listener
  kgsl_night.sh         overnight driver: build, reboot, scan physical windows, detect ROOT
  kgsl_auto.sh          older phase/state driver (unused)
  gen_fork.py, kgsl_fork.sh   fork/slab variant (abandoned)
exploits/
  gonvar/exploit/kgsl-forge.c  reference CVE-2021-1905 armv7 PoC
  root-key1/                   GhostLock futex-PI UAF exploit (historical transient root)
tz-research/                   bootloader / TEE research (AuthBoot, keymaster, fuses, TAs)
  notes/  tools/meta_image.py
```

## Current track: KGSL CVE-2021-1905 → forged user PTEs

Chain, in short:

1. Race the KGSL SVM mapping (CVE-2021-1905) so a freed page is retained in an
   orphan GPU mapping.
2. Reclaim that page as a PTE page of our own 32-bit process (sprayed 1 MiB
   `MAP_SHARED` regions).
3. One GPU submit (`gw_window`) rewrites all 512 PTEs, mapping our VA range
   `[rb, rb+0x200000)` onto an arbitrary 2 MB physical window; `mprotect`
   flushes the TLB and `SETTLE()` handles cache coherency.
4. Scan physical memory for a live `task_struct` (pid + comm liveness oracle),
   self-calibrate the direct map, then patch the task's `cred` **in place**.

Verified facts baked into the code:

- Direct map: `VA = 0xffffffc000000000 + (PA - memstart_addr)`, with
  **`memstart_addr = 0x10000000`** on this unit (derived from empty `list_head`
  self-pointers of the found `task_struct`; 4 GB variant).
- PTE template: low word attrs `0x…fd3`, high word `0x00e00000`
  (PXN/UXN/dirty). For `PA >= 4 GiB`, address bits 47:32 replace `hi[15:0]`.
- `task_struct` offsets: `pid +0x3c8`, `comm +0x568`, `real_cred +0xa00`,
  `cred +0xab8`.
- `fork()` **copies** the credential (`copy_creds → prepare_creds`, `usage≈2`),
  so the scanned target is usually a child; that child becomes `uid 0` itself.
- In-place patch: zero `uid/suid/euid/fsuid`, keep the GID family at 2000 for
  group access to `/data/local/tmp` (mode 0771), set the first four capability
  sets to `0xffffffff`, leave `securebits`/`security`/keyrings untouched.
  `cred->security` (SELinux SID) is preserved — the task stays `u:r:shell:s0`.
- The old pointer-swap to `init_cred` gives `Uid: 0` but changes the SID to the
  kernel context, so the task cannot perform userland I/O. Do not use it.

Demo artifacts produced by a rooted child (best effort):

- `/data/local/tmp/root_id.txt` and `/sdcard/root_id.txt` — real `id` output
  (`uid=0(root) gid=2000(shell)`) plus `/proc/self/status` (`Uid: 0 0 2000 2000`,
  `CapEff`).
- Root shell listener on `127.0.0.1:4444` (`setsid`, survives the adb session).
  From Termux: `pkg install netcat-openbsd`, then `nc 127.0.0.1 4444` and `id`.
  Note: a normal root-checker app will still report "no root" — there is no
  system-wide `su`, only one transiently rooted process.

## BIDE nonce replay (authenticated TEE channel)

The blackber TA gates its BIDE commands on SHA-512 over a TZ-issued session
nonce that normally lives only in the kernel driver. The exploit reads
`ctx.tz.nonce` (`bide_tz.c` ctx = `0xffffffc00197c8a0`, nonce at +8) through
the KGSL physical R/W; `tools/bide_nonce.py` turns it into a per-counter hash
table. `tools/bide_probe.c` (aarch64, links the vendor `libQSEEComAPI`) starts
`blackber` from HLOS, walks the table past status `144` (nonce mismatch) and
sends BIDE commands:

- `2002` sign-data with the device key store
  `/data/data/com.blackberry.bide/files/com_blackberry_bide_pk` (116 B) ->
  status 0, XML report (+4), SHA-256 report hash (+0x404), 64-byte ECDSA
  signature (+0x424).
- `2005` validate-keypair -> `31` for a non-point public key, `32` for a valid
  P-256 point that does not match the store.
- `2000` add-section -> `140` in 0 ms for every address/size: the TZ
  shared-buffer service is never initialised on this firmware (the only
  kernel caller, `secop_kernel_module_init`, is not compiled); `2004` -> `145`.
- the 44-byte `report_hash` is inserted verbatim into `<kbidehash>` with no
  XML escaping and is signed by the TEE (content injection, bounded to 44 B).

Run it after the exploit parks (`[P] pathtrust_enforce now=0`):
`bash tools/run_bide.sh`. A successful call advances the TA counter without
advancing the kernel's copy, so kernel BIDE operations return `144` until the
next reboot.

## Build & run

NDK used:

```
/home/dev/cdda-bb/tc/android-ndk-r19c/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi27-clang
```

Regenerate + compile a check binary:

```bash
python3 -I tools/gen_rootscan.py tools/kgsl-a64-kread3.c /tmp/rs.c
armv7a-linux-androideabi27-clang -static -O2 -w -o /tmp/rs /tmp/rs.c
```

Overnight driver (reboots the phone between tries, pushes the fresh binary and
scans the physical ranges known to be safe):

```bash
nohup bash tools/kgsl_night.sh >/dev/null 2>&1 &
```

- Log: `/tmp/kgsl_night.log`; per-try console: `/tmp/nightscan.console`
- Success markers: `[C] patched … ok=1`, `[C] ROOT achieved`, `[R] child … got uid 0`
- Proof: `/data/local/tmp/root_proof`
- Manual single try (range overridable):

```bash
adb shell 'env ALIAS=1 START=0x90000000 END=0xafe00000 /data/local/tmp/kgsl-a64-night'
```

## Portability / requirements

- Same target, same kernel: the hardcoded `task_struct` offsets (`pid/comm/cred`)
  and the KGSL race/spray tuning are specific to this ABT975 3.18 build. Other
  models or kernels need those re-derived; a wrong physical window can hard-hang
  the phone (physical power-cycle).
- Build needs an ARMv7 NDK providing `armv7a-linux-androideabi27-clang`;
  `tools/kgsl_night.sh` hardcodes `NDK_BIN`, so edit that path.
- Runtime needs only USB debugging (adb, shell authorized). No bootloader
  unlock is required.
- `tools/gen_rootscan.py` + `tools/kgsl-a64-kread3.c` are self-contained; the
  proprietary firmware blobs and pulled partitions are not needed to build or
  run the exploit.

## Bootloader unlock research (summary)

- The fused OEM anchor was decoded and verified: the five `OEM_PK_HASH` QFPROM
  rows hash to the DER of the **BlackBerry Root CA (secure)**; `OEM_SEC_BOOT`
  has `PK_HASH_IN_FUSE | AUTH_EN`. A self-signed boot chain cannot pass.
- The keymaster `0x203` device-info gate is a per-boot BSS bit (not a hardware
  fuse); a fastboot type-1 meta-image reaches `write_device_info`, but the
  persisted record does not change `ro.boot.flash.locked` or AuthBoot.
- ABT975's LK flash parser carries explicit guards for the 2017 integer-overflow
  bugs (sparse/meta/mmc_img); only OOB reads and a weak single-NUL meta-name
  write remain.
- RTAS-protected AuthBoot commands need a token from
  `stmtokenservice.rim.net`; there is no local token-minting path.
- Remaining theoretical routes: code execution in TEE (QSEE loader double-fetch
  from the HLOS ION buffer was tested and closed; a test-signed TA would need
  the SecTools private key), PBL/Sahara, or a different class of LK bug.

Details: `tz-research/notes/` (`HANDOFF.md`, `keymaster-legacy.md`,
`ta-survey.md`, `ta-survey-fingerprint.md`, `authboot-survey.md`,
`loader-race.md`, `findings.md`).

## Safety notes

- `panic_on_oops=1` + `panic_timeout=5`: most kernel faults reboot the phone;
  some XPU-protected physical windows hard-hang it (physical power-cycle needed).
- The exploit parks holding a KGSL fd so the GPU does not wedge after the run.
- Everything is per boot. A reboot clears root and any SELinux overrides; only
  files under `/data` and `/sdcard` persist.
- This repository targets one specific, owner-controlled device. Do not point
  it at hardware you do not own.

## References

- CVE-2021-1905 — Qualcomm KGSL SVM double-mapping / use-after-free.
- `exploits/gonvar/exploit/kgsl-forge.c` — public reference PoC lineage.
