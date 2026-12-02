# Artifact registry

Provenance:
- **device** = pulled read-only from the phone in a transient root window.
- **fota** = extracted from `firmware/abt975/full.zip` (ABT975 OTA package).
- **aboot** = ELF carved from the ABT975 aboot image (`emmc_appsboot.mbn`).
- Hashes are SHA-256, first 32 hex chars shown.

## Device partitions (`artifacts/device/tzresearch/`)

| file | partition | size | sha256[:32] | notes |
|---|---|---|---|---|
| `tz.img` | p5 tz | 2,097,152 | d9a9f023ad66562d8f7f66b00cd43a3a | prefix == FOTA `qcbc/tz.mbn` |
| `aboot.img` | p7 aboot | 2,621,440 | 3a3f15cab48348c310ef680ca8f27c16 | prefix == FOTA `emmc_appsboot.mbn` |
| `sbl1.img` | p3 sbl1 | 2,097,152 | 15a8379cce2f9acdda50a3e34d000904 | |
| `rpm.img` | p4 rpm | 524,288 | 3d5d03b02dce4b92c7edea211daa030a | |
| `devcfg.img` | p6 devcfg | 264,192 | 51ffd7405bc6e7d8e8e0b62c60940b22 | AArch64 ELF |
| `keymaster.img` | p13 keymaster | 524,288 | 1893fdbf38ad77127dfe5c67fab8a656 | ELF32 TA, 226,008 B payload |
| `lksecapp.img` | p14 lksecapp | 131,072 | c1153f5518d7c3ba7c132182f643324a | ELF32 TA, 57,352 B payload |
| `cmnlib.img` | p15 cmnlib | 262,144 | f1c128eb2cb10042ac61cd07ed3aae9e | ELF32, 201,280 B payload |
| `cmnlib64.img` | p16 cmnlib64 | 262,144 | 6e58bfa1f48e3f71b16f0c61b4b2c8df | ELF64, 255,936 B payload |
| `devinfo.img` | p21 devinfo | 1,048,576 | 19a69cce5ea7ee88a1751ea93ad1e6e3 | BCB magic `ANDROID-BOOT!`, +0x10=1, +0x18=1 |
| `sec.img` | p27 sec | 131,072 | f71570f02c2fa64f54586ba9580cf19f | data |
| `misc.img` | p35 misc | 1,048,576 | 30e14955ebf1352266dc2ff8067e6810 | data |
| `fw/` | `/firmware/image` | — | — | runtime TAs: cmnlib, securemm, mdtp, isdbtmm, fpctzapp, goodixfp, alipay, mba, contents.txt |

## Extracted payloads (`artifacts/extracted/`)

| file | source | size | sha256[:32] |
|---|---|---|---|
| `tz_dev.elf` | tz.img | 1,536,000 | 866a4710a46ce61d5be9139c67033054 |
| `keymaster_dev.elf` | keymaster.img | 226,008 | d233e7bbd3152b80abb0a375e49e6d70 |
| `lksecapp_dev.elf` | lksecapp.img | 57,352 | 9f81ed73085e0c4916387f242fcd3ae2 |
| `cmnlib_dev.elf` | cmnlib.img | 201,280 | 29625c385ac1a9e30ab984aee233d0d6 |
| `cmnlib64_dev.elf` | cmnlib64.img | 255,936 | ff49761c4fe4bdb5caa3f1dc35c98a90 |

## TAs embedded in the aboot (`artifacts/aboot-ta/`)

| file | manifest | size | sha256[:32] | notes |
|---|---|---|---|---|
| `aboot_ta.elf` | `m=x;n=blackber;p=b:9ba618ff2d701` | 127,200 | b8f74a3d58da88f5ca2fd680bb65fbf5 | BIDE/RPMB/fuse strings |
| `aboot_ta2.elf` | `n=keymaster;p=b:9aa408f709;s=ff00` | 226,008 | 16bb371a869eda86336c44ae13170dce | different build from `keymaster_dev.elf` |

## FOTA references (`firmware/abt975/extracted/...`)

| path | size | notes |
|---|---|---|
| `qcbc/tz.mbn` | 1,535,872 | == tz.img prefix |
| `emmc_appsboot.mbn` | 1,784,576 | == aboot.img prefix |
| `blackberry_abt975.img` | 117,440 | truncated tail (FOTA artifact); not a full ELF |
| `qcbc/fh/prog_emmc_firehose_8953_ddr.mbn` | — | EDL programmer (not analyzed) |
