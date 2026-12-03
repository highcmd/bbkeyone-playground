# Offline audit 2026-12-03 — AuthBoot/RTAS, keystore loader, keymaster/lksecapp, TA trust

Device: own BlackBerry KEYone BBB100-2 (ABT975, MSM8953, Android 8.1,
production-fused). All work here is **offline static analysis**; the
phone was left in fastboot and was not touched for these findings.
Inputs: LK image
`firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn`,
TZ/TA artifacts under `tz-research/artifacts/`, kernel source
`kernel/abY299`, boot/vendor images, and the ABT975 autoloader host
tools. Four independent analyses were used (three Claude subagents and
Gemini via the logged-in `agy` CLI); conflicts were resolved against
wire/protocol evidence.

Related detailed state: `lk/PROGRESS.md` (sections 2026-12-03),
`tz-research/notes/HANDOFF.md`, `authboot-survey.md`, `tz-survey.md`,
`ta-survey.md`, `keymaster-legacy.md`, `loader-race.md`.

---

## 1. AuthBoot/RTAS (P3) — no signing oracle; replay only with a captured response

### Protocol (verified against pcauthtool + LK)

- PC host messages: 0x2000 handshake (28 B), 0x2003 device-password
  response (72 B: cookie, type, SHA-512 password hash[64]), 0x2005 RTAS
  response (528 B: cookie, type, status i32, rtas_resp[512],
  rtas_resp_len=512).
- Device messages: 0x2001 handshake info (548 B), 0x2002 password
  challenge (32 B: failed/max attempts, iterations, salt[8],
  entropy[4]), 0x2004 RTAS challenge (524 B: cookie, type,
  rtas_chal[512], rtas_chal_len).
- 0x2005 `rtas_resp` body: `u16 len1 | u16 len2 | block1 | block2`
  with `len1+len2+4 <= 512`. block1 is LK's custom length-first LTV
  (length varint, tag varint, data); block2 is DER
  `30 81 (len2-3) 02 sl <r> 02 sr <s>`. LK hashes block1 with SHA-512
  and verifies the ECDSA P-521 signature in block2 under the RTAS key.

### What the RTAS key is

- 35 key-table entries at `0x8f7990a0` (NVSIG at `0x8f6e6304`,
  AUTHBOOT at `0x8f6e5788`), 136-byte type-4 blobs. These are the
  **server's ECDSA P-521 public key**, not private material: the
  challenge builder (`0x8f65be14` -> crypto `0x8f66fe44`) performs
  **ECIES encryption to the server** with 128 B of fresh entropy; the
  response verifier (`0x8f66fb7c`) verifies the server's ECDSA
  signature with the same public key.
- pcauthtool (`BBAuthDecryptRtasBlob2`) is a network client: TCP to
  `rtasinsidebb.rim.net:16415`, NTLMSSP login with the user's RTAS
  username/password, forwards the 0x2004 blob, and relays the server
  payload into 0x2005. There is no local signing/decryption and no
  RTAS private key on the host or in LK.
- Resolution of the conflicting "LK signs" interpretation: the 0x2004
  payload's second element is 99-107 B and variable, while a P-521 DER
  signature is ~139-141 B; the builder consumes 128 B of entropy; the
  wire protocol requires the server to decrypt. The LK routine is
  ECIES, not ECDSA sign.

### Real weakness (not usable now)

The verifiers do not bind `block1` to the fresh 0x2004 nonce. A
legitimately server-signed NVSIG 0x2005 response could be replayed
verbatim (the public key is image-global, so even across ABT975
units) after triggering 0x1016 to set the heap context. The AUTHBOOT
slot path additionally checks tags 1/3 against device-derived
prdid/pin and tag 2 against the 0x2004 header echo, so it is
device-identity-bound but still not nonce-bound. We do not possess a
captured response, and contacting the vendor RTAS service is out of
scope/unauthorized.

**Verdict: closed.** No forging without the vendor private key.

---

## 2. Keystore/SSD loader double fetch (P1) — real bug, boot-consumed

- Correction: `QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ` 0xC054970D goes
  qseecom_load_external_elf -> SMC 0x32000301 -> `0x8658270c` ->
  `0x8659187c` -> `0x8658f140`, which copies the ELF header/segments
  into TZ buffers and then verifies the TZ copies. It never reaches the
  double-fetching loader. The old 0/27 APP_START race result is
  explained by copy-before-verify.
- The real verify->copy double fetch is `0x865a0f08`: SSD verify at
  `0x865a1110`, QSEE_Dynamic verify at `0x865a11bc`, then memcpy at
  `0x8659de04` from the same NS shared buffer to `0x866f8000`.
- Trigger: `QSEECOM_IOCTL_CREATE_KEY_REQ` 0xC0249711 (UPDATE
  0xC0449718, WIPE 0xC0089712) -> QSEOS_GENERATE_KEY 0x11 -> SMC
  0x32000501 -> `0x865a156c` -> `0x865a0f08`. The image is supplied by
  the NS listener `SSD_SERVICE 0x3000` into a registered BUF_RW buffer
  (table `0x86615d28`), not by the ioctl caller.
- Listener takeover: qseecom_register_listener has no UID check, only
  `__qseecom_is_svc_unique`; qseecomd normally owns 0x3000, so killing
  it and registering as uid 0 in a permissive window would make the
  verified buffer attacker-owned.
- The blocker is a one-shot flag at `0x866176b0+0x18`. A successful
  load sets it and nothing clears it in-boot (keymaster unload is
  refused). Failure clears it, so retries are possible; an SSD-only
  failure leaves the SSD context flag set, so later attempts skip SSD
  verification and race only the QSEE_Dynamic verify.
- Boot evidence: the unit uses FDE + ICE; vold in `post-fs-data`
  calls `set_hw_device_encryption_key` for the `aes-xts` key, waits for
  `sys.listeners.registered`, and issues CREATE_KEY on **every unlock**,
  before zygote/framework. The flag is therefore consumed at boot
  before any post-boot root window. A pre-unlock window would require
  compromising init/keymaster HAL/qseecomd/vold.
- The defect remains a real double fetch, but with the current
  primitives it is not reachable post-boot.

**Verdict: closed post-boot.**

---

## 3. keymaster and lksecapp (P2) — no write primitive

- keymaster 0x10c EXPORT accepts `size` without a `>= 0x120` check; it
  copies 0x120 bytes into a 0x1000-capacity context and feeds
  `size-0x120` (underflowed) into an HMAC update. The attacker length
  is a **read** length; every destination copy is capacity-bounded
  (0x120 into 0x1000; fixed 0x20 final). Same pattern in 0x109, 0x10d
  (gated), 0x10f, and the SOTER handlers (fail earlier). Effect: `-33`
  or TA death, no memory corruption.
- The 12-byte tag/value parser used by 0x108/0x10f/0x111/0x112 has
  thorough overflow and bounds checks; blob lengths only reach bounded
  copies.
- lksecapp cmd 0/3 are hard-blocked by `qsee_fuse_read(1)` returning
  `-9` (LK end-milestone) before dispatch. Without the gate, `len` has
  no upper clamp/alignment, but the storage transfer is a fixed 8
  sectors (4 KiB) at sector 0 of the `lk%d` partition; `len` only
  affects shared-buffer register/prepare (likely -4/-5 or DoS).
- The previously queued 0x109 size=1 and 0x10c size=1 tests are worth
  running only to confirm the read-only/DoS verdict.

**Verdict: closed as a code-exec/write path.**

---

## 4. TA trust anchor (P4) — strict fused BlackBerry root

- `apps_root_cert_index`/`msa_root_cert_index` default to 0 when absent
  from devcfg. `0x86592480` is only a config-index vs QFPROM-index
  consistency check; index 0 skips that cross-check
  (`0x8659252c`/`0x865925b0`), not root verification.
- The anchor comes from `get_oem_pk_hash 0x865d4178`: when the
  per-index fuse flag is set it reads the fused 0x20-byte hash from
  QFPROM `0xA41E0..0xA41FF`; otherwise a built-in default table
  (`0x865f7699`). The fused value is
  `6ee34c87a44d9a912b05744f511049540123b086ab6937d734b5bef70a5fc663`
  = SHA-256 of the BlackBerry production **BB Root CA (secure)** DER.
- The runtime keymaster is the aboot-embedded image; its root DER hash
  is byte-identical to the fused value. The p13/p14 SecTools test-chain
  images have distinct roots and are **not** the runtime-verified
  images. `DEBUG=2` also appears in the production BlackBerry chain,
  so it is production-valid and not a test-mode bypass.
- The APP_START handler `0x86581694` -> `0x8658f140` is the
  partition/dynamic image parser; the auth-entry/OU parser
  `0x865d2ca8` calls `get_oem_pk_hash` at `0x865d3078` and compares
  cert/segment hashes against the anchor.
- A self-signed custom TA is rejected. The only signing-independent
  avenue is the P1 dynamic-loader double fetch, which is boot-consumed.

**Verdict: closed.** No self-signed TA load.

---

## 5. Final conclusion (current primitives)

With the primitives available on this production-fused unit (per-boot
KGSL physical R/W, GhostLock root, AuthBoot/fastboot access, TEE
command surfaces), **no reachable path to bootloader unlock or a
persistent boot-verification bypass was found**:

- P3 RTAS: no signing oracle; forging needs the vendor private key.
- P2 keymaster/lksecapp: no write primitive.
- P1 keystore double fetch: one-shot consumed by vold at boot.
- P4 TA trust: strict fused BlackBerry root; no self-signed TA.

Root remains per-boot (KGSL/GhostLock). The remaining theoretical
avenues are:

1. A genuine TEE code-exec bug in a parser surface not yet fuzzed
   (fingerprint, goodixfp, securemm, mdtp, isdbtmm, alipay, mba, or a
   deeper keymaster/BIDE pass). This is the subject of
   `ta-fuzz-plan-2026-12-03.md`.
2. A pre-unlock/early-boot compromise (would have to run before vold's
   first key operation; no primitive today).
3. Vendor-signed artifacts that are not available (a captured RTAS
   response, an OEM-signed Firehose programmer for EDL).

The persistent lever, if a TEE bug is found, is the RPMB record 2012
`FACTORY_MODE` state (set by `oem set-factory-mode`/`set_bootmode(0,0)`),
after which LK continues booting an unauthenticated image. That is a
persistent state change and requires explicit owner approval before any
attempt.

---

## References

- `lk/PROGRESS.md` — LK/AuthBoot state, RTAS mapping, canary finding,
  P1/P2/P3/P4 sections.
- `tz-research/notes/loader-race.md` — the closed ION/APP_START race.
- `tz-research/notes/keymaster-legacy.md` — keymaster command map.
- `tz-research/notes/authboot-survey.md` — AuthBoot/RTAS command map.
- `tz-research/notes/tz-survey.md` — TZ loader/verifier addresses.
- `tz-research/notes/ta-survey.md` — TA inventory and prior surfaces.
- `tz-research/notes/ta-fuzz-plan-2026-12-03.md` — next project plan.
