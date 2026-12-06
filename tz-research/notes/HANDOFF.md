# HANDOFF — KEYone TEE research (start a fresh session here)

Device: user's own BlackBerry KEYone BBB100-2 (ABT975, Android 8.1, MSM8953).
Goal: LineageOS/persistent root; bootloader unlock is the gate.

## Update 2026-12-05 (evening): boot-LUN HWI edit is the live campaign

Target: the HWI text in the eMMC boot LUN (`hwi` container partition,
boot1 sector 8151, and/or `bbss` 34..206). Set `bbss_insecure=true` and
recompute the checksum; `bsis_type=bsis_disabled` is NOT a lever (the LK
only tests `bbss_insecure=="true"`, `bbry_target_hwi_init` 0x8f657080 ->
0x8f798fb4).

- **Checksum convention confirmed** from the LK parser 0x8f63d068: FNV-1a,
  seed 0x811c9dc5, `h = h*0x01000193 ^ byte` over the key bytes then the
  value bytes, no separator/EOL, `chksum` line skipped; text <= 0x1000 B,
  NUL-terminated. That is `hwi_tool.py`'s `kv` variant.
- **Correction:** the old "hwi@8151 is empty" read predates the CMD6 fix
  and actually read the USER LUN. The real text has not been read yet;
  `mmc_seq` (dual range 34..209 + 8151) is installed as
  `/data/local/tmp/mmc_one`.
- **Window constraints:** a capable-only GhostLock window is useless
  (Enforcing blocks block devices and `setenforce`; PathTrust blocks exec
  from /data once the capable hook is empty - the MMC helper MUST be
  started before stage 2). A stage-1-first cycle usually loses the phone
  to a reboot ~40 s later. The rootd script now starts the helper on every
  boot it touches and retries stage 2 in-window.
- **Current attempt:** switched to the KGSL scanner (`tools/kgsl_auto.sh`)
  which yields root+permissive+PathTrust-off in one run; after ROOT the
  helper can be exec'd from /data even post-window. Bands: phase 1
  0x48800000.., phase 2 0x40000000.., etc.
- **EDL:** blog ring evidence (dumped with `dd` from a root window) shows a
  D+ short present before power-on suppresses the BC1.2 SDP latch and no
  dload path is taken; the short must start AFTER `usb:: sdp` (+1.9 ms)
  and cover the `usb:force_eDL` decision (+65 ms). The Pico's GP2 tap is
  electrically dead on the old wire; re-tap to the owner's manual-short
  node. Manual: power on with no short, short ~1.0-1.4 s later, hold
  ~150 ms, release, re-cycle VBUS.

## Running now (no LLM needed)

`bash tools/run_night.sh` is running (check: `pgrep -af run_night`). It reboots
the phone every ~4 min, wins a transient root window via
ghostlock-selinux + ghostlock-capA (about 1 boot in 2), then runs
`/data/local/tmp/qsee3 --wait-signal --fuzz` which:
- keymaster TA: 0x109 oracle, structured passes, full cmd matrix, keymaster ID
  sweep 0x114..0x1ff (new), fault phase DISABLED (FUZZ_NOFAULT=1)
- fpctzapp TA: real ION transport queries (template id, finger count, sensor
  info, 2 enrol challenges, build info, hw-auth) + cmd sweeps 0..0x30 / 0xb
- blackber TA: BIDE storage read (1131) + ID sweep
Logs: /tmp/night.log, /tmp/night_iter_<n>.log, pulled logs
/tmp/night_<n>_fuzz_*.txt. Markers on device: /data/local/tmp/hfpc_on,
/data/local/tmp/hbb_on (v0 markers removed).

Check status cheaply:
  tail -20 /tmp/night.log; grep -E "race_fuzz rc=" /tmp/night.log | tail -8

## Established results (do not redo)

- fpctzapp transport cracked: request header {u32 ion_size, u32 phys} via
  QSEECom_send_modified_cmd (ifd offset 4), real packet in ION buffer
  (+0 cmd/param, +8 status, +0xc count/id, +0x10 data). See
  ta-survey-fingerprint.md.
- blackber/BIDE: kernel source drivers/bide/tzbb_protocol_public.h; HLOS
  cmds 2000-2005, 1131 read, 1132 update-sensor. 1131 returns sensor DB.
- keymaster: 0x109 accepts the authentic 0x350 blob and IGNORES +0xc/+0x10.
  Legacy v0 (cmds 1-4) reachable via a direct /dev/qseecom client (LOAD_APP
  with app_arch=ELFCLASS32 + SET_MEM_PARAM); cmd1 hangs the TA forever,
  cmd3/4 gated by the 0x21418 blob validator with -4 unless a genuine
  0x644 old keyblob is supplied (v0 import/generate share that gate).
- Unlock: AuthBoot whitelist byte-identical 2017/2018/2019 autoloaders
  (ABG366 checked), lock-only since launch, RTAS factory mode needs
  stmtokenservice.rim.net tokens. ABT975 LK fastboot image parsers: the
  2017 integer-overflow bugs are all patched; remaining issues are OOB
  reads only. No fastboot->LK RAM write.
- Nightly driver hardening: timeouts on all adb calls, faster stage1 gate
  (proceed on ghost_written), GE retries, transient adb-loss tolerance.

## Open leads

1. TEE memory corruption: blackber BIDE nonce-gated parsers (2003 nonce +
   SHA512 -> 2002/2005 with valid nonce) — gated by /data/local/tmp/hbide_on
   in the client; risk: desyncs kernel BIDE session until reboot, do not
   touch 1132 (DB write). FPC deep parsers need enrolment/auth context.
2. Different LK bug class (command dispatch/logic), not image parsers.
3. Keymaster vendored 0x1001-0x1004 handlers (0x77c validator format unknown).

Key memory files: ~/.claude/projects/-home-dev-deeps/memory/
(keyone-unlock-blocked, keyone-keymaster-hal, keyone-fpc-ta,
keyone-blackber-bide, keyone-ghostlock-root).
Research notes: tz-research/notes/ (ta-survey*, keymaster-legacy,
authboot-survey, night-2026-11-26).

## Update 2026-12-02: KGSL phys-write root + permissive (new capabilities)

- New root path (not GhostLock): CVE-2021-1905 forged user PTEs give arbitrary
  physical R/W; in-place cred patch (fork COPIES the cred, usage~2) makes a
  child uid 0 with cred->security/SID preserved, and the same phys write zeroes
  selinux_enforcing (VA offset 0x1507200; PA = offset + memstart_addr) ->
  Permissive. memstart_addr = 0x10000000. Full CapEff=ffffffffffffffff.
  Root shell on 127.0.0.1:4444 (connect with `toybox nc` from adb or Termux).
  Proof: /data/local/tmp/root_proof, root_id.txt; SID stays u:r:shell:s0.
- Repo: tools/kgsl_night.sh, tools/gen_rootscan.py, tools/restart_night.sh,
  tools/probe_capabilities.sh, tools/probe_tee.sh, tools/find_bide_ctx.sh.
- Constraints measured on this boot: ro.boot.flash.locked=1, verity
  active/enforcing, bbss_wp_type=permanent, CONFIG_MODULE_SIG_FORCE=y (SHA512),
  no CONFIG_KEXEC, DM_VERITY on. BIDE hashes keymaster/QSEECom HAL sections.
- NEW LEAD (reopened by phys R/W): the BIDE session nonce is kernel-only, but
  drivers/bide/bide_tz.c keeps `static struct _tz_globals ctx` holding
  nonce_data_t {session[64], counter}; tz_call() overwrites cmd->nonce_hash
  with SHA-512(ctx.tz.nonce). Reading ctx.tz.nonce from kernel memory lets a
  HLOS QSEECom client send 2002 (sign) / 2005 (validate keypair) with a valid
  nonce_hash, reaching the nonce-gated parsers without the kernel. Next:
  resolve ctx address (vmlinux symbols / /proc/kallsyms), dump session+counter
  through the exploit, build a QSEECom client and fuzz.
- BlackBerry BIDE/LSM blocks exec of files under /data for the rooted shell
  (EPERM), so commands must be piped over the root-shell socket.

## Update 2026-12-02 13:10: PathTrust off + authenticated BIDE replay

Full detail: `tz-research/notes/bide-auth-2026-12-02.md`.

- The /data exec EPERM is **PathTrust** (`security/pathtrust/`), not SELinux:
  `pathtrust_bprm_set_creds` blocks exec from mounts without `MNT_TRUSTED`
  whenever `is_root(cred)` (euid 0 OR egid 0) or a banned cap is present.
  Gate: global `int pathtrust_enforce`, VA offset **0x1508fc8**
  (ldr at `pathtrust_bprm_set_creds+0x110`). The exploit now zeroes it from
  the same physical window as `selinux_enforcing` (both live in PA window
  `0x11400000`): watch for `[P] pathtrust_enforce now=0`. After that the
  rooted shell can exec binaries from /data (arm64 probes included).
  `securityfs` has `/sys/kernel/security/pathtrust/enforce`, but write() is
  compiled out (CONFIG_BBSECURE_PATHTRUST_DEVELOP=n), so phys R/W is the way.
- BIDE ctx resolved statically: `tz_call` does
  `adrp x21, ...197c000; ldr x5,[x21,#0x8a0]`, so bide_tz.c `ctx` =
  **0xffffffc00197c8a0**, `nonce_data_t {session[64]; counter u64}` at ctx+8,
  counter at ctx+0x48. Candidate index 4 in the exploit's `[B]` dump.
- Nonce replay works (`tools/bide_probe.c`, `tools/bide_nonce.py`,
  `tools/run_bide.sh`): host computes SHA-512(session||counter_le) for
  counters 0..63, probe tries them until the TA stops returning 144 and
  advances on status 0. Established statuses:
  - 2002 sign-data, zero/any bad key store -> **42** (priv-store validator),
    but the TA still returns an XML report shell;
  - 2002 with the genuine BIDE key store
    `/data/data/com.blackberry.bide/files/com_blackberry_bide_pk` (116 B,
    bide:bide, version 0x200) -> **0**: report at +4, SHA-256 at +0x404,
    64-byte ECDSA signature at +0x424 (out struct 1124 B);
  - 2005 validate-keypair, zero pubkey -> **31**; valid P-256 point
    (generator) + real store -> **32** (key mismatch);
  - 2000 add-section always **140** even for a normal user page (pagemap
    PFN), so the TZ shared-buffer registration/hash service rejects the
    range; 2004 -> **145**. Report `<kbidehash>` stays empty.
- Every successful call advances the TA counter without advancing the
  kernel's ctx copy: kernel BIDE ops then return 144 until reboot. Use
  disposable boots.
- 2000 add_section is CLOSED on this firmware (follow-up): status 140 in
  0 ms for every addr/size (kernel text, anon user page, QSEECom sbuf,
  sizes 0x40..0x1000000), so the TZ shared-buffer service object is never
  initialised (0xce74 -> TZ op 0x1001 fails). The only kernel caller,
  secop_kernel_module_init, is absent from vmlinux/kallsyms
  (AVEN_44469_FIXED off). CONFIRM_KNOWN_HASH is moot.
- New finding: 2002 `report_hash` is copied (44 B, NUL-terminated)
  verbatim into `<kbidehash>` with no XML escaping; the TA signs it.
  `--report '</kbidehash><x>1</x><kbidehash>'` yields a valid signed
  report with injected XML (bounded to 44 B). No format-string handling.
- 2005 status-guided fuzz done (116 cases; tools/fuzz_2005.py + probe
  `--cases`): no crash/hang. Parser accepts compressed 0x02/0x03 points
  (x-only, y reconstructed), enforces canonical x/y < p, ignores the
  priv-store version u32, and returns 42 for bad IV/key_and_hash or
  random stores. Lengths 250-256 reach the parser (QSEECom 64-byte align).
- Injection impact on the consumer (app `com.blackberry.bide`, PERSISTENT)
  assessed: it parses the HLOS `<kbide>` report with an unhardened
  DocumentBuilder (first-match `failure/@sensor`), writes/DDT-uploads
  `tzReport_<id>.txt` + signature, and extracts the id with a first-match
  `<reportid>` regex (our TZ injection cannot change it). bide_xml.c
  escapes cmdline but NOT the exe path (`procnm`/lineage) or VMA
  `<section>` path; the report hash is SHA-256(HLOS report) and is
  TEE-signed, so path-injected XML is still attested. Needs an incident
  that includes the process; no XXE position. BIDE_IOCTL_INJECT_REPORT
  (128) exists but is a stub (BID_USER_DEBUG off; ioctl -> EINVAL), so the
  explicit inject-and-sign API is closed on this build.
- 2001 generate-keypair verified (bide_probe --keygen): with
  /bbpersist/bsis_priv (164 B) and /nvram/prdid/pin it returns status 0,
  a valid P-256 PKCS#10 CSR signed by the device BSIS key (PIN-derived
  CN) and a new encrypted key store (version 0x200). The existing BIDE
  key still signs afterwards; only the TA session counter advances, so
  kernel BIDE signing desyncs until reboot. CSR/store kept local and
  deleted; never committed.
- Keymaster vendored gatekeeper 0x1001/0x1002 probed with tools/km_probe.c
  (details: keymaster-gatekeeper-2026-12-02.md): descriptor table at
  +8/+0xc, +0x10/+0x14, +0x18/+0x1c mapped; ENROLL needs +0xc=0x3a
  (password handle), VERIFY needs all four fields and the layout
  @0x10=0x20/@0x14=0x3a/@0x18=0x60/@0x1c=0x20. Response rsp[0] is the
  gatekeeper retry timeout when positive, else the status (-21 missing
  fields, -29 descriptor bounds, -30 insufficient buffer/service). The
  deep parser is gated by a real password handle + crypto handle 0x5a and
  by stateful 30 s throttling, so blind fuzzing is not productive without
  an enrolled lock credential.
- Next surfaces: keymaster legacy (closed: no 0x644 blob), FPC TA (needs
  auth context), or a different LK bug class for unlock. The BIDE TEE
  parser route looks exhausted on this firmware.

## Update 2026-11-27 02:45

- Fuse trust anchor decoded and independently verified: OEM_PK_HASH rows
  0xA41E0..0xA4200 = SHA-256 of the BlackBerry production "BB Root CA
  (secure)" DER (6ee34c87...0a5fc663). The test-CA-fused shortcut is dead.
  RAW address 0xA0148 hangs the fuse RPC; CORR twin 0xA4148 is now probed
  (control 0xA4140; target last in the list).
- BIDE stage 2 is enabled on the device marker /data/local/tmp/hbide_on:
  2003 -> nonce, nonce_hash = SHA-512({session[64], counter u64 LE}),
  then 2002 and 2005 with zeroed key material (read-only parsers). Watch
  stream lines "== bbn", "== bbsd", "== bbvk". 2003 desyncs the kernel BIDE
  session until reboot (fine in the disposable window).
- BIDE parser surface CLOSED from HLOS (2026-11-27): 2003 returns 143; the
  kernel secures the channel once at boot (tz_init_kernel) and the TA
  refuses a re-init; the nonce is kernel-only and the window has CapEff=0.
- Fuse row 9 (0xA0148 / CORR 0xA4148) hangs the TEE RPC in both banks -
  special/protected row, not a key. Probe now excludes it (control 0xA4140 only).
- Keymaster 0x10b unchecked K/M closed 2026-11-28: OOB read confirmed
  (mapped to at least one page past the sbuf; page-crossing fault at
  K=0x80000000/M=0x20 is a DoS), but the imported material is TA-wrapped
  and never returned (A/B differential: payload opaque, export -32).

## Update 2026-12-03 (offline audit complete; TA fuzz project starts)

- Full four-path audit: `tz-research/notes/offline-audit-2026-12-03.md`.
  Summary: P3 RTAS has no signing oracle (0x2004 is ECIES to the vendor
  server; replay only with a captured, legitimately signed response),
  P2 keymaster/lksecapp have no write primitive (0x120 underflow is a
  read; lksecapp is fuse-gated), P1 keystore double-fetch is real but
  vold consumes its one-shot at every FDE/ICE unlock before any root
  window, and P4 TA trust is anchored strictly to the fused BlackBerry
  root (BB Root CA; self-signed custom TA rejected; DEBUG=2 is
  production-valid). No reachable unlock or persistent boot bypass with
  current primitives; root remains per-boot.
- Next project: `tz-research/notes/ta-fuzz-plan-2026-12-03.md`.
  Target order: fpctzapp (transport known, needs a real fingerprint
  enrollment for the deep parsers), then goodixfp/securemm/mdtp/
  isdbtmm/alipay/mba triage, then deeper keymaster. Generic fuzzer to
  be built from `tools/qsee_client.c`; liveness oracle and one-shot
  campaigns; destructive IDs blacklisted.
- Persistent lever if a TEE write/code-exec is found: RPMB record 2012
  FACTORY_MODE (set_bootmode(0,0)); owner-approval-gated.
- M0 complete: fpctzapp dispatcher and group table recovered; the
  request ABI is `sbuf {u32 size, u32 ion_phys}`, ION packet
  {group, sub, status, count/len, payload}; the TA trusts sbuf[0]
  without cross-checking the allocation. Command map and blacklist:
  `tz-research/notes/fpctzapp-dispatcher-2026-12-03.md`.
- The harness was patched to the safe allowlist and rebuilt
  (`tools/qsee_client`); the unsafe 0xb sub sweep and the 0..0x30
  group sweep are removed. First session steps:
  `tz-research/notes/fpctzapp-session-runbook-2026-12-03.md`.
- Device state: left in fastboot; no eMMC/fuse writes were made.

## 2026-12-04 — TEE/TA campaign state

- TA reachability: keymaster, fpctzapp, goodixfp, securemm, mdtp,
  isdbtmm, alipay, blackber load from a root client (start_app rc=0);
  gatekeeper/mba/lksecapp/cmnlib are not loadable by name.
- fpctzapp: real-image corpus + 120 seeded mutations clean; fs/wrapper
  AEAD-protected; no bug.
- alipay/IFAA: dispatcher `IFAA_TaInvokeCmd` 0x98c; request =
  `{u32 cmd, u32 total_len, payload@+8}`; cmds 3..9. cmd8 is a safe
  oracle {len=12, ver 0x58, nonce}; cmd5 returns WMCL+0x58+16 random
  bytes; 240-trial oracle-guided payload fuzz clean. Deep parsers need
  the serializer schema (object library with vtables; schema maker
  0x4448/0x26a8, deserializer 0x7bc, tags 0/2/1/3). Not yet decoded.
- keymaster: P2 audit + prior night fuzz passes found no write
  primitive; 0x10c size underflow is read-only. Keymaster remains the
  direct RPMB-2012 path only if a TA code-exec is found.
- LK: meta image cannot set bootmode (+0x60/+0xa0 only); whitelist
  exact-match; product mode type-1 writes mode 1 only; factory mode is
  type-6 RTAS. No logic bypass. Next LK target: DWC3 USB control path
  (strings DWC_EVENT_*/bbusb_init) for a memory-write primitive, or a
  deeper keymaster parser pass.
- Sessions: device has no screen lock; GhostLock retry batches run
  unattended (success ~1/10–1/3 per attempt). Logs and notes committed.

## 2026-12-04 evening — IFAA protocol breakthrough

- Request format: {u32 cmd, u32 total_len (=payload+8), payload@+8}.
- Payload: {u32 skip, u32 L1, buf1[L1], u32 L2, buf2[L2], u32 TYPE}
  (parser 0x722c; L=u32 LE via helper 0x950C).
- TYPE 1..8 dispatch (tbh 0x7312): T1=0x7326, T2=0x740c, T4=0x7636,
  T8=0x7698, T3/5/6/7=0x755c (default).
- The parser writes an output object at rsp+cmd_len+4 (status tag
  0x7A0000XX). T=1 returns a 0x30-byte object with header
  {0,0x30,0x00020001,0x00040003} (static u16 descriptor blob) and a
  32-byte runtime/device-bound value (93ce342c...), identical across
  inputs/reboots, not in the TA image (GetDeviceId-like). Other types
  return status-only objects.
- Harness gotcha: kernel qseecom rejects cmd_len+resp_len > sb_length
  (start_app size, here 0x1080). Use rb<=0x400 for sl=0x100 sends; the
  earlier "T1/0x100 crash" was this artifact.
- fpc_session.sh stage1 now retries the SELinux exploit up to 5 times
  per boot (stochastic race; GhostLock success varies 1/8..1/2).

Next: wide-window dump results (object position for large L1; cmd
5/6/7 with T=1), then decide whether any input-dependent/MAC behaviour
or memory-safety surface exists in T1/T2.

### IFAA crash finding (2026-12-04 late)

- Reproducible per-boot TA DoS: cmd3 T=1 with cmd_len in (0x7c0,0x7c4]
  and a small rsp_len crashes the alipay TA (send rc=-1, oracle dead,
  fresh start_app rc=0 but TA dead until reboot; keymaster/TEE healthy).
- Boundary model: the parser writes a ~0x38-0x3c response object at
  rsp+cmd_len+4 into a TA-internal 0x800-byte buffer without a placement
  bound check; crossing 0x800 kills the TA. The threshold is
  independent of rsp_len in this range.
- Guard-vs-fault unresolved: reading /sys/kernel/debug/tzdbg/qsee_log
  after the crash hangs the reader in _disp_log_stats/tzdbgfs_read.
- Not an unlock path by itself (no code exec demonstrated, content
  fixed). Remaining direct unlock path is still LK code execution.

### Agreed autonomous plan (2026-12-05 ~00:55)

1. One cheap test to classify the IFAA 0x800 crash as guard vs fault
   (TA restart timing/behaviour), then close that thread.
2. Then mdtp / securemm dispatcher anchoring (rich AArch64/32-bit
   parsers) as the main remaining TEE surface.
3. Residual LK command-dispatch/USB audit.
Loop stays active; every iteration: notes + commit, no user prompts.

## 2026-12-05 late session — TWRP/LineageOS pivot and EDL (insecure bypass)

- Owner restated the goal: TWRP / LineageOS; stock Android need not boot.
- AuthBoot verifies the **entire** boot/recovery image against the ECC-512
  APBI/ADBI token. Four TWRP variants (recovery partition, boot partition,
  stock-kernel+TWRP-second repack, second-only byte-preserving repack) were
  all rejected (fastboot revert / AOSP error). Compiling TWRP for 8.1 does
  not address the signature wall. Details in `backup-bootchain-2026-12-05.md`.
- Real lever found: `verify_hlos_image` skips the image verification when
  the device is insecure ("Ignoring auth failure on insecure device", VA
  0x8f6e0c54). The insecure state is the BSI key **`bbss_insecure`**;
  `bbry_target_hwi_init` (0x8f654438) and the ABT975 XBL (0x8020518) set the
  insecure flag when its value is `"true"`. Currently `bbss_insecure=false`.
- The BSI is built from the HWI text in eMMC physical partition 1 sector
  8151 (4 KiB, after BackupBC); HWI integrity is an **FNV-1a** checksum over
  the key+value strings (parser 0x8f63a520; tool `tools/hwi_tool.py`).
- EDL entry: the owner's D+→GND cable does make the XBL take the dload path
  (`usb:force_eDL` x5 in the blog, no LK log after), but the Sahara cannot
  enumerate while the D+ short is held; the manual release window is ~60 ms.
- Prepared: `qdl` + ABT975 firehose programmer + `tools/edl_recovery/` XMLs
  (read BackupBC+HWI, write HWI), `tools/pico_edl/` (Pico self-timed D+
  short anchored on the phone's PHY attach; auto `main.py` and serial
  variants), `pyserial`/`mpremote` on the host.
- Blocked on: connecting the Raspberry Pi Pico (MicroPython) with GP2 on the
  phone-side D+ and GND common; then read the HWI via EDL, set
  `bbss_insecure=true` (or `bsis_type=bsis_disabled`) + recomputed chksum,
  write it back, and boot an unsigned TWRP image.
- Device state: healthy on Android ABT975; primary aboot stock; recovery
  stock; backup chain reachable with POWER+VOLUME_UP.

## 2026-12-05/06 autonomous iteration — bypass proof + EDL prep

- Proved in the ABT975 LK that every `verify_hlos_image` (0x8f656494)
  failure path converges on 0x8f6564dc, which checks `is_secure`
  (0x8f6577e4 -> flag 0x8f798fb4) first: with `bbss_insecure=true` it logs
  "Ignoring auth failure on insecure device" and returns **success**, even
  with the stock ADBI bootsig token present and mismatched. The HWI edit is
  therefore sufficient; factory/RPMB/AuthBoot are not involved.
- eMMC EXT_CSD confirmed the boot LUN is not hardware write-protected
  (BOOT_WP=0x00); `bbss_wp_type=permanent` is only HWI text.
- Fastboot is a dead end: OEM commands need AuthBoot types (type 1 only
  allowed, no password), `fastboot boot` unknown, `flash` hangs, phyboot
  partitions not exposed.
- Prepared EDL read of the full LUN1/LUN2 plus `tools/bootlun_find_hwi.py`
  to locate the effective HWI (physical sector 8151 vs inner
  `phyboot0hwi`/`phyboot1hwi` partitions) before writing.
- Still blocked on entering EDL (Pico D+ self-timed trigger). Device is
  healthy on Android ABT975, PRODUCT mode, SELinux Enforcing.
- Caveat added: the bootchain container has an inner GPT partition **BBSS**
  (LK `write_phyboot` 0x8f636208 looks it up, "Unable to find BBSS
  partition"; 0x19a8-byte record). The XBL has no FNV-1a seed, so it gets
  `bbss_insecure` from something other than the checksummed HWI text
  (BBSS binary or SMEM_ID_VENDOR1). EDL rule: only edit the HWI after
  confirming the read text literally contains `bbss_insecure=false`;
  otherwise analyse the BBSS partition first.
- CORRECTION (same day): the 2019 XBL main code is Thumb-2 and DOES have
  the FNV-1a HWI parser (0x8033dc4; seed 0x811c9dc5 @0x8033eb0, prime
  0x01000193 @0x8033eb8, '/' line handling). It parses the HWI text,
  builds the BSI blob and passes it to the LK via SMEM_ID_VENDOR1
  (item 0x87; LK `bbry_target_hwi_init` 0x8f657058 calls smem_get
  0x8f6048b8). Therefore editing the HWI text (bbss_insecure=true, FNV
  recomputed) flips both XBL and LK; the BBSS inner-GPT partition is
  counters/anti-rollback/update bookkeeping, not the insecure source.
  HWI-edit path validated end-to-end (still verify the key exists in the
  read dump before writing).
- Refinement: the XBL FNV-1a (0x8033dc4) feeds a BSI K/V hash-table API
  (context magic 0xc001100c, insert 0x8032f60); whether the XBL enforces
  the `chksum` line is not fully decoded. Mandatory EDL safeguard: after
  the HWI read run `tools/hwi_tool.py check hwi_read.bin`; if the factory
  chksum does not match our convention, stop and re-derive before writing.
- ARCHITECTURE CORRECTION (2026-12-05, from ordered bbsslog_fi): the PBL
  loads the AAK171 stage from eMMC boot LUN 1 first; it prints
  "MMC init / Boot partition: 1", reads the HWI text keys
  (product/variant/pcb/bsis_type/pcb_name/pop_name), then logs
  "Loading PRIMARY SBL" and authenticates ABT975 (sig ec_agent
  20190328.100103 APBC). The primary XBL receives BSI via SMEM.
  => the physical HWI text at LUN1 sector 8151 is the runtime source for
  the whole chain; the EDL target is confirmed. "Loading PRIMARY SBL" and
  "Backup boot key combo" strings live in the AAK171 stage inside boot
  LUN 1 (absent from ABT975 sbl1_signed.mbn).
- Tooling hardened for the EDL session: `tools/hwi_tool.py check` now
  auto-detects the FNV-1a byte coverage (kv / kv_eq / line±LF/CRLF /
  value) against the stored chksum; `set` reuses the detected convention,
  preserves line endings and chksum formatting, and refuses to write when
  no known convention matches (override only with --force after analysis).
  Tested round-trip on all conventions plus refusal on a bad chksum.
- New inner-GPT lead: the LK reads a `bootselect` partition in the normal
  boot path (0x8f62c540; magic "BSel" 0x6c655342, version 0x00010001,
  flag word at +0xc gating global 0x8f7cb528). It is not in the user-area
  GPT, so it lives in the boot-LUN container. EDL read phase should dump
  and decode it as a fallback lever (service/download flag?) if the HWI
  insecure patch does not boot TWRP.
- Negative result: `bsis_type` is only validated (4 allowed values, same
  continuation 0x8f63d410); it does not map to the insecure flag. Keep the
  EDL payload to `bbss_insecure=true` (+FNV); bsis_disabled is not a
  substitute lever on ABT975.
- Closed shortcut: BCB `update-*bootchain` handlers (0x8f6329fc) read a
  named partition, check container magic 0x07AB007C/0x779D7ECE and call
  write_phyboot (0x8f636208) at 0x8f632f80 — which refuses when
  bbss_wp_type=="permanent". All software write paths into boot-LUN1
  funnel through that same HWI gate; only EDL bypasses it.
- isdbtmm TA first-pass triage done (notes/isdbtmm-triage-2026-12-05.md):
  32-bit ARM stub + Thumb-2 body, PlayReady + secure-SFS TA; handler
  strings (cmd/rsp size checks), SFS path authorization, framework
  handlers at 0xd3c/0xdcc/0x11e8/0x1180. No exploit yet; GOT-relative
  addressing complicates xrefs; reachability on EMEA unconfirmed.
- isdbtmm reachability: vendor PlayReady provisioning uses QSEECom TA
  "drmprov" (libtzdrmgenprov.so), not isdbtmm; no HLOS reference to
  isdbtmm found and ISDB-T is unused on EMEA -> deprioritize. TAs live in
  the permission-denied `firmware` partition; drmprov is a future TEE
  target once /firmware is readable (root/EDL).
- Clarified (prevents wasted test): the MFI cmdline marker only helps in
  factory mode and lets the NV/blocklist check pass with "proceeding with
  boot anyways"; the HLOS token verification (0x8f656494) still runs in
  product mode and fails for unsigned images. Only bbss_insecure=true (or
  the signed hlos_unsigned token) bypasses it.
- IFAA schema advanced (static): full function-string table enumerated
  (GetDeviceId/GetProtocolVersion/CheckCert/AuthenticatorVerifyDigest/
  Rsa*/HmacSha1/Sha256/TaAddEntry/TaGetEntry/WriteFile + biometric QIS
  helpers + TLV serializer). Corrected dispatch: main cmd 3..9 tbb at
  0xa0e; there is no sub-command tbb — each case length-gates the u32 at
  req+4 (cmd3 sub>7 -> 0xbf6 deep parser 0x722c; bare cmd3 fails cleanly).
- IFAA cmd3 deep parser 0x722c mapped: optional u32 offset fields at +4,
  payload length classes (>0xff/>0x7f/>0x3f/>0xf, exact 1..8 via tbh at
  0x7312/table 0x7316 -> 0x7324/0x740a/0x755a/0x7634/0x7696); candidate
  offset/len confusion in the optional-field pre-pass (len not decremented
  when the second field is too short). Next: audit the class handlers.
- IFAA class handlers: 0x9598 = 0x30-byte struct ctor (err 0x7a000003/6);
  len=2 path 0x740a does check remaining>=v+4 before use; len=1 0x7324
  builds via 0x9598. Remaining audit: 0x7634/0x7696/0x755a and the
  offset/len pre-pass 0x726c..0x72aa.
- Software EDL tested live and closed: GhostLock root + permissive wrote
  IMEM dload_type=2 via /sys/kernel/dload/emmc_dload (WRITE_OK/AFTER=1,
  CONFIG_MSM_DLOAD_MODE=y), but `adb reboot` and `sysrq b` both booted
  Android and the boot chain cleared the flag (next BEFORE=0). Kernel:
  "disable download mode on MP branch" (download_mode=0, Task 6316803);
  DT lacks emergency_download_mode. => only cable/D+ (Pico) reaches EDL.
- CMD6 root-cause fix (2026-12-05 13:22): all earlier "boot LUN" reads
  were actually RPMB because swarg() put the EXT_CSD index at bit 8
  instead of bit 16 (179<<8 vs 179<<16); the card silently rejected every
  PARTITION_ACCESS switch (R1 error not checked by the driver), which also
  explains the second-batch EIO/hangs and the 16/64KB crashes. Fixed in
  the one-shot reader (target sector from /data/local/tmp/target_sector,
  one 4KB batch per window, result chunk.bin + chunk_done). Status: the
  device went offline during the first corrected-switch window and has
  not re-enumerated yet; when it is back, run one window to read
  container sector 0 and check for the inner GPT ("EFI PART" at 0x200),
  then set target_sector to the HWI partition's start sector.
- BREAKTHROUGH (2026-12-05 13:41): corrected CMD6 (index 179<<16) +
  single-command MMC_IOC_CMD path read the boot-LUN container GPT
  (sha a2f21424...). Inner GPT: hwi 8151..8158, padr1 8150, bbss 34..206,
  sblr 207..902, devcfgr 903..979, tzr 980..3962, rpmr 3963..4303,
  abootr 4304..8059. So the real HWI is exactly the 4 KiB at LBA 8151.
- One window is needed to read the HWI text (target_sector=8151 already
  set; one-shot helper mmc_one reads one 4 KiB chunk per GhostLock window,
  single MMC_IOC_CMD sequence CMD8/CMD6/CMD18/CMD6).
- BLOCKER: after many cycles the phone enumerates on USB (0fca:8042) but
  adbd is stuck "offline" (adb kill-server + xHCI rebind do not fix it);
  a physical reboot (power button; if needed POWER+VOLUME_UP for the
  backup chain) is required. Loops are stopped. Host xHCI controller
  0000:67:00.4 wedges on repeated re-enumeration - watchdog script was
  used; the adbd-offline state is distinct and needs the phone reboot.
- Update (14:00-14:20): the real HWI@8151 read with the corrected
  switch returned the SAME 4 KiB as the old RPMB garbage (sha 5ff528ed,
  99.8% zeros + 0x01 at 0x1FD) -> the "hwi" partition is empty on this
  unit. The HWI/BSI text is therefore expected in the `bbss` partition
  (LBA 34-206, 86 KiB). Built `mmc_multi_s` (single-command reads, 8x4 KiB
  per window, target from target_sector=34); watcher verifies 32 KiB.
  GhostLock hit rate has dropped (few windows in the last two series);
  the helper logs show it never got past open in the missed cycles. A
  clean power-cycle of the phone may restore exploit reliability.
  Pico/EDL remains the robust finish.
- rootd21 (10 cycles) exhausted with no usable window: stage 2 reached
  permissive but the capable hook was not emptied (helper never opened the
  RPMB device). The exploit hit-rate degraded after the long run (last
  good windows 13:21/13:41/13:59). A full power-off/power-on of the phone
  should restore the exploit state; alternatively use Pico/EDL.
- Pattern observed (2026-12-05 afternoon): GhostLock windows land soon
  after a bootloader/cold boot (13:21/13:41/13:59 successes), then the hit
  rate degrades over repeated series (rootd20/21/22/23 exhausted without a
  usable window; stage1 usually loses with GE=Enforcing/offline, or stage2
  reaches permissive but the capable hook is not emptied). Stop blind
  cycling; resume after a full power-off/power-on (cold boot) or via
  Pico/EDL. Everything for the remaining steps is prepared:
  hwi@8151 is empty on this unit -> target `bbss` (LBA 34, 8x4 KiB via
  mmc_multi_s), then hwi_tool patch + mmc_wr_s CMD25 write, then TWRP.

## Current blocker (2026-12-05 ~18:20) — physical power-cycle needed

The eMMC was left in a non-user PARTITION_ACCESS state (EXT_CSD[179]&7=3)
because the restore CMD6 from the root shell timed out twice; user-FS I/O
now hangs (adb push/redirects) while `adb shell echo` still answers. Do
NOT write to /data in this state (boot-LUN corruption risk). Recovery is a
physical power-off/power-on (the card resets PARTITION_ACCESS at power-up).

After recovery:
1. Re-run `tools/kgsl_auto.sh` (memory gate is mandatory) with
   /tmp/rootscan_state pointing near 0x7ec60000 / 0x81e9de00; on ROOT,
   `adb forward tcp:4444 tcp:4444` then `tools/kone.py --port 4444`.
2. Push the retry-enabled `mmc_fast` (built 18:14, not yet on the device).
   It must verify access==0 before switching, read ONE 4 KiB chunk per
   switch, verify access==0 again, and abort the run if the restore fails.
3. Alternative parallel route: EDL with the corrected short ordering -
   power on with NO short (let `usb:: sdp` latch), apply D+->GND ~1.0-1.4 s
   after power-on, hold ~150 ms, release, then re-cycle VBUS; Pico must be
   re-tapped to the same node the owner's manual short uses.

Known-good artifacts: kgsl_auto+gate recipe, root shell 4444, blog dump
(artifacts/device/tzresearch/blog-2026-12-05.bin), FNV convention (kv),
hwi_tool.py, mmc_seq/mmc_fast sources.

## Automation as of 2026-12-06 06:00 (all in repo tools/)

- keeper.sh: restarts kgsl_auto (MAXTRY=200) + post_root; pulls chunks.
- post_wrap.sh: restarts post_root every 5 s (it exits after one cycle).
- post_root.sh: on a fresh 'ROOT on try' line -> forward 4444 (retried
  each attempt, 6 s kone timeout) -> kill duplicate readers -> push
  mmc_fast -> target_sector=next_sec, target_chunks=1, target_chunks2=0 ->
  start reader -> pull -> advance next_sec (34..202 step 8, then 8151).
- supervisor.sh: every 20 s: fastboot -> fastboot reboot; 8041/8042
  offline -> usbreset; kgsl_auto.log stale >12 min -> kill scanner.
- cron 0d5d9240 (:13,:58) checks the same and, at >=23 chunks, runs the
  HWI analysis.
- mmc_fast (host artifact) now: /dev/block/mmcblk0, CMD6 boot1 R1B with
  1500 ms settle, gpt read only when /data/local/tmp/do_gpt exists, target
  chunk is the FIRST CMD18, restore loop until access==0.
- Current blocker: phone adbd wedged ('offline' after reboots); needs a
  physical power-cycle. Then check /data/local/tmp/wait_mem.sh exists.
