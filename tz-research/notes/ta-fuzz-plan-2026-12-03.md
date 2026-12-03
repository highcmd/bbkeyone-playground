# TA fuzzing project plan (2026-12-03)

Goal: find a genuine memory-corruption/code-execution bug in a
HLOS-reachable Qualcomm QSEE Trusted Application on the owner's
KEYone ABT975, then evaluate whether TEE code execution can reach the
persistent lever for a boot-verification bypass.

Scope and rules of engagement:

- Own disposable device; per-boot root only (KGSL physical R/W /
  GhostLock window), SELinux permissive during the window.
- No fuse writes, no boot-chain eMMC writes, no `oem securewipe`, no
  destructive keymaster/gatekeeper deletes (0x1003/0x1004, 0x10d/0x10e),
  no BIDE 1132. A TEE crash must be recoverable by reboot.
- The final persistent step (RPMB record 2012 = FACTORY_MODE via
  `oem set-factory-mode` or equivalent) is **owner-approval-gated** and
  is not part of the fuzzing campaign until a bug is proven.
- Each device session starts from a normal boot (Android), obtains root
  in the disposable window, runs the fuzzer, and ends with a reboot.
  Never fuzz while the device is needed.

## Why this project

The offline audit of 2026-12-03 closed the protocol/loader/TA-trust
paths:
- RTAS has no signing oracle (ECIES to the vendor server).
- keymaster/lksecapp have no write primitive.
- The keystore double fetch is boot-consumed.
- The TA loader is anchored strictly to the fused BlackBerry root.

The remaining realistic route to TEE code execution is a memory-safety
bug in a TA parser that is reachable from HLOS. The persistent lever,
if such a bug is found, is RPMB record 2012 `FACTORY_MODE`
(`set_bootmode(0,0)`), after which LK continues booting an
unauthenticated image.

## Target matrix (ranked)

| Target | Artifact | Known state | Why / what is needed |
|---|---|---|---|
| `fpctzapp` (fingerprint) | `tz-research/artifacts/extracted/fpctzapp*` | Transport cracked: request header `{u32 ion_size, u32 phys}` via `QSEECom_send_modified_cmd`, packet at ION+0; `fpc_tee_init_hw_auth` (0x205,2) returns empty without enrollment. | Deep parsers need a real auth context. Owner can enroll a fingerprint to open the stateful path. High value, medium effort. |
| `goodixfp` | firmware artifacts | Not deeply surveyed. | Enumerate start_app/version/status, then stateless fuzz. |
| `securemm`, `mdtp`, `isdbtmm`, `alipay`, `mba` | `tz-research/artifacts/device/tzresearch/fw/` | Command IDs mostly unknown. | Cheap triage: version/status queries, then structure-aware fuzz. |
| keymaster (current TA) | `keymaster_dev.elf`, `keymaster-legacy.md` | Legacy command map is deep; 0x10c/0x108/0x10f/0x111/0x112 have no write; a 0x120 underflow is read-only. | Target untested parsers and stateful sequences; avoid destructive IDs. |
| `lksecapp` | `lksecapp_dev.elf` | Fuse-1 gate returns -9 on retail; fixed 4 KiB sector-0 write otherwise. | Low; revisit only if the gate can be satisfied. |
| `blackber`/BIDE | `bide_probe.c`, notes | HLOS parser surface exhausted; nonce/session closed. | Low; do not repeat. |

Working hypotheses:
- TAs that parse variable-length ION buffers (fingerprint, sensor,
  media, payment TAs) are the most likely to have length/offset bugs.
- Stateful TAs (init/auth/session) hide the deep parsers; a real
  enrollment/credential can unlock them (fingerprint).
- A write primitive, not a read/DoS, is required; classify every crash.

## Methodology

M0 — inventory (offline)
- Build a TA registry from the artifacts: names, image paths, start_app
  IDs, known command IDs from notes, version/status command guesses.
- Pick the first target: default `fpctzapp` (transport known), with
  `goodixfp`/`securemm`/`mdtp` as stateless fallbacks.
- Identify a safe liveness oracle per TA (a version/status query that
  returns quickly and does not mutate state).

M1 — command enumeration (device, low risk)
- For each target, send minimal payloads for command IDs 0..0x300 with
  plausible lengths; record rc, response size, latency, TA-alive.
- Flag IDs that parse variable-length data or return different statuses
  for different lengths (parser candidates).
- Keep a per-TA allowlist of destructive IDs to skip.

M2 — structure-aware fuzzing (device)
- Seeds from the notes and from M1 responses; mutate length fields,
  offsets, tag counts, and boundary values (0, 1, 0x20, 0x1000,
  0xffffffff, len-1).
- For each candidate, run a control (valid seed) and the mutation;
  detect TA restart via the liveness oracle and `dmesg`/`tzdbg` logs.
- One message per boot phase where state can be corrupted; reboot
  between campaigns.

M3 — stateful campaigns
- Fingerprint: owner enrolls a fingerprint; drive `init_hw_auth` and
  the auth/verify sequence, then fuzz the post-auth parsers.
- Keymaster: only if a non-destructive stateful path is identified.

M4 — triage and escalation
- Classify crashes: clean status (-33/-29/-30), TA death/restart
  (DoS), or memory corruption (control-flow/data influence).
- A write primitive is required for the persistent lever; then plan
  the RPMB 2012 step with explicit owner approval and a recovery path.

## Harness

Existing assets:
- `tools/qsee_client.c` (160 KB) — QSEECom transport, ION buffers,
  keymaster/gatekeeper/BIDE probes; the base to extend.
- `tools/bide_probe.c`, `tools/km_probe.c` — per-TA command shapes.
- `tools/qsee_client` — compiled host-side binary (device runner).

Add:
- `tools/ta_fuzz.c` — generic TA fuzzer: TA registry, command
  descriptors (id, payload template, length fields, safety class),
  liveness oracle, crash detector, deterministic RNG, one-shot mode.
- A seeds directory (JSON or C tables) per TA, derived from the notes.
- A triage helper that parses dmesg/`/sys/kernel/debug/tzdbg/qsee_log`
  and reports TA restarts.

Device prerequisites:
- Android booted and unlocked; root in the GhostLock/KGSL window;
  SELinux permissive; `/dev/qseecom` and `/dev/ion` accessible.
- A disposable boot; no pending user data operations.

## Safety blacklist

- keymaster 0x10d (DELETE_KEY), 0x10e; gatekeeper 0x1003/0x1004;
  BIDE 1132; any `oem securewipe`; fuse write paths (blackber 0x439
  and friends); partition/TA flashes; RPMB writes.
- Never run the fuzzer across an unlock/boot transition; reboot on any
  TA liveness loss.

## Milestones / first actions

1. (offline) TA registry + target selection + command tables from the
   existing notes and artifacts.
2. (offline) `ta_fuzz.c` skeleton with the transport and a dry-run
   command enumerator; seeds for fpctzapp/goodixfp.
3. (device session) M1 enumeration on the safest stateless targets;
   record results in `tz-research/notes/ta-fuzz-YYYY-MM-DD.md`.
4. (device session) M2 structured fuzz; triage.
5. (device session, owner action) fingerprint enrollment for M3.
6. Only after a proven write primitive: plan the RPMB 2012 step with
   explicit approval.

## Deliverables

- `tz-research/notes/ta-fuzz-<date>.md` per session (commands tried,
  statuses, crashes, conclusions).
- `tools/ta_fuzz.c` + seed tables, committed.
- Updated `tz-research/notes/HANDOFF.md` with the current target and
  next actions.
