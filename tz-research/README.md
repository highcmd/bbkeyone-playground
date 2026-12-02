# KEYone TZ/PBL research

Mission: find a TrustZone / early-boot path that yields **bootloader unlock**
(or, equivalently, the ability to boot custom images) on the BlackBerry KEYone
BBB100-2, ABT975, msm8953. The HLOS-side RPMB device-info write is blocked by a
TEE software-fuse check (see exact evidence in `notes/findings.md`), so the
remaining paths are below the HLOS.

## Ground rules (safety)

- **Read-only by default.** No fuse writes, no blind flashing, no partition
  writes outside the transient root window's `/data`.
- All device access goes through the transient root window
  (`tools/keyone-root.sh` / `tools/kone.py`); nothing persistent is written to
  system or firmware partitions.
- Every experiment must be reversible or read-only. Anything that can brick
  the unit (fuse ops, boot-chain writes, EDL) requires an explicit plan and a
  recoverability assessment first.
- Keep backups: the partition dumps in `artifacts/device/` are the reference
  copies.

## Layout

```
tz-research/
  README.md                 this file
  notes/findings.md         verified technical facts (with addresses/strings)
  notes/hypotheses.md       ranked hypotheses + experiments
  notes/ta-survey.md        (agent) TA command surfaces
  notes/tz-survey.md        (agent) TZ image / syscall survey
  notes/authboot-survey.md  (agent) aboot/AuthBoot/fastboot survey
  artifacts/registry.md     artifact inventory (sizes, hashes, provenance)
  artifacts/device/         pulled from the device in a root window
  artifacts/extracted/      ELF-extracted TAs / TZ payloads
  artifacts/aboot-ta/       TAs embedded in the ABT975 aboot
  tools/                    analysis helpers (added as needed)
  logs/                     experiment logs
```

## Workstreams

| # | workstream | status |
|---|---|---|
| 1 | HLOS QSEECom access, keymaster TA RE, fuse gate | done (blocked) |
| 2 | TZ image survey: syscalls, fuse service, app loader, SMC entry | in progress |
| 3 | TA command surfaces: keymaster, lksecapp, blackber, cmnlib | in progress |
| 4 | AuthBoot / LK fastboot whitelist and parser | in progress |
| 5 | BIDE kernel driver + QSEECom kernel interfaces from HLOS | queued |
| 6 | PBL/Sahara/Firehose (EDL) authentication and downgrade | queued |
| 7 | Runtime probing inside the transient root window | ongoing |

## Key facts (short)

- Boot chain: PBL (ROM) → SBL1 (p3) → aboot/LK (p7) → tz (p5) + rpm (p4) +
  devcfg (p6) → HLOS. Dedicated TA partitions: **keymaster (p13)**,
  **lksecapp (p14)**, cmnlib (p15), cmnlib64 (p16).
- The aboot also embeds TAs (manifests: `n=blackber;p=b:9ba618ff2d701`,
  `n=keymaster;p=b:9aa408f709;s=ff00`).
- The HLOS can start `keymaster` and `blackber` (already loaded) from the
  transient root shell; `0x204` (milestone) and `0x200` (info) succeed.
- `0x203` (device-info/RPMB write, the unlock record) is gated by
  `km_check_is_sw_fuse_blown` (TZ syscall `0xFFFFFFF7`): proceed only if
  `rc==0 && flag==0`. On this unit it fails with status `-15`.
- `lksecapp` is an RPMB-service TA with its own milestone/fuse checks and an
  embedded *test* attestation certificate chain (`SecTools Test User`,
  `Generated Test Attestation CA`, `DEBUG=2`, `APP_ID=0x1887`) — a priority
  lead.

## Running experiments

```bash
# arm a root window (minutes, stochastic)
bash tools/keyone-root.sh

# in another shell, with the window live:
adb forward tcp:4444 tcp:4444
python3 tools/kone.py --check
python3 tools/kone.py 'sh -s info < /data/local/tmp/root_tools.sh'
```
