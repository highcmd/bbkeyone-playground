# Kernel-side interfaces (BIDE driver, QSEECom)

## BIDE driver (`drivers/bide`)

- Access control: `dev_check_access()` in `bide_dev.c` allows uid `BIDE`,
  `ROOT`, or `SYSTEM`. Our transient root shell qualifies.
- `dev_ioctl` exposes fixed ioctls only; each maps to a specific TZ command
  built by the driver (`bide_tz.c`), e.g. `TZ_CMD_BIDE_GENERATE_KEYPAIR`
  (2001), `VALIDATE_KEYPAIR` (2005), `SIGN_DATA` (2002), `STORAGE_UPDATE_SENSOR`
  (1132), `STORAGE_READ` (1131), `ADD_SECTION` (2000), `REMOVE_SECTION` (2004).
- Every request includes a driver-generated nonce hash (`in->nonce_hash`,
  SHA-512) that TZ validates; the TZ status is checked and any nonzero status
  aborts. There is no raw/arbitrary command path from userspace.
- Userspace-controlled data reaching TZ: PIN string, public key, report
  hash/blob (sign path), sensor type/index, build version. `INJECT_REPORT` /
  `RESIGN_BIDE_REPORT` can get TZ signatures over attacker-supplied BIDE
  report data (a signing/attestation oracle for the BIDE key), but not the
  device-info record.
- `BIDE_IOCTL_ADD_SECTION`/`REMOVE_SECTION` can alter which memory ranges BIDE
  hashes. That is an integrity-coverage manipulation, not a bootloader unlock.
- Assessment: low priority for unlock; possible use for hiding other activity
  or obtaining BIDE-key signatures. The app is `blackber` (manifest
  `n=blackber`), started by this driver.

## QSEECom kernel driver (`drivers/misc/qseecom.c`)

- `QSEECOM_IOCTL_SEND_CMD_REQ` (used by libQSEEComAPI): the client's send
  buffer is copied into the client's ION shared buffer; the driver
  cache-cleans `cmd_req_len + resp_len` and issues an SCM call to
  `SCM_SVC_TZSCHEDULER` (0xC2) describing the send/response physical ranges.
  The 12-byte `{cmd, ptr, len}` header travels inside that buffer; `ptr` is
  opaque to the driver.
- The keymaster `0x203` handler registers the addressed buffer itself
  (`km_register_shared_buffer`, see the TA strings) after the fuse gate; the
  gate returns `-15` before that, so pointer experiments never reached the
  registration.
- Listener registration (`QSEECOM_IOCTL_REGISTER_LISTENER_REQ`):
  - Driver-side checks: `access_ok` on the user shared buffer, service
    uniqueness; no UID check in the driver.
  - `__qseecom_set_sb_memory()` imports the ION fd, gets its physical address,
    and registers `{listener_id, sb_phys, sb_len}` with QSEOS
    (`QSEOS_REGISTER_LISTENER`).
  - Service IDs: `RPMB_SERVICE = 0x2000`, `SSD_SERVICE = 0x3000`. The RPMB
    listener is the HLOS component that performs raw eMMC RPMB frame I/O on
    behalf of TAs.
  - On Android, `qseecomd` (system uid) already holds these listeners; the
    uniqueness check returns `-EBUSY` to others. Taking over would require
    stopping qseecomd and racing its restart (disruptive, reversible only by
    reboot; MAC-protected frames cannot be forged).
- The driver also has a QSEOS "whitelist" feature (`whitelist_support`) that
  switches TEE command IDs to `*_WHITELIST` variants; app start (0x203's path)
  does not use it.

## Possible future experiments

1. **RPMB listener observation (medium risk, informative):** in a root window,
   stop `qseecomd`, register `RPMB_SERVICE`, restart/trigger a TA that performs
   RPMB I/O, and log request/response frames to `/data`. Goal: observe whether
   any runtime TA reads the device-info record and capture its plaintext
   content. Requires care: hijacking RPMB can break keystore/BIDE until reboot.
2. **BIDE ioctl inventory:** call the read-only BIDE ioctls from the root shell
   (`STORAGE_READ`, `GET_SYSTEM_SERVER_PID`) to confirm access and map
   responses; do not call key/section mutation unless planned.
3. **QSEECom send_cmd with a rogue listener buffer:** not applicable; the
   `ptr` semantics are TA-internal and gated for keymaster.
