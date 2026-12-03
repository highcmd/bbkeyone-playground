# goodixfp dispatcher and host-only parser risks (2026-12-03)

Offline static analysis. Scratch images/scripts under /tmp/gx; repo and
device untouched. Target: goodixfp.mdt + b00..b06 (compact image size
0x30f5b8; b02 RX VA 0..0xc20e7, VA == b02 offset; b03 RW base 0xc3000).

## Entry and dispatcher

- ARM entry @0: `cmp r0,#2; cmp r1,#1` gate, init `blx 0x58444`,
  non-init to 0xad800.
- 0x58444 builds a runtime descriptor at b03 0xc32ce; callback 0x584f8
  handles QSEE opcode 0x1101 and app start/stop/count.
- Command thunk 0x57eb4 -> **gx_tz_app_cmd_handler 0x5b694**:
  r0=req, r1=req_len, r2=rsp, r3=rsp_len; rejects cmd-1 > 0x6d;
  `tbh [pc,r6,lsl#1]` at 0x5b6fe.
- Handler table: 110 signed halfwords at **0x5b702**, cmd = index+1,
  target = 0x5b702 + 2*entry.
- ABI: `req = {u32 cmd, p0, p1, p2, ...}`; response at rsp+0; in-band
  status byte at **rsp+0x800** (cmd18/36/45/46 etc.).
- Post-dispatch hook 0x70360 special-cases cmd 7/0xc/0x33 only.
  **No request-length validation in the dispatcher or hook.**

Named commands (from strings): 1 INIT, 2 RESET, 3 SETMODE, 5 REGISTER,
6 CANCEL_REGISTER, 7 SAVEREGISTER, 8 GET_FP_NAME, 9 CHANGE_FP_NAME,
11 CANCEL_RECOGNIZE, 12 DEL_FP_TEMPLATES, 14 CHANGE_FP_PWD,
16 LOAD_FPALGO_PARAMS, 17 DRIVERTEST, 18 GETSTATUS, 19 CLEANSTATUS,
21 ESDCHECK, 23 UPDATE_PRE, 24 UPDATE, 25 DOWNLOAD_CFG,
34 DEL_BITMAP_TEMPLATES, 35 GET_HARDWARE_INFO, 36 gf_mp_test,
39 UPDATE_TEMPLATE, 41 UPDATE_IMAGE_BASE, 42 version/build,
43 SET_ENROLL_CNT, 44 GET_ENROLL_CNT, 45 READ_BYTES, 46 WRITE_BYTES,
47 READ_HBD, 48 INIT_HBD, 49 CTRL_SAMPLING, 50 GET_GSC_IN_GETBITMAP,
51 HMAC token path, 54/55 GET/SET_HBD, 60 GET_IMAGE_BASE_STATUS,
61 SET_ACTIVE_GROUP, 63 UPDATE_NAV_BASE, 65/66 NAV_RESULT,
67 GET_FP_INDEX, 68 GET_MAX_ENROLLNUM, 88 BIGDATA, 102-106 debug
image/gsc/raw/mem, 109 LOAD_ALL_DATA, 110 delete/update/calib.

## Host-only risk ranking (no sensor needed)

1. **Dispatcher-wide missing request-length check.** Handlers read
   req+4/+8 unconditionally. cmd51 (`0x6fea8`) does a fixed 0x45-byte
   copy from req+4 (memcpy 0x6fba4). Short sends (4/5/8/0xc) should
   give OOB reads / DoS / possible info leak.
2. **cmd39 UPDATE_TEMPLATE (0x5c8c0): missing index lower bound.**
   `cmp r6,#5; bgt error` at 0x5c8e8, but 0x5c8d4 computes index-1 with
   no lower check; index=0 accesses 0x1d02ee + (-1)*0x28 in b03
   globals, then templatePack with index -1. Upper bound only; likely
   OOB read/early return, but host-only and sensor-free.
3. **cmd7 SAVEREGISTER / templateUnPack (0x5bcac -> 0x5aa28).** Requires
   a state==3 session and global [0x1cc684] (PPLIB param flag). Host
   req+4/req+8 are stored as enrollment metadata (+0x8c/+0x90), not
   parsed; templateUnPack serializes the TA-side template and writes
   /data/goodix/featuretable. Statically reachable without a sensor if
   PPLIB/config init succeeds (INIT marks sessions free; REGISTER sets
   state=3 before capture; capture failure does not reset it). Later
   use of the stored pointer is a candidate wild-pointer primitive.
4. cmd51 fixed 0x45-byte copy from req+4 — OOB read; output HMAC only.
5. templatePack/GetPackedSize — internal/state-gated.
6. printImageRawData 0x5aec8 — dead (no xrefs, not in the table).
7. get_FeatureLength — internal to INIT/reload, no host parser.

## Safe first-probe set (read-only, no sensor)

| cmd | handler | expected |
|---|---|---|
| 42 | 0x5c9ac | build/version strings at rsp+0/0x40/0x80/0xc0 |
| 18 | 0x5c1d8 | status at rsp+0x800; HOME-key flags |
| 44 | 0x5ca42 | rsp[0] = enroll count |
| 68 | 0x5d09a | rsp[0] = max enroll count |
| 35 | 0x5c4ee | hardware info rsp[0]/rsp[4] |
| 60 | 0x5cf2a | image-base status |
| 0 or 111+ | 0x5b7ec | invalid/negative oracle |

Fuzzer template (plain QSEECom send_cmd assumed; confirm the HAL
transport):

```c
// app name "goodixfp" (VA 0xc20ad)
struct gx_req { uint32_t cmd, p0, p1, p2; };
uint8_t rsp[0x1000]; memset(rsp, 0, sizeof rsp); rsp[0x800] = 0xff;
struct gx_req req = { CMD, 0, 0, 0 };
QSEECom_send_cmd(h, &req, sizeof req, rsp, sizeof rsp);
// qsee_rc; inband = rsp[0x800]; payload = rsp[0..0x7ff]
```

Length-gap campaign: CMD 1..110, send lengths 4/5/8/0xc, blacklist
excluded. Buffer-parameter commands are (address,length) pairs; the TA
registers them via 0x6fc88 on the paths that use them.

## Blacklist (destructive/stateful)

1 INIT (feature-table load), 2 RESET, 3 SETMODE, 5 REGISTER,
6 CANCEL_REGISTER, 7 SAVEREGISTER (featuretable write), 12 DEL_FP_TEMPLATES,
19 CLEANSTATUS, 34 DEL_BITMAP_TEMPLATES, 39 UPDATE_TEMPLATE,
43 SET_ENROLL_CNT, 49 CTRL_SAMPLING, 54/55 HBD, 56/57 sensor/raw,
61 SET_ACTIVE_GROUP (DeleteReferIndexRecord loop), 63 UPDATE_NAV_BASE,
88 BIGDATA, 102-107 debug image/gsc/mem/raw, 109 LOAD_ALL_DATA,
110 delete/update/calib, 21/23/24/25 ESD/firmware, 41 UPDATE_IMAGE_BASE,
36 gf_mp_test, 45/46 SPI read/write.
DeleteReferIndexRecord 0x5ae5c callers: cmd12, cmd61, cmd110 region.
Feature writers: 0x65690 save_FeatureItem, 0x6f7ac gxfile_open,
0x6f870 gxfile_write; paths /data/goodix/ and /data/goodix/featuretable.

## Verdict

Host-data memory-safety code is reachable without a working sensor:
the strongest candidates are the dispatcher-wide missing request-length
validation (short requests, cmd51's fixed 0x45-byte read) and cmd39's
missing index lower bound. Expect OOB read/DoS/info leak first; no
write primitive is demonstrated by this pass. Confirm the actual HAL
transport (plain send_cmd vs modified-cmd/ION) before any
buffer-parameter probe.

## Next

1. Confirm the goodixfp HAL transport and start_app buffer size.
2. Safe probe session (cmds 42/18/44/68/35/60, invalid oracle).
3. Gated length-gap campaign (short requests) and cmd39 index 0..6,
   with TA liveness monitoring; one campaign per boot.
