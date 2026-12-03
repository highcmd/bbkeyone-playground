# fpctzapp hw_auth token path (end_enrol gate) — 2026-12-03

Offline static analysis (keymaster/fpctzapp/gatekeeper). Why end_enrol
returned -1 and the exact path to a valid 69-byte hw_auth_token without
the framework UI.

## The gate

end_enrol (0xb,2) @0x3970 -> 0x6930 -> 0x6984 validates the hw_auth
state in b03 0x3fb00:
- +0x88 init flag (set by the key install),
- +0x10/+0x14 enrol challenge, +0x18/+0x1c timestamp,
- +0x20..0x44 0x25-byte token data, +0x45..0x64 token HMAC,
- +0x65..0x84 0x20-byte HMAC key.
Failures: not initialized, challenge mismatch, expired (window
~0x927c1), HMAC mismatch. Our sensor-free run had no init/token, hence
-1.

## Key install (no raw key leak)

Keymaster 0x205 GET_AUTH_TOKEN_KEY @0x1571c (no fuse gate):
- Request: cmd_len >= 8, rsp_len >= 0xc; u32@+4 = auth_type
  (1 gatekeeper, 2 fingerprint -> fpta_name from TEE config, fallback
  "fingerprint").
- Builds a 32-byte auth-token key and encapsulates it to the FPA via
  qsee_encapsulate_inter_app_message.
- Response: {status@0, offset@4, out_len@8, blob@0xc}.
The HAL (fpc_tee_init_hw_auth) sends the blob to fpctzapp group 3
sub 5: ION +0=3, +4=5, +0xc=len, +0x10=blob; the TA unwraps it into
global+0x65 and sets +0x88=1. A root client can do both directly.

## Token format (69 bytes, hw_auth_token_t)

```
+0  u8  version (0)
+1  u64 challenge
+9  u64 user_id
+17 u64 authenticator_id
+25 u32 authenticator_type
+29 u64 timestamp
+37 u8  hmac[32] = HMAC-SHA256 over bytes 0..36
```
Minted by Gatekeeper (libgatekeeper MintAuthToken; vendored GK_VERIFY
0x1002) with the same 32-byte auth-token key.

## Gatekeeper GK_VERIFY 0x1002 packet

```
cmd_len >= 0x20, rsp_len > 0x50 (use 0xa000)
+0x00 u32 0x1002
+0x04 u32 user_id (0)
+0x08 u64 challenge            (from fpctzapp (3,2))
+0x10 u32 handle_offset = 0x20
+0x14 u32 handle_len    = 0x3a
+0x18 u32 provided_offset = 0x20 + handle_len
+0x1c u32 provided_len
+0x20    password handle (0x3a bytes)
+...     provided password (PBKDF2 of the credential)
response: +0 status, +4 token_offset (0xc), +8 token_len (0x45),
          +0xc 69-byte token
```
Requires the real 0x3a password handle and the credential (PBKDF2);
feeds the 30 s anti-bruteforce throttle — one call per window, do not
loop. The previous gatekeeper probing mapped the descriptor layout and
throttle (keymaster-gatekeeper-2026-12-02.md).

## Direct sequence in one TA session (no framework UI)

1. keymaster (0x205,2) -> blob.
2. fpctzapp (3,5) blob -> global+0x88=1, key installed.
3. fpctzapp (3,2) -> challenge u64 at +8, status +0x10.
4. keymaster 0x1002 with the password handle + provided password ->
   69-byte token for that challenge.
5. fpctzapp (3,3) token (len 0x45) -> status 0.
6. begin_enrol -> inject/enrol touches -> end_enrol in the SAME session
   and before the timestamp window expires.
7. (0xb,8) count -> 1; then optionally (2,0xd) store the wrapped DB to a
   scratch path.

Caveats: the token is bound to the challenge/type/time; the password
handle and PBKDF2 handling are the hard parts; never call 0x1003/0x1004;
the throttle is stateful.

## Framework alternative (lowest risk)

Standard Android fingerprint enrollment (Settings -> Add fingerprint,
enter the device credential) with the FPC image-injection extension
(FingerprintEngineering.startImageInjection / IImageInjectionCallback):
the framework obtains the challenge, authenticates via Gatekeeper,
mints the token, and calls the HAL enroll(hat); the HAL copies the
token to ctx+0x184 and calls fpc_tee_authorize_enrol. The injection
callback feeds synthetic images, so no sensor is needed. With
root/KGSL the 69-byte token can be captured at HAL ctx+0x184 just
before authorize_enrol and replayed within the same challenge/window.

## Next

1. Safe dry run of the Gatekeeper 0x1002 framing with a deliberately
   wrong provided password (one call only) to validate descriptor
   lengths and the throttle response.
2. Key install + challenge + authorize in one fpctzapp session with the
   real password handle/PIN, then the enrol touch sequence and
   end_enrol.
3. Or the framework image-injection enrollment and token capture.
