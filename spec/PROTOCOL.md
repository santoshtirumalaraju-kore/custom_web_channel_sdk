# Secure Duplex Channel — Wire Protocol `rtm-ecdh-v1`

This is the **language-neutral contract**. Any client, in any language, that
follows this exactly will interoperate with a Kore RTM server that has Secure
Duplex enabled. The JS files in `src/` are reference implementations of this
document — if code and spec ever disagree, treat interop testing against the
server as the source of truth and fix the loser.

## 1. Where it sits

The handshake begins **after** the WebSocket is OPEN. Four handshakes stack:

1. TCP → 2. TLS → 3. WebSocket upgrade (HTTP 101) → **4. this protocol**.

Handshake frames below are plaintext JSON, but they ride inside TLS (#2) and
carry only public keys, nonces, and a signature — nothing secret. Once the
handshake completes, **every** frame is an encrypted `secure_envelope`.

## 2. Cryptographic parameters (fixed)

| Purpose | Algorithm / value |
|---------|-------------------|
| Key agreement | ECDH, curve **P-256** (aka `prime256v1` / `secp256r1`) |
| Public key encoding | **raw uncompressed point, 65 bytes** = `0x04 ‖ X(32) ‖ Y(32)` |
| Nonces | 16 random bytes each (`c2sNonce`, `s2cNonce`) |
| Shared secret | ECDH output = the **32-byte X coordinate** |
| Key derivation | **HKDF-SHA256**, `salt = c2sNonce ‖ s2cNonce`, `L = 32 bytes` |
| HKDF `info` | `"c2s|gen0"` (client→server key), `"s2c|gen0"` (server→client key) |
| Record encryption | **AES-256-GCM**, 128-bit tag |
| IV (nonce) | **12 bytes** = `4 zero bytes ‖ big-endian uint64 counter` |
| Server auth | **ECDSA over SHA-256**, key on P-256 |
| Signature encoding on the wire | **DER** (ASN.1) — see §6 |
| Protocol id string | `rtm-ecdh-v1` |
| Handshake tokens | c2s: `rtm-handshake-ok` · s2c: `rtm-handshake-server-ok` |

All binary fields on the wire are **base64** strings inside JSON.

## 3. The five frames

Direction: **S→C** = server to client, **C→S** = client to server.

### (1) `protocol_capabilities` — S→C
```json
{ "type": "protocol_capabilities",
  "supportedVersions": ["rtm-ecdh-v1"],
  "encryption": "required" }
```
Client MUST verify `supportedVersions` includes `rtm-ecdh-v1`. `encryption:
"required"` means there is no plaintext fallback — proceed or disconnect.

### (2) `key_exchange_init` — C→S
Client generates an **ephemeral** ECDH P-256 keypair (`clientPriv`/`clientPub`)
and a 16-byte `c2sNonce`.
```json
{ "type": "key_exchange_init",
  "version": "rtm-ecdh-v1",
  "sessionId": "<session id>",
  "clientPublicKey": "<base64 of 65-byte uncompressed point>",
  "c2sNonce": "<base64 of 16 bytes>" }
```

### (3) `key_exchange_response` — S→C  *(the trust anchor)*
Server generates its own ephemeral ECDH keypair (`serverPub`), a 16-byte
`s2cNonce`, and an ECDSA signature (see §5).
```json
{ "type": "key_exchange_response",
  "serverPublicKey": "<base64, 65 bytes>",
  "s2cNonce": "<base64, 16 bytes>",
  "signingKeyId": "sk-a1b2c3d4e5f6",
  "sig": "<base64 DER ECDSA signature>" }
```
Client MUST, in order, and **abort on any failure**:
1. Check `signingKeyId === expectedSigningKeyId` (the pinned key id).
2. Verify `sig` against the **pinned** public key (see §5, §6).

### (4) `key_exchange_complete` — C→S
After deriving keys (§4), client encrypts the fixed token `rtm-handshake-ok`
with `kC2S` at **counter 0**.
```json
{ "type": "key_exchange_complete",
  "iv": "<base64 12 bytes>", "ciphertext": "<base64>", "tag": "<base64 16 bytes>" }
```

### (5) `key_exchange_ack` — S→C
Server verifies the client token, then encrypts `rtm-handshake-server-ok` with
`kS2C` at **counter 0**. Client decrypts and MUST verify the token equals
`rtm-handshake-server-ok`. On success the channel is **SECURE**.
```json
{ "type": "key_exchange_ack",
  "iv": "<base64>", "ciphertext": "<base64>", "tag": "<base64>" }
```

## 4. Key derivation (both sides, after frame 3)

```
shared = ECDH(myPrivateKey, theirPublicKey)      # 32-byte X coordinate
salt   = c2sNonce ‖ s2cNonce                      # 32 bytes
kC2S   = HKDF-SHA256(ikm=shared, salt=salt, info="c2s|gen0", L=32)
kS2C   = HKDF-SHA256(ikm=shared, salt=salt, info="s2c|gen0", L=32)
```
`kC2S` encrypts client→server; `kS2C` encrypts server→client. Two keys = the
"duplex" property: a frame from one direction can never be replayed as the other.

## 5. Signature input (exact byte order)

The server signs, and the client verifies, ECDSA-SHA256 over the concatenation
**in this exact order**:
```
sigInput = clientPub ‖ serverPub ‖ c2sNonce ‖ s2cNonce ‖ utf8(sessionId)
```
(`clientPub`/`serverPub` are the raw 65-byte points; nonces are the raw 16-byte
values; `sessionId` is its UTF-8 bytes.) Signing both public keys + both nonces +
the session binds the signature to *this* handshake, defeating replay and MITM.

## 6. Signature encoding — the #1 porting bug

The server emits the signature **DER-encoded** (ASN.1 `SEQUENCE { INTEGER r,
INTEGER s }`), because it signs with Node.js `crypto` (DER is Node's default).

- **Node clients:** `crypto.verify` / `createVerify().verify()` accept DER
  directly — no conversion.
- **WebCrypto (browser), Java `Signature`, Swift, Go, Python `cryptography`,
  most others:** expect the **raw `r ‖ s` (IEEE P1363) form — 64 bytes** for
  P-256. You MUST convert DER → raw before verifying. See `derToP1363()` in
  `src/secure-duplex-web.mjs`.

If verification is your only failure, this is almost always the cause.

## 7. IV / counter discipline (do not skip)

AES-GCM breaks catastrophically if a `(key, IV)` pair is ever reused. Each
direction keeps its **own** counter (a uint64, big-endian in bytes 4..11 of the
IV; bytes 0..3 are zero):

- `key_exchange_complete` and `key_exchange_ack` each use **counter 0** (on their
  respective keys/directions).
- The **first `secure_envelope` in each direction uses counter 1**, incrementing
  by 1 per frame thereafter, forever, per direction.

Because each direction has a distinct key *and* a monotonic counter, no
`(key, IV)` pair ever repeats within a session.

## 8. Steady state — `secure_envelope`

Every application message after SECURE is wrapped:
```json
{ "type": "secure_envelope", "gen": 0,
  "iv": "<base64>", "ciphertext": "<base64>", "tag": "<base64>" }
```
`ciphertext` = AES-256-GCM(`k<dir>`, iv=counter, plaintext=`utf8(JSON.stringify(message))`).
The decrypted plaintext is an ordinary RTM message JSON — identical to the
non-encrypted protocol. `gen` is reserved (always `0` today) for future in-session
key regeneration.

## 9. AES-GCM output layout note

Some crypto libraries (WebCrypto, Web `SubtleCrypto`) **append the 16-byte auth
tag to the ciphertext** and return one buffer; the wire format here carries
`ciphertext` and `tag` as **separate** base64 fields. When using such a library:
split the last 16 bytes off as `tag` on encrypt, and re-concatenate
`ciphertext ‖ tag` before decrypt. Node's `crypto` exposes them separately
(`getAuthTag()` / `setAuthTag()`), matching the wire format directly.

## 10. Client obligations summary

1. Complete the 5 frames in order; abort on any mismatch.
2. Pin `signingKeyId` **and** the signing public key; verify both.
3. Never send an app message in plaintext before SECURE — buffer and flush.
4. Maintain per-direction counters; never reuse an IV.
5. Treat a failed tag/token verification as a hard abort, not a warning.
