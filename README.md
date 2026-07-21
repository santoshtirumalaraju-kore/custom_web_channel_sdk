# secure-duplex-client

A small, transport-agnostic **reference implementation** and **protocol spec**
for the Kore RTM *Secure Duplex Channel* (`rtm-ecdh-v1`) — an application-layer
encryption handshake that runs on top of an already-open WebSocket.

The point of this repo is to let a team build **their own SDK, in any language**,
that can talk to a Kore RTM server with Secure Duplex enabled. The portable
contract is the **protocol** ([`spec/PROTOCOL.md`](spec/PROTOCOL.md)); the code
here is a working reference you can read, run, and port.

## What Secure Duplex is (30 seconds)

`wss://` (TLS) protects traffic only up to wherever TLS terminates (CDN / load
balancer). Secure Duplex adds a **second, independent** encryption layer that the
client and the RTM server negotiate directly — using an ephemeral **ECDH P-256**
key exchange, a server **ECDSA** signature the client **pins**, and per-direction
**AES-256-GCM** — so chat payloads stay unreadable even on machines *inside* the
data center. See [`spec/PROTOCOL.md`](spec/PROTOCOL.md) for the full story.

## Layout

```
secure-duplex-client/
├── spec/PROTOCOL.md          ← language-neutral wire contract (port from THIS)
├── src/
│   ├── secure-duplex-node.js ← Node.js reference (uses node:crypto)
│   └── secure-duplex-web.mjs ← Browser/WebCrypto reference (ES module)
├── examples/
│   ├── node-demo.js          ← thin integration: connect → handshake → send
│   └── browser-demo.html     ← same, in a browser
├── test/interop.mjs          ← WebCrypto client ⇄ Node server, proves wire-compat
└── README.md
```

Two references, one protocol. They are **wire-compatible** — either can talk to
the same server. Use the Node one to read the logic plainly; use the WebCrypto
one as the basis for a real browser/mobile SDK.

## Quick start (Node)

```bash
npm install ws          # the only dependency, used by the Node example
node examples/node-demo.js
```

Fill in the placeholders in `examples/node-demo.js` first (WebSocket URL, access
token + `x-rtm-nonce` from your `rtm/start` response, and the app's
`signingPublicKeyPem` + `signingKeyId` copied from the builder UI).

## Quick start (browser)

Serve the folder over http (ES modules need http, not `file://`):

```bash
npx http-server .        # or any static server
# open http://localhost:8080/examples/browser-demo.html
```

## Testing

```bash
npm test        # runs test/interop.mjs
```

The interop test runs the **WebCrypto client against an in-memory Node-crypto
server** and asserts they agree on ECDH, HKDF, AES-256-GCM (both directions,
including WebCrypto's tag split/join), and the ECDSA **DER→P1363** signature —
plus that a tampered frame is rejected by the GCM auth tag. It uses only
freshly-generated throwaway keys; no network, no secrets. This is your proof
that an independent port stays wire-compatible.

## Integrating into *your* SDK

Your SDK owns the transport (the WebSocket) and the message loop. This library
owns only the crypto handshake and the envelope. The integration is three hooks:

1. **After** your socket opens, call `performHandshake(ws, opts)`. It returns a
   `session` with `encrypt()` / `decrypt()`.
2. **On send:** wrap every outbound app message with `session.encrypt(obj)` and
   send the resulting `secure_envelope`.
3. **On receive:** if a frame is a `secure_envelope`, run it through
   `session.decrypt(env)` to get your original message back.

> **Ordering caveat (important):** if your SDK sends anything the moment the
> socket opens (e.g. a session-start frame), **buffer it until the handshake
> completes**, then flush it encrypted. Never write an app message in plaintext
> before the channel is SECURE. (The Kore server does the same on its side.)

## The one interop gotcha to not miss

The server produces its handshake signature with Node's `crypto`, which emits
**DER-encoded ECDSA**. Node's verify accepts DER natively — but **WebCrypto and
most non-Node stacks (Java, Swift, Go, Python `cryptography`) expect raw
`r‖s` (IEEE P1363, 64 bytes)**. The WebCrypto reference includes a
`derToP1363()` converter for exactly this. If your port fails *only* at
signature verification, this is almost certainly why. See PROTOCOL.md §6.

## License

[MIT](LICENSE) — © 2026 Kore.ai, Inc.
