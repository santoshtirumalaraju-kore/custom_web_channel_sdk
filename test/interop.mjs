// End-to-end interop test: the WebCrypto client (src/secure-duplex-web.mjs) run
// against an in-memory Node-crypto "server" that speaks rtm-ecdh-v1. Proves the
// two independent crypto stacks agree on ECDH, HKDF, AES-256-GCM (both
// directions, incl. WebCrypto's tag split/join) and ECDSA DER->P1363 verify.
//
// Uses only freshly generated throwaway keys — no secrets, no network.
// Run: npm test   (or: node test/interop.mjs)
import crypto from 'crypto';
import { performHandshake } from '../src/secure-duplex-web.mjs';

const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');
const ivFromCounter = (n) => { const iv = Buffer.alloc(12); iv.writeBigUInt64BE(n, 4); return iv; };
const enc = (key, iv, pt) => { const c = crypto.createCipheriv('aes-256-gcm', key, iv); return { ct: Buffer.concat([c.update(pt), c.final()]), tag: c.getAuthTag() }; };
const dec = (key, iv, ct, tag) => { const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAuthTag(tag); return Buffer.concat([d.update(ct), d.final()]); };

const signKP = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const SIGNING_PUB_PEM = signKP.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const SIGNING_KEY_ID = 'sk-test00interop';
const SESSION_ID = 'sess-interop-1';

function makeFakeWs() {
  const listeners = [];
  return {
    addEventListener: (t, cb) => { if (t === 'message') listeners.push(cb); },
    send: (str) => server.onClientMessage(JSON.parse(str)),
    close: () => {},
    _deliver: (obj) => listeners.forEach((cb) => cb({ data: JSON.stringify(obj) })),
  };
}

const server = {
  ecdh: crypto.createECDH('prime256v1'),
  kC2S: null, kS2C: null, c2s: 0n, s2c: 0n, received: [],
  start() { ws._deliver({ type: 'protocol_capabilities', supportedVersions: ['rtm-ecdh-v1'], encryption: 'required' }); },
  onClientMessage(msg) {
    if (msg.type === 'key_exchange_init') {
      const clientPub = unb64(msg.clientPublicKey);
      const c2sNonce = unb64(msg.c2sNonce);
      const serverPub = this.ecdh.generateKeys();
      const s2cNonce = crypto.randomBytes(16);
      const sigInput = Buffer.concat([clientPub, serverPub, c2sNonce, s2cNonce, Buffer.from(SESSION_ID, 'utf8')]);
      const sig = crypto.createSign('SHA256').update(sigInput).sign(signKP.privateKey); // DER
      const shared = this.ecdh.computeSecret(clientPub);
      const salt = Buffer.concat([c2sNonce, s2cNonce]);
      this.kC2S = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from('c2s|gen0'), 32));
      this.kS2C = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from('s2c|gen0'), 32));
      ws._deliver({ type: 'key_exchange_response', serverPublicKey: b64(serverPub), s2cNonce: b64(s2cNonce), signingKeyId: SIGNING_KEY_ID, sig: b64(sig) });
    } else if (msg.type === 'key_exchange_complete') {
      const token = dec(this.kC2S, unb64(msg.iv), unb64(msg.ciphertext), unb64(msg.tag)).toString();
      if (token !== 'rtm-handshake-ok') throw new Error('server: bad client token');
      this.c2s = 1n;
      const iv = ivFromCounter(this.s2c);
      const a = enc(this.kS2C, iv, Buffer.from('rtm-handshake-server-ok'));
      ws._deliver({ type: 'key_exchange_ack', iv: b64(iv), ciphertext: b64(a.ct), tag: b64(a.tag) });
      this.s2c = 1n;
    } else if (msg.type === 'secure_envelope') {
      const pt = dec(this.kC2S, unb64(msg.iv), unb64(msg.ciphertext), unb64(msg.tag));
      this.received.push(JSON.parse(pt.toString()));
      this.c2s += 1n;
      const iv = ivFromCounter(this.s2c);
      const r = enc(this.kS2C, iv, Buffer.from(JSON.stringify({ type: 'ack_reply', ok: true })));
      ws._deliver({ type: 'secure_envelope', gen: 0, iv: b64(iv), ciphertext: b64(r.ct), tag: b64(r.tag) });
      this.s2c += 1n;
    }
  },
};

const ws = makeFakeWs();
let passed = 0;
const assert = (c, m) => { if (!c) { console.error('❌ FAIL:', m); process.exit(1); } passed++; console.log('✅', m); };

queueMicrotask(() => server.start());
const secure = await performHandshake(ws, { sessionId: SESSION_ID, signingPublicKeyPem: SIGNING_PUB_PEM, expectedSigningKeyId: SIGNING_KEY_ID });
assert(server.kC2S && server.kS2C, 'handshake completed (ECDH + HKDF + DER->P1363 verify + GCM tokens)');

const reply = new Promise((res) => ws.addEventListener('message', async (ev) => {
  const f = JSON.parse(ev.data);
  if (f.type === 'secure_envelope') res(await secure.decrypt(f));
}));
ws.send(JSON.stringify(await secure.encrypt({ type: 'message', message: { body: 'hello secure' } })));
assert(server.received.length === 1 && server.received[0].message.body === 'hello secure', 'server decrypted client->server message');

const got = await reply;
assert(got.type === 'ack_reply' && got.ok === true, 'client decrypted server->client message');

try {
  const bad = await secure.encrypt({ x: 1 });
  const t = Buffer.from(unb64(bad.ciphertext)); if (t.length) t[0] ^= 0xff;
  bad.ciphertext = b64(t);
  server.onClientMessage(bad);
  console.error('❌ FAIL: tampered frame was accepted'); process.exit(1);
} catch { assert(true, 'tampered frame rejected by GCM auth tag'); }

console.log(`\nALL INTEROP TESTS PASSED (${passed}/4)`);
