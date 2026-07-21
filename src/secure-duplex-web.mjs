/**
 * Secure Duplex Channel — Browser / WebCrypto reference client (`rtm-ecdh-v1`).
 *
 * ES module. Runs anywhere `globalThis.crypto.subtle` + `WebSocket` exist
 * (browsers, Deno, and modern Node's global WebCrypto). Wire-compatible with
 * src/secure-duplex-node.js and any spec-conformant server.
 *
 * This is the file to base a real browser/mobile SDK on. See ../spec/PROTOCOL.md.
 *
 * Two non-obvious interop points handled here (both bite non-Node ports):
 *   - derToP1363(): server signs DER (Node default); WebCrypto verify needs raw r‖s.
 *   - AES-GCM: WebCrypto appends the 16-byte tag to ciphertext; we split/join it
 *     to match the wire format's separate `ciphertext` and `tag` fields.
 */
const PROTOCOL_VERSION = 'rtm-ecdh-v1';
const TOKEN_C2S = 'rtm-handshake-ok';
const TOKEN_S2C = 'rtm-handshake-server-ok';

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

// ---- base64 <-> bytes ----
function b64(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = '';
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
}
function unb64(str) {
    const s = atob(str);
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
}
function concatBytes(...arrs) {
    let len = 0;
    for (const a of arrs) len += a.length;
    const out = new Uint8Array(len);
    let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
}

// IV = 4 zero bytes || big-endian uint64 counter. See PROTOCOL §7.
function ivFromCounter(counter /* BigInt */) {
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, counter, false); // false = big-endian
    return iv;
}

// PEM (SPKI) -> DER bytes.
function pemToDer(pem) {
    const body = pem
        .replace(/-----BEGIN [^-]+-----/, '')
        .replace(/-----END [^-]+-----/, '')
        .replace(/\s+/g, '');
    return unb64(body);
}

// DER ECDSA signature (SEQUENCE{INTEGER r, INTEGER s}) -> raw r‖s (P1363, 64 bytes).
// Required because the server emits DER but WebCrypto.verify expects raw. PROTOCOL §6.
function derToP1363(der) {
    let off = 0;
    if (der[off++] !== 0x30) throw new Error('bad DER signature: no SEQUENCE');
    if (der[off] & 0x80) off += 1 + (der[off] & 0x7f); else off += 1; // skip seq length
    const readInt = () => {
        if (der[off++] !== 0x02) throw new Error('bad DER signature: no INTEGER');
        const len = der[off++];
        let val = der.slice(off, off + len);
        off += len;
        while (val.length > 32 && val[0] === 0x00) val = val.slice(1); // strip sign padding
        if (val.length < 32) { const p = new Uint8Array(32); p.set(val, 32 - val.length); val = p; }
        return val;
    };
    const r = readInt();
    const s = readInt();
    return concatBytes(r, s);
}

// ---- AES-256-GCM (split/join the tag to match wire format) ----
function importAesKey(rawKeyBytes) {
    return subtle.importKey('raw', rawKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
async function aesGcmEncrypt(key, iv, plaintextBytes) {
    const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, plaintextBytes));
    return { ct: out.slice(0, out.length - 16), tag: out.slice(out.length - 16) };
}
async function aesGcmDecrypt(key, iv, ct, tag) {
    const buf = await subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, concatBytes(ct, tag));
    return new Uint8Array(buf);
}

// ---- receiver over a browser WebSocket ----
function makeReceiver(ws) {
    const queue = [];
    const waiters = [];
    ws.addEventListener('message', (ev) => {
        const text = typeof ev.data === 'string' ? ev.data : td.decode(ev.data);
        const msg = JSON.parse(text);
        if (waiters.length) waiters.shift()(msg);
        else queue.push(msg);
    });
    return () => (queue.length ? Promise.resolve(queue.shift())
                               : new Promise((res) => waiters.push(res)));
}

/**
 * Run the 5-frame handshake over an already-open browser WebSocket.
 * @param {WebSocket} ws
 * @param {{sessionId:string, signingPublicKeyPem:string, expectedSigningKeyId:string}} opts
 * @returns {Promise<{encrypt:Function, decrypt:Function}>}
 */
export async function performHandshake(ws, opts) {
    const { sessionId, signingPublicKeyPem, expectedSigningKeyId } = opts;
    const next = makeReceiver(ws);
    const send = (obj) => ws.send(JSON.stringify(obj));

    // (1) capabilities
    const caps = await next();
    if (caps.type !== 'protocol_capabilities' || !caps.supportedVersions.includes(PROTOCOL_VERSION)) {
        throw new Error('unexpected capabilities');
    }

    // (2) client ephemeral ECDH keypair + nonce
    const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const clientPub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey)); // 65-byte point
    const c2sNonce = globalThis.crypto.getRandomValues(new Uint8Array(16));
    send({
        type: 'key_exchange_init', version: PROTOCOL_VERSION, sessionId,
        clientPublicKey: b64(clientPub), c2sNonce: b64(c2sNonce),
    });

    // (3) server response: pin check + ECDSA verify
    const resp = await next();
    if (resp.type !== 'key_exchange_response') throw new Error('expected key_exchange_response');
    if (resp.signingKeyId !== expectedSigningKeyId) throw new Error('signing key id mismatch');
    const serverPub = unb64(resp.serverPublicKey);
    const s2cNonce = unb64(resp.s2cNonce);
    const sigInput = concatBytes(clientPub, serverPub, c2sNonce, s2cNonce, te.encode(sessionId));
    const verifyKey = await subtle.importKey('spki', pemToDer(signingPublicKeyPem),
        { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const sigRaw = derToP1363(unb64(resp.sig)); // DER (server) -> raw (WebCrypto)
    const sigOk = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, verifyKey, sigRaw, sigInput);
    if (!sigOk) throw new Error('server signature verification FAILED — aborting');

    // (4) derive per-direction keys
    const serverEcdh = await subtle.importKey('raw', serverPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: serverEcdh }, kp.privateKey, 256));
    const hkdfKey = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    const salt = concatBytes(c2sNonce, s2cNonce);
    const deriveDir = async (info) =>
        new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, hkdfKey, 256));
    const kC2S = await importAesKey(await deriveDir('c2s|gen0'));
    const kS2C = await importAesKey(await deriveDir('s2c|gen0'));

    let c2sSeq = 0n, s2cSeq = 0n;

    // (5) key_exchange_complete
    const cIv = ivFromCounter(c2sSeq);
    const c = await aesGcmEncrypt(kC2S, cIv, te.encode(TOKEN_C2S));
    send({ type: 'key_exchange_complete', iv: b64(cIv), ciphertext: b64(c.ct), tag: b64(c.tag) });
    c2sSeq += 1n;

    // (6) key_exchange_ack
    const ack = await next();
    if (ack.type !== 'key_exchange_ack') throw new Error('expected key_exchange_ack');
    const ackPlain = td.decode(await aesGcmDecrypt(kS2C, unb64(ack.iv), unb64(ack.ciphertext), unb64(ack.tag)));
    if (ackPlain !== TOKEN_S2C) throw new Error('ack token mismatch — channel not trusted');
    s2cSeq += 1n;

    // SECURE. Steady state.
    return {
        async encrypt(obj) {
            const iv = ivFromCounter(c2sSeq);
            const { ct, tag } = await aesGcmEncrypt(kC2S, iv, te.encode(JSON.stringify(obj)));
            c2sSeq += 1n;
            return { type: 'secure_envelope', gen: 0, iv: b64(iv), ciphertext: b64(ct), tag: b64(tag) };
        },
        async decrypt(env) {
            if (env.type !== 'secure_envelope') throw new Error('expected secure_envelope');
            const plain = await aesGcmDecrypt(kS2C, unb64(env.iv), unb64(env.ciphertext), unb64(env.tag));
            s2cSeq += 1n;
            return JSON.parse(td.decode(plain));
        },
    };
}

export { derToP1363, PROTOCOL_VERSION };
