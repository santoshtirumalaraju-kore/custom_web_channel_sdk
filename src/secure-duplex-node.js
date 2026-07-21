'use strict';
/**
 * Secure Duplex Channel — Node.js reference client (protocol `rtm-ecdh-v1`).
 *
 * Transport-agnostic: pass any object that looks like a WebSocket, i.e. it has
 *   - ws.send(stringOrBuffer)
 *   - ws.on('message', (data) => ...)      // data is string or Buffer of JSON
 * (the `ws` package works as-is). This module owns ONLY the crypto handshake and
 * the secure_envelope wrapping — your SDK owns the socket and the message loop.
 *
 * See ../spec/PROTOCOL.md for the language-neutral wire contract.
 */
const crypto = require('crypto');

const PROTOCOL_VERSION = 'rtm-ecdh-v1';
const HANDSHAKE_TOKEN_C2S = 'rtm-handshake-ok';
const HANDSHAKE_TOKEN_S2C = 'rtm-handshake-server-ok';

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');

// IV = 4 zero bytes || big-endian uint64 counter (12 bytes total). See PROTOCOL §7.
function ivFromCounter(counter /* BigInt */) {
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64BE(counter, 4);
    return iv;
}
function aesGcmEncrypt(key, iv, plaintext) {
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    return { ct, tag: c.getAuthTag() }; // Node exposes ct + tag separately (matches wire)
}
function aesGcmDecrypt(key, iv, ct, tag) {
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]);
}

// Turn a ws connection into an awaitable JSON message stream.
function makeReceiver(ws) {
    const queue = [];
    const waiters = [];
    ws.on('message', (data) => {
        const msg = JSON.parse(data.toString());
        if (waiters.length) waiters.shift()(msg);
        else queue.push(msg);
    });
    return () => (queue.length ? Promise.resolve(queue.shift())
                               : new Promise((res) => waiters.push(res)));
}

/**
 * Run the 5-frame handshake over an already-open socket.
 * @param {object} ws   WebSocket-like (send + on('message')).
 * @param {object} opts { sessionId, signingPublicKeyPem, expectedSigningKeyId }
 * @returns {Promise<{encrypt, decrypt}>} the SECURE session.
 */
async function performHandshake(ws, opts) {
    const { sessionId, signingPublicKeyPem, expectedSigningKeyId } = opts;
    const next = makeReceiver(ws);

    // (1) Server announces it requires encryption.
    const caps = await next();
    if (caps.type !== 'protocol_capabilities' || !caps.supportedVersions.includes(PROTOCOL_VERSION)) {
        throw new Error('unexpected capabilities: ' + JSON.stringify(caps));
    }

    // (2) Client ephemeral ECDH keypair + nonce -> key_exchange_init.
    const ecdh = crypto.createECDH('prime256v1');
    const clientPub = ecdh.generateKeys();          // 65-byte raw uncompressed point
    const c2sNonce = crypto.randomBytes(16);
    ws.send(JSON.stringify({
        type: 'key_exchange_init',
        version: PROTOCOL_VERSION,
        sessionId,
        clientPublicKey: b64(clientPub),
        c2sNonce: b64(c2sNonce),
    }));

    // (3) Server response: pin check + ECDSA signature verify (DER — Node-native).
    const resp = await next();
    if (resp.type !== 'key_exchange_response') throw new Error('expected key_exchange_response');
    if (resp.signingKeyId !== expectedSigningKeyId) {
        throw new Error(`signing key id mismatch: got ${resp.signingKeyId}, expected ${expectedSigningKeyId}`);
    }
    const serverPub = unb64(resp.serverPublicKey);
    const s2cNonce = unb64(resp.s2cNonce);
    const sigInput = Buffer.concat([
        clientPub, serverPub, c2sNonce, s2cNonce, Buffer.from(sessionId, 'utf8'),
    ]);
    const sigOk = crypto.createVerify('SHA256').update(sigInput)
        .verify(signingPublicKeyPem, unb64(resp.sig));
    if (!sigOk) throw new Error('server signature verification FAILED — aborting');

    // (4) Derive per-direction keys.
    const shared = ecdh.computeSecret(serverPub);   // 32-byte X coordinate
    const salt = Buffer.concat([c2sNonce, s2cNonce]);
    const kC2S = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from('c2s|gen0'), 32));
    const kS2C = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from('s2c|gen0'), 32));

    // Per-direction counters (BigInt). Handshake complete/ack both use counter 0.
    let c2sSeq = 0n;   // client -> server (encrypt with kC2S)
    let s2cSeq = 0n;   // server -> client (decrypt with kS2C)

    // (5) key_exchange_complete: encrypt the fixed token with kC2S @ counter 0.
    const cIv = ivFromCounter(c2sSeq);
    const c = aesGcmEncrypt(kC2S, cIv, Buffer.from(HANDSHAKE_TOKEN_C2S, 'utf8'));
    ws.send(JSON.stringify({
        type: 'key_exchange_complete',
        iv: b64(cIv), ciphertext: b64(c.ct), tag: b64(c.tag),
    }));
    c2sSeq += 1n;

    // (6) key_exchange_ack: decrypt with kS2C @ counter 0, verify token.
    const ack = await next();
    if (ack.type !== 'key_exchange_ack') throw new Error('expected key_exchange_ack');
    const ackPlain = aesGcmDecrypt(kS2C, unb64(ack.iv), unb64(ack.ciphertext), unb64(ack.tag)).toString('utf8');
    if (ackPlain !== HANDSHAKE_TOKEN_S2C) throw new Error('ack token mismatch — channel not trusted');
    s2cSeq += 1n;

    // Channel is now SECURE. Steady-state frames use the same keys and continuing
    // counters (first data frame uses counter 1).
    return {
        encrypt(obj) {
            const iv = ivFromCounter(c2sSeq);
            const { ct, tag } = aesGcmEncrypt(kC2S, iv, Buffer.from(JSON.stringify(obj), 'utf8'));
            c2sSeq += 1n;
            return { type: 'secure_envelope', gen: 0, iv: b64(iv), ciphertext: b64(ct), tag: b64(tag) };
        },
        decrypt(env) {
            if (env.type !== 'secure_envelope') throw new Error('expected secure_envelope');
            const plain = aesGcmDecrypt(kS2C, unb64(env.iv), unb64(env.ciphertext), unb64(env.tag));
            s2cSeq += 1n;
            return JSON.parse(plain.toString('utf8'));
        },
    };
}

module.exports = { performHandshake, PROTOCOL_VERSION };
