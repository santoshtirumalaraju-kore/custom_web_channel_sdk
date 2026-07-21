'use strict';
/**
 * Thin integration example — Node.js.
 *
 * Shows the three hooks a real SDK needs:
 *   1. open a socket, then run performHandshake()
 *   2. encrypt outbound app messages
 *   3. decrypt inbound secure_envelope frames
 *
 * Fill in the CONFIG below from your own tenant. All values here are PLACEHOLDERS.
 *   - WS_URL / HEADERS  : from your `rtm/start` response
 *   - SIGNING_PUB_PEM   : the app's Public Key PEM (builder UI → app → signing key)
 *   - SIGNING_KEY_ID    : the app's Key ID (same screen)
 */
const WebSocket = require('ws');
const { performHandshake } = require('../src/secure-duplex-node');

// ----------------------------- CONFIG (placeholders) -----------------------------
const WS_URL = 'wss://HOST/rtm?sid=SESSION_ID&botId=BOT_ID&userId=USER_ID';
const HEADERS = {
    Authorization: 'Bearer ACCESS_TOKEN',
    'x-rtm-nonce': 'NONCE_FROM_RTM_START',
    'x-rtm-v': '1',
};
const SESSION_ID = 'SESSION_ID'; // the `sid` query param from WS_URL
const SIGNING_PUB_PEM = '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n';
const SIGNING_KEY_ID = 'sk-REPLACE_ME';
// ---------------------------------------------------------------------------------

const ws = new WebSocket(WS_URL, { headers: HEADERS });

ws.on('open', async () => {
    try {
        // Hook 1: negotiate the secure channel once the socket is open.
        const secure = await performHandshake(ws, {
            sessionId: SESSION_ID,
            signingPublicKeyPem: SIGNING_PUB_PEM,
            expectedSigningKeyId: SIGNING_KEY_ID,
        });
        console.log('✅ secure channel established');

        // Hook 3: from now on, decrypt any secure_envelope we receive.
        ws.on('message', (data) => {
            const frame = JSON.parse(data.toString());
            if (frame.type === 'secure_envelope') {
                console.log('⬅  decrypted:', secure.decrypt(frame));
            }
        });

        // Hook 2: encrypt everything we send.
        ws.send(JSON.stringify(secure.encrypt({
            type: 'message',
            message: { body: 'hello over secure channel' },
        })));
    } catch (e) {
        console.error('❌ handshake failed:', e.message);
        ws.close();
    }
});

ws.on('error', (e) => console.error('ws error:', e.message));
