# EncryptChat

An anonymous, ephemeral real-time chat starter. This is an initial foundation intended for review and iteration.

## Stack

- Cloudflare Workers
- Durable Objects with WebSockets
- Plain HTML, CSS, and JavaScript client
- Browser Web Crypto API (AES-256-GCM)
- No D1, KV, R2, account system, or external AI API

## Core behavior

- A temporary identity is generated in the browser.
- Create a room and share the invitation URL.
- The room key is generated in the browser and placed in the URL fragment (`#key=...`). URL fragments are not sent in HTTP requests.
- Messages are encrypted in the browser. The Worker relays the IV and ciphertext and does not store message content.
- New participants do not receive previous messages.
- The five-minute room-expiry countdown begins only when every participant has left. Rejoining cancels the countdown; when everyone leaves again, a fresh five-minute countdown starts.
- A tiny `expiryAt` lifecycle timestamp and a destroyed marker may be stored by the Durable Object. Message content and encryption keys are not stored there.
- A room can be destroyed manually by a connected participant.

## Local development

1. Install a current Node.js LTS release.
2. Install dependencies with `npm install`.
3. Run locally with `npm run dev`.
4. Deploy with `npm run deploy` after configuring your Cloudflare account.

No Cloudflare account ID or secret is committed in this repository.

## Important limitations for the next review

This is a starter, not a security-audited production service.

- The current destroy action is available to any connected participant, not only the room creator.
- A room code alone cannot decrypt or join a room; users need the complete invitation link.
- The current client reconnects automatically, but does not restore messages (intentionally) and the UI does not yet identify participants individually.
- The server has a per-room participant cap, but no durable global abuse/rate-limit system. Avoid adding a database solely for rate limiting without a clear privacy and threat-model decision.
- Add stronger protocol validation, connection lifecycle tests, and a security review before public deployment.
- The UI currently uses Google Fonts; remove the external font request if a fully self-hosted/offline client is required.

## Privacy and threat model

EncryptChat does not create user accounts or persist chat history. Encryption protects message content from the relay service, but it does not hide IP addresses, connection timing, room identifiers, or other network metadata from the hosting/network infrastructure. Do not describe the service as guaranteeing absolute anonymity.

The room key is a bearer secret: anyone with the full invitation link can decrypt messages while connected. Treat invite links as private. A compromised participant device or copied key can expose messages.

## Room expiration implementation

The Durable Object stores only the expiration timestamp and a destroyed marker. No message body or encryption key is persisted.

- When the last participant disconnects, a five-minute timestamp is written and the alarm is scheduled. Both survive hibernation and eviction.
- While a room is occupied, the alarm runs every 60 seconds as a watchdog. It removes connections that have sent no heartbeat for 150 seconds, and starts the countdown if every connection vanished without a close event (for example, during a redeploy). In those cases the room can outlive the exact five minutes by up to a few minutes.
- Heartbeats use WebSocket auto-response, so they do not wake a hibernating room. The watchdog alarm does wake it briefly once a minute.
- A rejoin clears the timestamp. Destruction writes the marker before closing sockets.

## Files

- `src/index.ts` — Worker routes and Durable Object relay
- `public/index.html` — responsive app shell
- `public/styles.css` — dark responsive interface
- `public/app.js` — anonymous identity, WebSocket client, and browser encryption
- `wrangler.jsonc` — Cloudflare configuration
