interface Env {
  ASSETS: Fetcher;
  ROOMS: DurableObjectNamespace<ChatRoom>;
}

const ROOM_ID_PATTERN = /^[A-Z0-9]{8}$/;
const MAX_PARTICIPANTS = 12;
const EMPTY_ROOM_TTL_MS = 5 * 60 * 1000;
// While a room is occupied, the alarm doubles as a watchdog for silently lost connections.
const WATCHDOG_MS = 60 * 1000;
// Generous, because browsers throttle timers in background tabs to about once a minute.
const STALE_SOCKET_MS = 150 * 1000;
// Application close codes, mirrored in public/app.js.
const CLOSE_RETRY = 4000;
const CLOSE_ROOM_GONE = 4410;
const CLOSE_ROOM_FULL = 4429;

// Message limits. Only the client sees plaintext, so the client counts characters (Unicode code
// points) and the server enforces the byte bounds that follow from that limit. Mirrored in public/app.js.
const MAX_MESSAGE_CHARS = 2000;
const MAX_PLAINTEXT_BYTES = MAX_MESSAGE_CHARS * 4; // UTF-8 uses at most 4 bytes per code point
const GCM_TAG_BYTES = 16;
const base64Length = (bytes: number): number => Math.ceil(bytes * 4 / 3); // unpadded base64url
const IV_CHARS = base64Length(12);
const MIN_CIPHERTEXT_CHARS = base64Length(1 + GCM_TAG_BYTES); // at least one plaintext byte
const MAX_CIPHERTEXT_CHARS = base64Length(MAX_PLAINTEXT_BYTES + GCM_TAG_BYTES);
const MAX_FRAME_CHARS = MAX_CIPHERTEXT_CHARS + 512; // envelope JSON overhead
const BASE64URL = /^[A-Za-z0-9_-]+$/;
// 32 random bytes, base64url. Proves room creatorship; only its SHA-256 is ever stored.
const CREATOR_TOKEN = /^[A-Za-z0-9_-]{43}$/;

interface SocketInfo {
  peer: string;      // random label for typing state, safe to share with the room
  client: string;    // per-page secret used to replace that page's own dead socket
  joinedAt: number;
  left?: boolean;
  owner?: boolean;   // authenticated as the room creator
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

function isSameOrigin(request: Request): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// The relay cannot read messages, so it can only check the envelope: shape, non-empty, and a size
// ceiling derived from the character limit.
function isValidEnvelope(iv: unknown, ciphertext: unknown): boolean {
  return typeof iv === "string" && iv.length === IV_CHARS && BASE64URL.test(iv) &&
    typeof ciphertext === "string" &&
    ciphertext.length >= MIN_CIPHERTEXT_CHARS && ciphertext.length <= MAX_CIPHERTEXT_CHARS &&
    ciphertext.length % 4 !== 1 && BASE64URL.test(ciphertext);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return json({ ok: true, service: "EncryptChat" });
    }

    if (url.pathname === "/api/rooms" && request.method === "POST") {
      if (!isSameOrigin(request)) return json({ error: "Origin rejected." }, 403);
      let body: { roomId?: string; creatorToken?: string };
      try {
        body = await request.json() as { roomId?: string; creatorToken?: string };
      } catch {
        return json({ error: "Invalid request." }, 400);
      }
      const roomId = (body.roomId || "").toUpperCase();
      if (!ROOM_ID_PATTERN.test(roomId)) return json({ error: "Invalid room code." }, 400);
      if (typeof body.creatorToken !== "string" || !CREATOR_TOKEN.test(body.creatorToken)) {
        return json({ error: "Invalid request." }, 400);
      }
      // The room registers its creator here. Only a hash of the token is kept; no room content is written.
      const stub = env.ROOMS.get(env.ROOMS.idFromName(roomId));
      const created = await stub.fetch("https://room.internal/init", {
        method: "POST",
        body: JSON.stringify({ token: body.creatorToken })
      });
      if (created.status !== 201) return json({ error: "Couldn't create the room." }, created.status === 409 ? 409 : 410);
      return json({ roomId }, 201);
    }

    const wsMatch = url.pathname.match(/^\/api\/rooms\/([A-Z0-9]{8})\/ws$/);
    if (wsMatch && request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      if (!isSameOrigin(request)) return json({ error: "Origin rejected." }, 403);
      const roomId = wsMatch[1];
      const id = env.ROOMS.idFromName(roomId);
      return env.ROOMS.get(id).fetch(request);
    }

    return env.ASSETS.fetch(request);
  }
};

export class ChatRoom {
  private state: DurableObjectState;
  // Lifecycle metadata mirrored in memory so every handler decides synchronously. Reloaded from
  // storage whenever the object wakes from hibernation or eviction. Never any message content or key.
  private destroyed = false;
  private creatorHash: string | null = null;
  private expiryAt: number | null = null;

  constructor(state: DurableObjectState) {
    this.state = state;
    // Answered by the runtime, so heartbeats never wake a hibernating room.
    this.state.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.state.blockConcurrencyWhile(async () => {
      const stored = await this.state.storage.get<unknown>(["destroyed", "creatorHash", "expiryAt"]);
      this.destroyed = stored.get("destroyed") === true;
      const hash = stored.get("creatorHash");
      this.creatorHash = typeof hash === "string" ? hash : null;
      const expiry = stored.get("expiryAt");
      this.expiryAt = typeof expiry === "number" ? expiry : null;
    });
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      if (request.method === "POST" && new URL(request.url).pathname === "/init") return this.initRoom(request);
      return new Response("WebSocket upgrade required.", { status: 426 });
    }

    // A room exists only once its creator registered it, so every live room has an owner.
    if (this.destroyed || this.creatorHash === null ||
        (this.expiryAt !== null && this.expiryAt <= Date.now() && this.liveSockets().length === 0)) {
      if (!this.destroyed && this.creatorHash !== null) await this.markDestroyed();
      return this.reject(CLOSE_ROOM_GONE, "This room has ended.");
    }

    const clientId = (new URL(request.url).searchParams.get("cid") || "").slice(0, 64);
    const sockets = this.liveSockets();
    const previous = clientId ? sockets.filter(s => this.info(s)?.client === clientId) : [];
    if (sockets.length - previous.length >= MAX_PARTICIPANTS) {
      return this.reject(CLOSE_ROOM_FULL, "This room is full.");
    }

    // Rejoining cancels the all-left countdown. Memory is updated before anything can yield, so an
    // alarm firing next sees an occupied room. A reconnect replaces this page's old socket.
    this.expiryAt = null;
    for (const socket of previous) this.retire(socket, CLOSE_RETRY, "Replaced by a new connection");

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.state.acceptWebSocket(server);
    server.serializeAttachment({ peer: crypto.randomUUID(), client: clientId, joinedAt: Date.now() } satisfies SocketInfo);

    const count = this.liveSockets().length;
    this.broadcast({ type: "presence", count });
    if (previous.length === 0) this.broadcast({ type: "system", text: "Someone joined the room." }, server);
    server.send(JSON.stringify({ type: "welcome", count }));

    await this.state.storage.delete("expiryAt");
    await this.state.storage.setAlarm(Date.now() + WATCHDOG_MS);

    return new Response(null, { status: 101, webSocket: client });
  }

  // Called once by the Worker when a room is created. First registration wins; the token is the
  // creator's proof of ownership and only its hash is stored.
  private async initRoom(request: Request): Promise<Response> {
    let token: unknown;
    try {
      token = ((await request.json()) as { token?: unknown }).token;
    } catch {
      return json({ error: "Invalid request." }, 400);
    }
    if (typeof token !== "string" || !CREATOR_TOKEN.test(token)) return json({ error: "Invalid request." }, 400);
    const hash = await sha256Hex(token);
    // Check and claim with no await in between, so concurrent registrations cannot both win.
    if (this.destroyed) return json({ error: "This room has ended." }, 410);
    if (this.creatorHash !== null) return json({ error: "This room already exists." }, 409);
    this.creatorHash = hash;
    await this.state.storage.put("creatorHash", hash);
    // Nobody is in the room yet, so an abandoned room expires like any other empty room.
    await this.startCountdown();
    return json({ ok: true }, 201);
  }

  async webSocketMessage(sender: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (this.destroyed || typeof message !== "string") return;
    if (this.info(sender)?.left) return;
    if (message.length > MAX_FRAME_CHARS) return this.fail(sender, "too_large", "That message is too large to send.");
    let packet: { type?: string; [key: string]: unknown };
    try {
      packet = JSON.parse(message);
    } catch {
      return;
    }
    if (!packet || typeof packet !== "object") return;

    if (packet.type === "message") {
      // The server relays opaque encrypted payloads and never stores them. It cannot read them, so it
      // checks only the envelope: well-formed, non-empty, and within the size the character limit allows.
      if (!isValidEnvelope(packet.iv, packet.ciphertext)) {
        return this.fail(sender, "invalid_message", "That message couldn't be sent.");
      }
      this.broadcast({
        type: "message",
        iv: packet.iv,
        ciphertext: packet.ciphertext,
        sentAt: Date.now()
      }, sender);
      return;
    }

    if (packet.type === "typing") {
      this.broadcast({ type: "typing", active: packet.active === true, peer: this.info(sender)?.peer }, sender);
      return;
    }

    if (packet.type === "auth") {
      // The creator proves ownership with the secret generated when the room was made. Nothing is
      // inferred from connection order, so ownership never moves if the creator disconnects.
      let owner = false;
      if (this.creatorHash !== null && typeof packet.token === "string" && CREATOR_TOKEN.test(packet.token)) {
        owner = safeEqual(await sha256Hex(packet.token), this.creatorHash);
      }
      const info = this.info(sender);
      if (this.destroyed || !info || info.left) return;
      if (owner) sender.serializeAttachment({ ...info, owner: true });
      try { sender.send(JSON.stringify({ type: "role", creator: owner })); } catch {}
      return;
    }

    if (packet.type === "destroy") {
      if (!this.info(sender)?.owner) {
        return this.fail(sender, "not_creator", "Only the room creator can destroy this room.");
      }
      // Record the marker first, so nothing that follows can revive the room.
      await this.markDestroyed();
      this.broadcast({ type: "destroyed" });
      for (const socket of this.liveSockets()) this.retire(socket, CLOSE_ROOM_GONE, "Room ended");
    }
  }

  async webSocketClose(socket: WebSocket, _code: number, _reason: string, _wasClean: boolean): Promise<void> {
    try { socket.close(1000, "Closed"); } catch {}
    await this.onSocketGone(socket);
  }

  async webSocketError(socket: WebSocket): Promise<void> {
    await this.onSocketGone(socket);
  }

  async alarm(): Promise<void> {
    if (this.destroyed) return;
    const now = Date.now();

    // Drop connections that stopped sending heartbeats (network switch, sleeping device).
    for (const socket of this.liveSockets()) {
      const lastPing = this.state.getWebSocketAutoResponseTimestamp(socket)?.getTime();
      const lastSeen = lastPing ?? this.info(socket)?.joinedAt ?? 0;
      if (now - lastSeen > STALE_SOCKET_MS) {
        const peer = this.info(socket)?.peer;
        this.retire(socket, CLOSE_RETRY, "Connection timed out");
        this.announceLeft(peer);
      }
    }

    // Occupancy is re-checked here, from the live sockets, whatever woke this alarm. Someone who
    // rejoined after the countdown was scheduled voids it.
    if (this.liveSockets().length > 0) {
      if (this.expiryAt !== null) {
        this.expiryAt = null;
        await this.state.storage.delete("expiryAt");
      }
      await this.state.storage.setAlarm(now + WATCHDOG_MS);
      return;
    }

    if (this.expiryAt === null) {
      // Everyone vanished without a close event (for example, a redeploy).
      await this.startCountdown();
    } else if (now < this.expiryAt) {
      await this.state.storage.setAlarm(this.expiryAt);
    } else {
      // No await between the occupancy check above and this flag, so a join cannot slip in between.
      await this.markDestroyed();
    }
  }

  // Only tiny lifecycle metadata is stored. No messages or encryption keys. After this the room
  // keeps just the destroyed marker, so the same invite can never reopen it.
  private async markDestroyed(): Promise<void> {
    this.destroyed = true;
    this.expiryAt = null;
    this.creatorHash = null;
    await this.state.storage.put("destroyed", true);
    await this.state.storage.delete(["expiryAt", "creatorHash"]);
    await this.state.storage.deleteAlarm();
  }

  // Never pushes an existing deadline back: messages and repeated leave events cannot extend it.
  private async startCountdown(): Promise<void> {
    if (this.expiryAt !== null || this.destroyed) return;
    const expiryAt = Date.now() + EMPTY_ROOM_TTL_MS;
    this.expiryAt = expiryAt;
    await this.state.storage.put("expiryAt", expiryAt);
    await this.state.storage.setAlarm(expiryAt);
  }

  private async onSocketGone(socket: WebSocket): Promise<void> {
    const info = this.info(socket);
    // Already handled: close after error, or a socket the server retired itself.
    if (info?.left) return;
    this.markLeft(socket);
    this.announceLeft(info?.peer);

    if (this.liveSockets().length > 0) return;
    if (this.destroyed) return;
    await this.startCountdown();
  }

  private announceLeft(peer?: string): void {
    this.broadcast({ type: "typing", active: false, peer });
    this.broadcast({ type: "presence", count: this.liveSockets().length });
    this.broadcast({ type: "system", text: "Someone left the room." });
  }

  private info(socket: WebSocket): SocketInfo | null {
    return socket.deserializeAttachment() as SocketInfo | null;
  }

  private markLeft(socket: WebSocket): void {
    const info = this.info(socket);
    if (info) socket.serializeAttachment({ ...info, left: true });
  }

  private retire(socket: WebSocket, code: number, reason: string): void {
    this.markLeft(socket);
    try { socket.close(code, reason); } catch {}
  }

  private liveSockets(): WebSocket[] {
    return this.state.getWebSockets().filter(s => s.readyState === WebSocket.READY_STATE_OPEN && !this.info(s)?.left);
  }

  private fail(socket: WebSocket, code: string, text: string): void {
    try { socket.send(JSON.stringify({ type: "error", code, text })); } catch {}
  }

  // Browsers hide the HTTP status of a failed upgrade, so accept and close with a readable code.
  private reject(code: number, reason: string): Response {
    const pair = new WebSocketPair();
    pair[1].accept();
    pair[1].close(code, reason);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  private broadcast(packet: Record<string, unknown>, except?: WebSocket): void {
    const data = JSON.stringify(packet);
    for (const socket of this.liveSockets()) {
      if (socket === except) continue;
      try { socket.send(data); } catch {}
    }
  }
}
