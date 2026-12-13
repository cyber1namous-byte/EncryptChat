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

interface SocketInfo {
  peer: string;      // random label for typing state, safe to share with the room
  client: string;    // per-page secret used to replace that page's own dead socket
  joinedAt: number;
  left?: boolean;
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return json({ ok: true, service: "EncryptChat" });
    }

    if (url.pathname === "/api/rooms" && request.method === "POST") {
      if (!isSameOrigin(request)) return json({ error: "Origin rejected." }, 403);
      let body: { roomId?: string };
      try {
        body = await request.json() as { roomId?: string };
      } catch {
        return json({ error: "Invalid request." }, 400);
      }
      const roomId = (body.roomId || "").toUpperCase();
      if (!ROOM_ID_PATTERN.test(roomId)) return json({ error: "Invalid room code." }, 400);
      // A Durable Object is addressed by room ID. No room content is written here.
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

  constructor(state: DurableObjectState) {
    this.state = state;
    // Answered by the runtime, so heartbeats never wake a hibernating room.
    this.state.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("WebSocket upgrade required.", { status: 426 });
    }

    const destroyed = await this.state.storage.get<boolean>("destroyed");
    const expiryAt = await this.state.storage.get<number>("expiryAt");
    if (destroyed || (expiryAt && expiryAt <= Date.now() && this.liveSockets().length === 0)) {
      if (!destroyed) await this.markDestroyed();
      return this.reject(CLOSE_ROOM_GONE, "This room has ended.");
    }

    const clientId = (new URL(request.url).searchParams.get("cid") || "").slice(0, 64);
    const sockets = this.liveSockets();
    const previous = clientId ? sockets.filter(s => this.info(s)?.client === clientId) : [];
    if (sockets.length - previous.length >= MAX_PARTICIPANTS) {
      return this.reject(CLOSE_ROOM_FULL, "This room is full.");
    }

    // Rejoining cancels the all-left countdown and restarts the watchdog.
    await this.state.storage.delete("expiryAt");
    await this.state.storage.setAlarm(Date.now() + WATCHDOG_MS);

    // A reconnect replaces this page's old socket, so it is not counted twice.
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

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(sender: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string" || message.length > 20_000) return;
    if (this.info(sender)?.left) return;
    let packet: { type?: string; [key: string]: unknown };
    try {
      packet = JSON.parse(message);
    } catch {
      return;
    }
    if (!packet || typeof packet !== "object") return;

    if (packet.type === "message") {
      // The server relays opaque encrypted payloads and never stores them.
      if (typeof packet.iv !== "string" || typeof packet.ciphertext !== "string") return;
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

    if (packet.type === "destroy") {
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
    if (await this.state.storage.get<boolean>("destroyed")) return;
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

    if (this.liveSockets().length > 0) {
      await this.state.storage.delete("expiryAt");
      await this.state.storage.setAlarm(now + WATCHDOG_MS);
      return;
    }

    const expiryAt = await this.state.storage.get<number>("expiryAt");
    if (!expiryAt) {
      // Everyone vanished without a close event (for example, a redeploy).
      await this.startCountdown();
    } else if (now < expiryAt) {
      await this.state.storage.setAlarm(expiryAt);
    } else {
      await this.markDestroyed();
    }
  }

  // Only tiny lifecycle metadata is stored. No messages or encryption keys.
  private async markDestroyed(): Promise<void> {
    await this.state.storage.put("destroyed", true);
    await this.state.storage.delete("expiryAt");
    await this.state.storage.deleteAlarm();
  }

  private async startCountdown(): Promise<void> {
    const expiryAt = Date.now() + EMPTY_ROOM_TTL_MS;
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
    if (await this.state.storage.get<boolean>("destroyed")) return;
    // Someone may have joined while storage was being read.
    if (this.liveSockets().length === 0) await this.startCountdown();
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
