(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const homeView = $("homeView");
  const roomView = $("roomView");
  const inviteInput = $("inviteInput");
  const messages = $("messages");
  const emptyState = $("emptyState");
  const messageInput = $("messageInput");
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const adjectives = ["Quiet", "Hidden", "Silver", "Distant", "Velvet", "Moss", "Hollow", "Soft"];
  const nouns = ["Signal", "Echo", "Comet", "Ghost", "Orbit", "Static", "Fern", "Moon"];
  const identity = `${adjectives[Math.floor(Math.random() * adjectives.length)]}${nouns[Math.floor(Math.random() * nouns.length)]}-${Math.floor(100 + Math.random() * 900)}`;
  $("identityName").textContent = identity;

  let socket = null;
  let roomId = null;
  let roomKey = null;
  let aesKey = null;
  let typingTimer = null;
  let typingSentAt = 0;
  let sentTyping = false;
  let sending = false;
  let entering = false;

  // Connection state. Close codes are mirrored in src/index.ts.
  const CLOSE_ROOM_GONE = 4410;
  const CLOSE_ROOM_FULL = 4429;
  const clientId = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
  const typingPeers = new Map();
  let reconnectTimer = null;
  let heartbeatTimer = null;
  let pongTimer = null;
  let attempts = 0;
  let inbox = Promise.resolve();
  let destroyTimer = null;

  function toast(message) {
    const el = $("toast");
    el.textContent = message;
    el.classList.add("show");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => el.classList.remove("show"), 2400);
  }

  function randomRoomId() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const bytes = crypto.getRandomValues(new Uint8Array(8));
    return Array.from(bytes, b => alphabet[b % alphabet.length]).join("");
  }

  function bytesToBase64(bytes) {
    let binary = "";
    bytes.forEach(b => binary += String.fromCharCode(b));
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64ToBytes(value) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
    return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
  }

  async function createKey() {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    roomKey = bytesToBase64(raw);
    aesKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  }

  async function importKey(encoded) {
    const raw = base64ToBytes(encoded);
    if (raw.length !== 32) throw new Error("Invalid invitation key.");
    roomKey = encoded;
    aesKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  }

  async function encryptMessage(plainText) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, encoder.encode(plainText));
    return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(encrypted)) };
  }

  async function decryptMessage(packet) {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(packet.iv) },
      aesKey,
      base64ToBytes(packet.ciphertext)
    );
    return decoder.decode(plain);
  }

  function parseInvite(value) {
    const input = value.trim();
    if (!input) throw new Error("Paste an invitation link or room code.");
    if (/^[A-Z0-9]{8}$/i.test(input)) {
      throw new Error("A room code alone isn't enough. Ask for the full invitation link.");
    }
    let url;
    try { url = new URL(input); } catch { throw new Error("That invitation link doesn't look valid."); }
    const id = url.searchParams.get("room");
    const fragment = new URLSearchParams(url.hash.slice(1));
    const key = fragment.get("key");
    if (!id || !/^[A-Z0-9]{8}$/i.test(id) || !key) throw new Error("This invite is missing its room code or key.");
    return { id: id.toUpperCase(), key };
  }

  function inviteUrl() {
    return `${location.origin}/?room=${roomId}#key=${encodeURIComponent(roomKey)}`;
  }

  async function enterRoom(id, key) {
    if (!crypto.subtle || !window.isSecureContext) {
      throw new Error("Secure browser encryption requires HTTPS.");
    }
    await importKey(key);
    roomId = id;
    $("roomCode").textContent = roomId;
    homeView.classList.add("hidden");
    roomView.classList.remove("hidden");
    resetMessages();
    $("participantCount").textContent = "—";
    attempts = 0;
    connect();
  }

  function resetMessages() {
    messages.innerHTML = "";
    messages.appendChild(emptyState);
    emptyState.classList.remove("hidden");
  }

  function setStatus(text) {
    $("connectionText").textContent = text;
  }

  function isOpen() {
    return socket !== null && socket.readyState === WebSocket.OPEN;
  }

  // Detach the current socket. Its late events are ignored because it is no longer `socket`.
  function dropSocket() {
    clearTimeout(reconnectTimer);
    clearTimeout(pongTimer);
    clearTimeout(typingTimer);
    clearInterval(heartbeatTimer);
    reconnectTimer = null;
    sentTyping = false;
    clearTyping();
    const old = socket;
    socket = null;
    if (old && old.readyState < WebSocket.CLOSING) old.close(1000);
  }

  function connect() {
    if (!roomId) return;
    dropSocket();
    if (navigator.onLine === false) {
      setStatus("Offline");
      $("participantCount").textContent = "—";
      return;
    }
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${scheme}//${location.host}/api/rooms/${roomId}/ws?cid=${clientId}`);
    socket = ws;
    setStatus(attempts ? "Reconnecting" : "Connecting");
    // Do not wait on a handshake that a dead network will never finish.
    pongTimer = setTimeout(() => { if (ws === socket) reconnect(); }, 10000);

    ws.addEventListener("message", (event) => {
      if (ws !== socket) return;
      clearTimeout(pongTimer);
      if (event.data === "pong") return;
      let packet;
      try { packet = JSON.parse(event.data); } catch { return; }
      // One at a time, so decryption cannot reorder messages.
      inbox = inbox.then(() => handlePacket(ws, packet)).catch(() => {});
    });

    ws.addEventListener("close", (event) => {
      if (ws !== socket) return;
      if (event.code === CLOSE_ROOM_GONE) return endRoom("This room has ended.");
      if (event.code === CLOSE_ROOM_FULL) return endRoom("This room is full.");
      reconnect();
    });

    ws.addEventListener("error", () => {
      if (ws === socket) setStatus("Connection issue");
    });
  }

  async function handlePacket(ws, packet) {
    if (ws !== socket) return;
    if (packet.type === "welcome") {
      attempts = 0;
      setStatus("Encrypted connection");
      $("participantCount").textContent = String(packet.count);
      clearInterval(heartbeatTimer);
      ping();
      heartbeatTimer = setInterval(ping, 20000);
    } else if (packet.type === "presence") {
      $("participantCount").textContent = String(packet.count);
    } else if (packet.type === "system") {
      addSystem(packet.text);
    } else if (packet.type === "message") {
      try {
        const text = await decryptMessage(packet);
        if (ws === socket) addMessage(text, false, "Anonymous");
      } catch {
        if (ws === socket) addSystem("A message could not be decrypted.");
      }
    } else if (packet.type === "typing") {
      setTyping(packet.peer, packet.active);
    } else if (packet.type === "destroyed") {
      endRoom("This room was destroyed.");
    }
  }

  function ping() {
    if (!isOpen()) return;
    const ws = socket;
    ws.send("ping");
    clearTimeout(pongTimer);
    pongTimer = setTimeout(() => { if (ws === socket) reconnect(); }, 10000);
  }

  function reconnect() {
    if (!roomId) return;
    dropSocket();
    setStatus("Disconnected");
    $("participantCount").textContent = "—";
    const delay = Math.min(15000, 800 * 2 ** attempts++) * (0.75 + Math.random() * 0.5);
    reconnectTimer = setTimeout(connect, delay);
  }

  // Called when the tab or network comes back: verify an open socket, or retry right away.
  function resume() {
    if (!roomId) return;
    if (isOpen()) return ping();
    if (socket && socket.readyState === WebSocket.CONNECTING) return;
    attempts = 0;
    connect();
  }

  function setTyping(peer, active) {
    clearTimeout(typingPeers.get(peer));
    if (active) typingPeers.set(peer, setTimeout(() => setTyping(peer, false), 4000));
    else typingPeers.delete(peer);
    $("typingLine").textContent = typingPeers.size === 0 ? "" : typingPeers.size === 1 ? "Someone is typing…" : "Several people are typing…";
  }

  function clearTyping() {
    typingPeers.forEach(clearTimeout);
    typingPeers.clear();
    $("typingLine").textContent = "";
  }

  function stopTyping() {
    clearTimeout(typingTimer);
    if (sentTyping && isOpen()) socket.send(JSON.stringify({ type: "typing", active: false }));
    sentTyping = false;
  }

  function endRoom(notice) {
    if (destroyTimer) notice = "Room destroyed.";
    showHome();
    toast(notice);
  }

  function addSystem(text) {
    if (emptyState.isConnected) emptyState.classList.add("hidden");
    const el = document.createElement("div");
    el.className = "system-message";
    el.textContent = text;
    messages.appendChild(el);
    messages.scrollTop = messages.scrollHeight;
  }

  function addMessage(text, mine, sender) {
    emptyState.classList.add("hidden");
    const wrap = document.createElement("div");
    wrap.className = `message${mine ? " mine" : ""}`;
    const meta = document.createElement("div");
    meta.className = "message-meta";
    const name = document.createElement("span");
    name.textContent = mine ? identity : sender;
    const time = document.createElement("span");
    time.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    meta.append(name, time);
    const bubble = document.createElement("div");
    bubble.className = "message-bubble";
    bubble.textContent = text;
    wrap.append(meta, bubble);
    messages.appendChild(wrap);
    messages.scrollTop = messages.scrollHeight;
  }

  function showHome() {
    dropSocket();
    clearTimeout(destroyTimer);
    destroyTimer = null;
    // Nothing from the room stays behind, including an unsent draft.
    resetMessages();
    messageInput.value = "";
    messageInput.style.height = "auto";
    messageInput.blur();
    roomId = null;
    roomKey = null;
    aesKey = null;
    roomView.classList.add("hidden");
    homeView.classList.remove("hidden");
    history.replaceState(null, "", "/");
  }

  $("createBtn").addEventListener("click", async () => {
    if (entering) return;
    entering = true;
    try {
      const id = randomRoomId();
      await createKey();
      const response = await fetch("/api/rooms", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ roomId: id })
      });
      if (!response.ok) throw new Error("Couldn't create the room. Try again.");
      history.replaceState(null, "", `/?room=${id}#key=${encodeURIComponent(roomKey)}`);
      await enterRoom(id, roomKey);
    } catch (error) {
      toast(error.message || "Something went wrong.");
    } finally {
      entering = false;
    }
  });

  $("joinBtn").addEventListener("click", async () => {
    try {
      const invite = parseInvite(inviteInput.value);
      history.replaceState(null, "", `/?room=${invite.id}#key=${encodeURIComponent(invite.key)}`);
      await enterRoom(invite.id, invite.key);
    } catch (error) {
      toast(error.message || "Couldn't join this room.");
    }
  });

  inviteInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing) $("joinBtn").click();
  });

  $("copyInviteBtn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(inviteUrl());
      toast("Invitation link copied.");
    } catch {
      toast("Clipboard unavailable. Copy the address bar link instead.");
    }
  });

  $("leaveBtn").addEventListener("click", showHome);
  $("destroyBtn").addEventListener("click", () => {
    if (!isOpen()) return toast("Not connected yet.");
    if (!confirm("Destroy this room for everyone? This cannot be undone.")) return;
    if (!isOpen()) return toast("Connection lost. The room was not destroyed.");
    // Wait for the server to confirm before reporting success.
    socket.send(JSON.stringify({ type: "destroy" }));
    clearTimeout(destroyTimer);
    destroyTimer = setTimeout(() => {
      destroyTimer = null;
      toast("Couldn't confirm the room was destroyed. Try again.");
    }, 6000);
  });

  $("messageForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const draft = messageInput.value;
    const text = draft.trim();
    if (!text || sending) return;
    if (!isOpen()) return toast("Waiting for the connection.");
    const room = roomId;
    sending = true;
    try {
      const packet = await encryptMessage(text);
      if (roomId !== room) return;
      // The connection may have changed while encrypting; keep the draft if so.
      if (!isOpen()) return toast("Waiting for the connection.");
      socket.send(JSON.stringify({ type: "message", ...packet }));
      addMessage(text, true, identity);
      if (messageInput.value === draft) {
        messageInput.value = "";
        messageInput.style.height = "auto";
      }
      stopTyping();
    } catch {
      toast("Message encryption failed. It was not sent.");
    } finally {
      sending = false;
    }
  });

  messageInput.addEventListener("input", () => {
    messageInput.style.height = "auto";
    messageInput.style.height = `${Math.min(messageInput.scrollHeight, 110)}px`;
    if (!messageInput.value) return stopTyping();
    // Refresh while typing continues, since receivers expire stale indicators.
    if (isOpen() && (!sentTyping || Date.now() - typingSentAt > 2000)) {
      socket.send(JSON.stringify({ type: "typing", active: true }));
      sentTyping = true;
      typingSentAt = Date.now();
    }
    clearTimeout(typingTimer);
    typingTimer = setTimeout(stopTyping, 1200);
  });

  messageInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      $("messageForm").requestSubmit();
    }
  });

  // Keep the on-screen keyboard open when the send button is tapped.
  document.querySelector(".send-button").addEventListener("pointerdown", (event) => event.preventDefault());

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopTyping();
    else resume();
  });
  window.addEventListener("online", () => { attempts = 0; connect(); });
  window.addEventListener("offline", () => {
    if (!roomId) return;
    dropSocket();
    setStatus("Offline");
    $("participantCount").textContent = "—";
  });
  // Close promptly on navigation; reconnect if the page is restored from the back/forward cache.
  window.addEventListener("pagehide", dropSocket);
  window.addEventListener("pageshow", (event) => { if (event.persisted) resume(); });

  // Fit the chat to the visible area while an on-screen keyboard is open.
  const viewport = window.visualViewport;
  const touch = window.matchMedia("(pointer: coarse)");
  let fullHeight = 0;
  let lastWidth = 0;
  function fitViewport() {
    if (!viewport) return;
    if (viewport.width * viewport.scale > lastWidth + 1 || viewport.width * viewport.scale < lastWidth - 1) {
      lastWidth = viewport.width * viewport.scale;
      fullHeight = 0;
    }
    fullHeight = Math.max(fullHeight, viewport.height * viewport.scale);
    const open = touch.matches && document.activeElement === messageInput &&
      viewport.scale < 1.05 && fullHeight - viewport.height > 150;
    const pinned = messages.scrollHeight - messages.scrollTop - messages.clientHeight < 60;
    document.documentElement.style.setProperty("--vvh", `${viewport.height}px`);
    document.documentElement.style.setProperty("--vvt", `${viewport.offsetTop}px`);
    document.body.classList.toggle("keyboard-open", open);
    if (pinned) messages.scrollTop = messages.scrollHeight;
  }
  viewport?.addEventListener("resize", fitViewport);
  viewport?.addEventListener("scroll", fitViewport);
  messageInput.addEventListener("focus", fitViewport);
  messageInput.addEventListener("blur", () => document.body.classList.remove("keyboard-open"));
  fitViewport();

  // Invitation fragments never leave the browser in an HTTP request.
  (async () => {
    const params = new URLSearchParams(location.search);
    const id = params.get("room");
    const fragment = new URLSearchParams(location.hash.slice(1));
    const key = fragment.get("key");
    if (id && key && /^[A-Z0-9]{8}$/i.test(id)) {
      try { await enterRoom(id.toUpperCase(), key); }
      catch (error) { toast(error.message || "Invalid invitation."); }
    }
  })();
})();
