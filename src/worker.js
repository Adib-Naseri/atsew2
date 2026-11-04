// Perotocol v3: ONE fixed Durable Object; authenticated user routes ride in OPEN frames.
// Outgoing WebSockets cannot hibernate. This deliberately does NOT claim that
// batching or setWebSocketAutoResponse can eliminate duration billing.
// Drop-in defaults: no new environment variables are required.
// Existing environment overrides remain optional.
const DEFAULT_SECRET = "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49";
const DEFAULT_TUNNEL_URLS = Object.freeze([
  "https://sdk.live98.ir/__current/location",
]);
const DEFAULT_ORIGIN_URL = "https://yixwb08dtvavfgwsba60.pages.dev/vl/S06WIVpRgUD2e91Ejm39";

const OPEN = 1, DATA = 2, CLOSE = 3, PING = 4, PONG = 5, READY = 7;
const MAX_PAYLOAD = 2 * 1024 * 1024;
const MAX_OPEN_PAYLOAD = 32;
const MAX_PENDING_BYTES = 256 * 1024;
const MAX_STREAMS = 128;
const RECONNECT_MIN_MS = 5_000;
const RECONNECT_MAX_MS = 60_000;
const DIAL_TIMEOUT_MS = 10_000;

export function encodeFrame(type, id, payload = new Uint8Array(0)) {
  const bytes = new Uint8Array(9 + payload.byteLength);
  const view = new DataView(bytes.buffer);
  view.setUint8(0, type);
  view.setUint32(1, id);
  view.setUint32(5, payload.byteLength);
  bytes.set(payload, 9);
  return bytes;
}

export function decodeFrame(data) {
  let bytes;
  if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
  else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  else return null;
  if (bytes.byteLength < 9) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const length = view.getUint32(5);
  if (length > MAX_PAYLOAD || length !== bytes.byteLength - 9) return null;
  const type = bytes[0], id = view.getUint32(1);
  if (![OPEN, DATA, CLOSE, PING, PONG, READY].includes(type)) return null;
  if (type === OPEN) {
    if (length < 1 || length > MAX_OPEN_PAYLOAD) return null;
  } else if (type !== DATA && length !== 0) {
    return null;
  }
  if ((type === PING || type === PONG) ? id !== 0 : id === 0) return null;
  return { type, id, payload: bytes.subarray(9) };
}

function closeSocket(ws) {
  if (!ws) return;
  try { ws.close(1000, "relay closed"); } catch { /* already closed */ }
}

async function discard(response) {
  try { await response.body?.cancel(); } catch { /* no body */ }
}

function authorized(request, env) {
  const secret = env.TUNNEL_SECRET || DEFAULT_SECRET;
  const expected = `Bearer ${secret}`;
  const actual = request.headers.get("Authorization") || "";
  if (actual.length !== expected.length) return false;
  let difference = 0;
  for (let i = 0; i < expected.length; i++) difference |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return difference === 0;
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path !== "/health" && path !== "/start") return new Response("Not found", { status: 404 });
    if (!authorized(request, env)) return new Response("Unauthorized", { status: 401 });
    if (path === "/start" && request.method !== "POST") {
      return new Response("Use POST", { status: 405, headers: { Allow: "POST" } });
    }
    // Never derive an object name from a user, stream, request, or timestamp.
    const stub = env.TUNNEL.get(env.TUNNEL.idFromName("main"));
    return stub.fetch(`https://internal/${path === "/health" ? "health" : "keepalive"}`);
  },
  async scheduled(_event, env) {
    const stub = env.TUNNEL.get(env.TUNNEL.idFromName("main"));
    const response = await stub.fetch("https://internal/keepalive");
    if (!response.ok) console.warn("Tunnel keepalive returned", response.status);
    await discard(response);
  },
};

export class TunnelDO {
  constructor(state, env) {
    this.state = state;
    this.env = {
      TUNNEL_SECRET: env.TUNNEL_SECRET || DEFAULT_SECRET,
      ORIGIN_URL: env.ORIGIN_URL || DEFAULT_ORIGIN_URL,
    };
    // Keep the existing TUNNEL_URL override first, then try both known Arvan
    // domains. A single active DO socket is used; failover is sequential.
    this.tunnelURLs = [...new Set(
      [env.TUNNEL_URL, ...DEFAULT_TUNNEL_URLS]
        .filter(Boolean)
        .map(value => {
          try { return new URL(value).href; }
          catch { return value; }
        }),
    )];
    this.lastTunnelURL = null;
    this.ws = null;
    this.connecting = null;
    this.streams = new Map();
    this.reconnectDelay = RECONNECT_MIN_MS;
    this.reconnectScheduled = false;
    this.started = Date.now();
    this.stats = {
      tunnelMessagesIn: 0, tunnelMessagesOut: 0,
      originMessagesIn: 0, originMessagesOut: 0,
      opens: 0, closes: 0, unknownCloses: 0, malformed: 0,
      reconnects: 0, originDialFailures: 0,
    };
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/health") {
      return Response.json({
        version: 3,
        tunnel: this.ws?.readyState === 1 ? "connected" : "disconnected",
        streams: this.streams.size,
        pending: [...this.streams.values()].filter(s => !s.ws).length,
        instanceAgeSeconds: Math.floor((Date.now() - this.started) / 1000),
        ...this.stats,
        note: "Counters reset when this object restarts; these are not Cloudflare billing metrics.",
      }, { headers: { "Cache-Control": "no-store" } });
    }
    if (path !== "/keepalive") return new Response("Not found", { status: 404 });
    const ok = await this.ensureTunnel();
    return new Response(ok ? "connected" : "disconnected", { status: ok ? 200 : 503 });
  }

  async ensureTunnel() {
    if (this.ws?.readyState === 1) return true;
    if (this.connecting) return this.connecting;
    this.connecting = this.connect().finally(() => { this.connecting = null; });
    return this.connecting;
  }

  async connect() {
    try {
      if (!this.env.TUNNEL_SECRET || this.env.TUNNEL_SECRET.length < 32) {
        throw new Error("Tunnel secret must contain at least 32 characters");
      }
      const originURL = new URL(this.env.ORIGIN_URL);
      if (originURL.protocol !== "https:" || originURL.username || originURL.password || originURL.hash) {
        throw new Error("Origin must be an HTTPS URL without embedded credentials or fragments");
      }
      // Delete old alarms BEFORE dialing, not after attaching a new socket:
      // an immediate disconnect must not have its new reconnect alarm erased.
      await this.state.storage.deleteAlarm();
      this.reconnectScheduled = false;

      // Prefer the last working hostname after a reconnect. If the Arvan
      // container has switched domains, its failed handshake falls through to
      // the other URL without opening two tunnels at once.
      const candidates = this.lastTunnelURL
        ? [this.lastTunnelURL, ...this.tunnelURLs.filter(url => url !== this.lastTunnelURL)]
        : this.tunnelURLs;
      const failures = [];

      for (const candidate of candidates) {
        let tunnelURL;
        let ws;
        try {
          tunnelURL = new URL(candidate);
          if (tunnelURL.protocol !== "https:" || tunnelURL.username || tunnelURL.password || tunnelURL.hash) {
            throw new Error("Tunnel URL must be HTTPS without embedded credentials or fragments");
          }
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), DIAL_TIMEOUT_MS);
          let response;
          try {
            response = await fetch(tunnelURL, {
              headers: {
                Authorization: `Bearer ${this.env.TUNNEL_SECRET}`,
                Upgrade: "websocket",
                "X-Tunnel-Version": "3",
              },
              redirect: "manual", // never leak the secret via a redirect
              signal: controller.signal,
            });
          } finally {
            clearTimeout(timeout);
          }
          if (response.status !== 101 || !response.webSocket) {
            await discard(response);
            throw new Error(`Tunnel upgrade returned HTTP ${response.status}`);
          }
          ws = response.webSocket;
          this.ws = ws;
          ws.addEventListener("message", event => {
            if (this.ws !== ws) return;
            this.stats.tunnelMessagesIn++;
            const frame = decodeFrame(event.data);
            if (!frame) {
              this.stats.malformed++;
              this.dropTunnel(ws);
              return;
            }
            this.handleFrame(frame);
          });
          ws.addEventListener("close", () => this.dropTunnel(ws));
          ws.addEventListener("error", () => this.dropTunnel(ws));
          ws.accept();
          this.lastTunnelURL = tunnelURL.href;
          this.reconnectDelay = RECONNECT_MIN_MS;
          this.stats.reconnects++;
          return true;
        } catch (error) {
          failures.push(`${tunnelURL?.host || candidate}: ${error.message}`);
          if (ws && this.ws === ws) {
            this.ws = null;
            closeSocket(ws);
          }
        }
      }
      throw new Error(failures.join("; ") || "No tunnel URLs are configured");
    } catch (error) {
      console.warn("Tunnel connection failed:", error.message);
      this.scheduleReconnect();
      return false;
    }
  }

  scheduleReconnect() {
    if (this.reconnectScheduled) return;
    this.reconnectScheduled = true;
    const delay = this.reconnectDelay;
    this.reconnectDelay = Math.min(delay * 2, RECONNECT_MAX_MS);
    // Track the storage operation; don't leave an unhandled alarm rejection.
    this.state.waitUntil(this.state.storage.setAlarm(Date.now() + delay).catch(error => {
      this.reconnectScheduled = false;
      console.error("Could not schedule reconnect:", error.message);
    }));
  }

  async alarm() {
    this.reconnectScheduled = false;
    await this.ensureTunnel();
  }

  dropTunnel(ws) {
    // A late close/error from the OLD socket cannot destroy the new tunnel.
    if (this.ws !== ws) return;
    this.ws = null;
    closeSocket(ws);
    for (const id of [...this.streams.keys()]) this.closeStream(id, false);
    this.scheduleReconnect();
  }

  send(type, id, payload) {
    const ws = this.ws;
    if (!ws || ws.readyState !== 1) return false;
    try {
      // Best effort where the runtime exposes bufferedAmount. There is no
      // streaming backpressure API for Workers WebSockets.
      if ((ws.bufferedAmount || 0) > 4 * 1024 * 1024) throw new Error("slow tunnel");
      ws.send(encodeFrame(type, id, payload));
      this.stats.tunnelMessagesOut++;
      return true;
    } catch {
      this.dropTunnel(ws);
      return false;
    }
  }

  handleFrame({ type, id, payload }) {
    switch (type) {
      case OPEN:
        // The Go relay has already authenticated and decoded the user's path.
        // Carry the username in this existing OPEN frame, not a second message.
        this.openStream(id, payload);
        break;
      case DATA: {
        const stream = this.streams.get(id);
        if (!stream) return;
        if (!stream.ws) {
          if (stream.pendingBytes + payload.byteLength > MAX_PENDING_BYTES) {
            this.closeStream(id, true);
          } else {
            stream.pending.push(payload.slice());
            stream.pendingBytes += payload.byteLength;
          }
        } else {
          this.writeOrigin(id, stream, payload);
        }
        break;
      }
      case CLOSE:
        // Remote CLOSE is a notification, NOT a request requiring an echo.
        if (!this.streams.has(id)) this.stats.unknownCloses++;
        this.closeStream(id, false);
        break;
      case PING:
        this.send(PONG, 0);
        break;
      case PONG:
        break;
      default:
        this.stats.malformed++;
        this.dropTunnel(this.ws);
    }
  }

  openStream(id, usernameBytes) {
    if (this.streams.has(id)) return; // duplicate OPEN cannot replace a stream
    if (this.streams.size >= MAX_STREAMS || !this.ws) {
      this.send(CLOSE, id);
      return;
    }
    const username = String.fromCharCode(...usernameBytes);
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(username)) {
      this.send(CLOSE, id);
      return;
    }
    const stream = { username, ws: null, pending: [], pendingBytes: 0, controller: new AbortController() };
    const tunnel = this.ws;
    this.streams.set(id, stream);
    this.stats.opens++;
    this.state.waitUntil(this.dialOrigin(id, stream, tunnel));
  }

  async dialOrigin(id, stream, tunnel) {
    const timeout = setTimeout(() => stream.controller.abort(), DIAL_TIMEOUT_MS);
    let origin;
    try {
      const originURL = new URL(this.env.ORIGIN_URL);
      originURL.searchParams.set("u", stream.username);
      const response = await fetch(originURL, {
        headers: { Upgrade: "websocket" }, redirect: "manual", signal: stream.controller.signal,
      });
      if (response.status !== 101 || !response.webSocket) {
        await discard(response);
        throw new Error(`Origin upgrade returned HTTP ${response.status}`);
      }
      origin = response.webSocket;
      // A CLOSE or tunnel replacement during the dial must not resurrect it.
      if (this.streams.get(id) !== stream || this.ws !== tunnel || stream.controller.signal.aborted) {
        origin.accept();
        closeSocket(origin);
        if (this.streams.get(id) === stream) this.closeStream(id, true);
        return;
      }
      stream.ws = origin;
      origin.addEventListener("message", event => {
        if (this.streams.get(id) !== stream || this.ws !== tunnel) return;
        this.stats.originMessagesIn++;
        const data = event.data;
        if (!(data instanceof ArrayBuffer || ArrayBuffer.isView(data)) || data.byteLength > MAX_PAYLOAD) {
          this.closeStream(id, true);
          return;
        }
        const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        this.send(DATA, id, bytes);
      });
      const end = () => {
        if (this.streams.get(id) === stream) this.closeStream(id, true);
      };
      origin.addEventListener("close", end);
      origin.addEventListener("error", end);
      origin.accept();
      // Go does not read client payload until this acknowledgement arrives.
      if (!this.send(READY, id)) return;
      for (const bytes of stream.pending) {
        if (!this.writeOrigin(id, stream, bytes)) break;
      }
      stream.pending = [];
      stream.pendingBytes = 0;
    } catch {
      this.stats.originDialFailures++;
      if (this.streams.get(id) === stream) this.closeStream(id, true);
      if (origin && origin !== stream.ws) {
        try { origin.accept(); } catch { /* already accepted */ }
        closeSocket(origin);
      }
    } finally {
      clearTimeout(timeout);
    }
  }

  writeOrigin(id, stream, bytes) {
    if (this.streams.get(id) !== stream) return false;
    try {
      if ((stream.ws.bufferedAmount || 0) > 4 * 1024 * 1024) throw new Error("slow origin");
      stream.ws.send(bytes);
      this.stats.originMessagesOut++;
      return true;
    } catch {
      this.closeStream(id, true);
      return false;
    }
  }

  closeStream(id, notify) {
    const stream = this.streams.get(id);
    if (!stream) return; // idempotent: unknown IDs never cause CLOSE storms
    this.streams.delete(id); // remove BEFORE close() can fire another callback
    stream.controller.abort();
    stream.pending = [];
    stream.pendingBytes = 0;
    closeSocket(stream.ws);
    this.stats.closes++;
    if (notify) this.send(CLOSE, id);
  }
}
