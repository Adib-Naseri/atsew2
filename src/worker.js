// Protocol v2: one fixed Durable Object (optimized).
// - Warm pool of pre-dialed origin sockets (demand-driven, no idle churn)
// - Fast jittered reconnect with stability-gated backoff
// - Heartbeat + dead-tunnel detection
// - Origin dial retry

const DEFAULT_SECRET =
  "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49";

const DEFAULT_TUNNEL_URL =
  "https://sdk.live98.ir/__current/location";

const DEFAULT_ORIGIN_URL =
  "https://cgi.l73.ir/Telegram=@AmyraxVPN";

const OPEN = 1;
const DATA = 2;
const CLOSE = 3;
const PING = 4;
const PONG = 5;
const READY = 7;

// Limit protection (unchanged)
const MAX_PAYLOAD = 2 * 1024 * 1024;
const MAX_PENDING_BYTES = 256 * 1024;
const MAX_STREAMS = 128;
const RECONNECT_MAX_MS = 60000;

// Reconnect
const RECONNECT_MIN_MS = 1000;
const STABLE_MS = 30000; // backoff only resets after this much uptime
const TUNNEL_DIAL_TIMEOUT_MS = 10000;

// Origin dialing
const ORIGIN_DIAL_TIMEOUT_MS = 5000;
const ORIGIN_DIAL_ATTEMPTS = 2;

// Heartbeat (set HEARTBEAT_MS = 0 to disable)
const HEARTBEAT_MS = 25000;
const DEAD_AFTER_MS = 80000;

// Warm pool (override with env ORIGIN_POOL; 0 disables)
const POOL_SIZE_DEFAULT = 3;
const POOL_MAX_AGE_MS = 20000;
const POOL_DEMAND_WINDOW_MS = 30000;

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

  if (data instanceof ArrayBuffer) {
    bytes = new Uint8Array(data);
  } else if (ArrayBuffer.isView(data)) {
    bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  } else {
    return null;
  }

  if (bytes.byteLength < 9) return null;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const length = view.getUint32(5);

  if (length > MAX_PAYLOAD || length !== bytes.byteLength - 9) {
    return null;
  }

  const type = bytes[0];
  const id = view.getUint32(1);

  switch (type) {
    case DATA:
      if (id === 0) return null;
      break;
    case OPEN:
    case CLOSE:
    case READY:
      if (length !== 0 || id === 0) return null;
      break;
    case PING:
    case PONG:
      if (length !== 0 || id !== 0) return null;
      break;
    default:
      return null;
  }

  return { type, id, payload: bytes.subarray(9) };
}

function closeSocket(ws) {
  if (!ws) return;

  try {
    ws.close(1000, "relay closed");
  } catch {
    // Already closed.
  }
}

function closeConn(conn) {
  if (!conn) return;
  conn.dead = true;
  conn.onMessage = null;
  conn.onEnd = null;
  closeSocket(conn.ws);
}

async function discard(response) {
  try {
    await response.body?.cancel();
  } catch {
    // Nothing to release.
  }
}

function authorized(request, env) {
  const secret = env.TUNNEL_SECRET || DEFAULT_SECRET;
  const expected = `Bearer ${secret}`;
  const actual = request.headers.get("Authorization") || "";

  if (actual.length !== expected.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < expected.length; i++) {
    difference |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  }

  return difference === 0;
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;

    if (path !== "/health" && path !== "/start") {
      return new Response("Not found", { status: 404 });
    }

    if (!authorized(request, env)) {
      return new Response("Unauthorized", { status: 401 });
    }

    if (path === "/start" && request.method !== "POST") {
      return new Response("Use POST", {
        status: 405,
        headers: { Allow: "POST" },
      });
    }

    const stub = env.TUNNEL.get(env.TUNNEL.idFromName("main"));

    return stub.fetch(
      `https://internal/${path === "/health" ? "health" : "keepalive"}`
    );
  },

  async scheduled(_event, env) {
    const stub = env.TUNNEL.get(env.TUNNEL.idFromName("main"));

    const response = await stub.fetch("https://internal/keepalive");

    if (!response.ok) {
      console.warn("Tunnel keepalive returned", response.status);
    }

    await discard(response);
  },
};

export class TunnelDO {
  constructor(state, env) {
    this.state = state;

    this.env = {
      TUNNEL_SECRET: env.TUNNEL_SECRET || DEFAULT_SECRET,
      TUNNEL_URL: env.TUNNEL_URL || DEFAULT_TUNNEL_URL,
      ORIGIN_URL: env.ORIGIN_URL || DEFAULT_ORIGIN_URL,
    };

    const configuredPool = Number.parseInt(env.ORIGIN_POOL, 10);
    this.poolSize =
      Number.isInteger(configuredPool) &&
      configuredPool >= 0 &&
      configuredPool <= 8
        ? configuredPool
        : POOL_SIZE_DEFAULT;

    this.ws = null;
    this.connecting = null;
    this.streams = new Map();

    this.pool = [];
    this.warming = 0;
    this.lastDemand = 0;

    this.reconnectDelay = RECONNECT_MIN_MS;
    this.reconnectScheduled = false;
    this.connectedAt = 0;
    this.lastRx = 0;
    this.heartbeat = null;
    this.started = Date.now();

    this.stats = {
      tunnelMessagesIn: 0,
      tunnelMessagesOut: 0,
      originMessagesIn: 0,
      originMessagesOut: 0,
      opens: 0,
      closes: 0,
      unknownCloses: 0,
      malformed: 0,
      reconnects: 0,
      originDialFailures: 0,
      poolHits: 0,
      poolMisses: 0,
      poolDialFailures: 0,
      deadTunnels: 0,
    };
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;

    if (path === "/health") {
      return Response.json(
        {
          version: 2,
          tunnel: this.ws?.readyState === 1 ? "connected" : "disconnected",
          streams: this.streams.size,
          pending: [...this.streams.values()].filter((s) => !s.conn).length,
          pool: this.pool.length,
          instanceAgeSeconds: Math.floor((Date.now() - this.started) / 1000),
          ...this.stats,
          note:
            "Counters reset when this object restarts; these are not Cloudflare billing metrics.",
        },
        { headers: { "Cache-Control": "no-store" } }
      );
    }

    if (path !== "/keepalive") {
      return new Response("Not found", { status: 404 });
    }

    const ok = await this.ensureTunnel();

    return new Response(ok ? "connected" : "disconnected", {
      status: ok ? 200 : 503,
    });
  }

  // ---------------------------------------------------------------- tunnel

  async ensureTunnel() {
    if (this.ws?.readyState === 1) return true;
    if (this.connecting) return this.connecting;

    this.connecting = this.connect().finally(() => {
      this.connecting = null;
    });

    return this.connecting;
  }

  async connect() {
    let ws;

    try {
      if (!this.env.TUNNEL_SECRET || this.env.TUNNEL_SECRET.length < 32) {
        throw new Error("Tunnel secret must contain at least 32 characters");
      }

      const tunnelURL = new URL(this.env.TUNNEL_URL);
      const originURL = new URL(this.env.ORIGIN_URL);

      if (
        [tunnelURL, originURL].some(
          (url) =>
            url.protocol !== "https:" ||
            url.username ||
            url.password ||
            url.hash
        )
      ) {
        throw new Error(
          "Tunnel and origin must be HTTPS URLs without embedded credentials or fragments"
        );
      }

      const controller = new AbortController();
      const timeout = setTimeout(
        () => controller.abort(),
        TUNNEL_DIAL_TIMEOUT_MS
      );

      let response;

      try {
        response = await fetch(tunnelURL, {
          headers: {
            Authorization: `Bearer ${this.env.TUNNEL_SECRET}`,
            Upgrade: "websocket",
            "X-Tunnel-Version": "2",
          },
          redirect: "manual",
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
      this.connectedAt = Date.now();
      this.lastRx = this.connectedAt;

      ws.addEventListener("message", (event) => {
        if (this.ws !== ws) return;

        this.lastRx = Date.now();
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

      this.startHeartbeat(ws);
      this.stats.reconnects++;

      // A pending reconnect alarm is no longer needed.
      if (this.reconnectScheduled) {
        this.reconnectScheduled = false;
        this.state.waitUntil(
          this.state.storage.deleteAlarm().catch(() => {})
        );
      }

      return true;
    } catch (error) {
      console.warn("Tunnel connection failed:", error.message);

      if (ws && this.ws === ws) {
        this.dropTunnel(ws);
      } else {
        this.scheduleReconnect();
      }

      return false;
    }
  }

  scheduleReconnect() {
    if (this.reconnectScheduled) return;

    this.reconnectScheduled = true;

    // Jitter avoids synchronized retries; backoff cap protects limits.
    const base = this.reconnectDelay;
    const delay = Math.round(base * (0.75 + Math.random() * 0.5));

    this.reconnectDelay = Math.min(base * 2, RECONNECT_MAX_MS);

    this.state.waitUntil(
      this.state.storage.setAlarm(Date.now() + delay).catch((error) => {
        this.reconnectScheduled = false;
        console.error("Could not schedule reconnect:", error.message);
      })
    );
  }

  async alarm() {
    this.reconnectScheduled = false;
    await this.ensureTunnel();
  }

  startHeartbeat(ws) {
    this.stopHeartbeat();

    if (!HEARTBEAT_MS) return;

    this.heartbeat = setInterval(() => {
      if (this.ws !== ws) {
        this.stopHeartbeat();
        return;
      }

      const now = Date.now();

      if (now - this.lastRx > DEAD_AFTER_MS) {
        this.stats.deadTunnels++;
        this.dropTunnel(ws);
        return;
      }

      this.send(PING, 0);
      this.prunePool();
      this.refillPool();
    }, HEARTBEAT_MS);
  }

  stopHeartbeat() {
    if (this.heartbeat !== null) {
      clearInterval(this.heartbeat);
      this.heartbeat = null;
    }
  }

  dropTunnel(ws) {
    // Ignore late events from a replaced tunnel.
    if (this.ws !== ws) return;

    this.ws = null;
    this.stopHeartbeat();
    closeSocket(ws);

    for (const id of [...this.streams.keys()]) {
      this.closeStream(id, false);
    }

    this.closePool();

    // Only reset the backoff if the tunnel was actually stable.
    if (Date.now() - this.connectedAt >= STABLE_MS) {
      this.reconnectDelay = RECONNECT_MIN_MS;
    }

    this.scheduleReconnect();
  }

  send(type, id, payload) {
    const ws = this.ws;

    if (!ws || ws.readyState !== 1) return false;

    try {
      if ((ws.bufferedAmount || 0) > 4 * 1024 * 1024) {
        throw new Error("slow tunnel");
      }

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
        this.openStream(id);
        break;

      case DATA: {
        const stream = this.streams.get(id);
        if (!stream) return;

        if (!stream.conn) {
          if (stream.pendingBytes + payload.byteLength > MAX_PENDING_BYTES) {
            this.closeStream(id, true);
          } else {
            // The message buffer is not reused, so no copy is needed.
            stream.pending.push(payload);
            stream.pendingBytes += payload.byteLength;
          }
        } else {
          this.writeOrigin(id, stream, payload);
        }

        break;
      }

      case CLOSE:
        if (!this.streams.has(id)) {
          this.stats.unknownCloses++;
        }

        // Never echo a remote CLOSE.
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

  // ---------------------------------------------------------------- origin

  // Dials one origin WebSocket and returns an accepted connection wrapper.
  async dialOrigin() {
    const controller = new AbortController();
    const timeout = setTimeout(
      () => controller.abort(),
      ORIGIN_DIAL_TIMEOUT_MS
    );

    try {
      const response = await fetch(this.env.ORIGIN_URL, {
        headers: { Upgrade: "websocket" },
        redirect: "manual",
        signal: controller.signal,
      });

      if (response.status !== 101 || !response.webSocket) {
        await discard(response);
        throw new Error(`Origin upgrade returned HTTP ${response.status}`);
      }

      const ws = response.webSocket;

      const conn = {
        ws,
        born: Date.now(),
        dead: false,
        onMessage: null,
        onEnd: null,
      };

      ws.addEventListener("message", (event) => {
        if (conn.onMessage) {
          conn.onMessage(event.data);
        } else {
          // Unsolicited data on an idle socket: don't trust it.
          closeConn(conn);
        }
      });

      const end = () => {
        conn.dead = true;
        const cb = conn.onEnd;
        conn.onEnd = null;
        conn.onMessage = null;
        if (cb) cb();
      };

      ws.addEventListener("close", end);
      ws.addEventListener("error", end);

      ws.accept();

      return conn;
    } finally {
      clearTimeout(timeout);
    }
  }

  isFresh(conn, now = Date.now()) {
    return (
      !conn.dead &&
      conn.ws.readyState === 1 &&
      now - conn.born < POOL_MAX_AGE_MS
    );
  }

  takeWarm() {
    const now = Date.now();

    while (this.pool.length) {
      const conn = this.pool.shift();

      if (this.isFresh(conn, now)) return conn;

      closeConn(conn);
    }

    return null;
  }

  prunePool() {
    const now = Date.now();

    this.pool = this.pool.filter((conn) => {
      if (this.isFresh(conn, now)) return true;
      closeConn(conn);
      return false;
    });
  }

  closePool() {
    for (const conn of this.pool) closeConn(conn);
    this.pool = [];
  }

  // Demand-driven: only refills shortly after real traffic, so an idle
  // tunnel makes no extra subrequests.
  refillPool() {
    if (!this.poolSize || !this.ws) return;
    if (Date.now() - this.lastDemand > POOL_DEMAND_WINDOW_MS) return;

    const want = this.poolSize - this.pool.length - this.warming;

    for (let i = 0; i < want; i++) {
      this.warming++;

      this.state.waitUntil(
        this.dialOrigin().then(
          (conn) => {
            this.warming--;

            if (this.ws && this.pool.length < this.poolSize) {
              this.pool.push(conn);
            } else {
              closeConn(conn);
            }
          },
          () => {
            this.warming--;
            this.stats.poolDialFailures++;
          }
        )
      );
    }
  }

  async acquireConn() {
    const warm = this.takeWarm();

    if (warm) {
      this.stats.poolHits++;
      return warm;
    }

    this.stats.poolMisses++;

    for (let attempt = 0; attempt < ORIGIN_DIAL_ATTEMPTS; attempt++) {
      try {
        return await this.dialOrigin();
      } catch {
        this.stats.originDialFailures++;
      }
    }

    return null;
  }

  openStream(id) {
    if (this.streams.has(id)) return;

    if (this.streams.size >= MAX_STREAMS || !this.ws) {
      this.send(CLOSE, id);
      return;
    }

    const stream = {
      conn: null,
      pending: [],
      pendingBytes: 0,
    };

    const tunnel = this.ws;

    this.streams.set(id, stream);
    this.stats.opens++;
    this.lastDemand = Date.now();

    this.state.waitUntil(this.bindOrigin(id, stream, tunnel));
  }

  async bindOrigin(id, stream, tunnel) {
    const conn = await this.acquireConn();

    // Stream cancelled (or tunnel replaced) while we were dialing.
    if (this.streams.get(id) !== stream || this.ws !== tunnel) {
      if (conn) {
        if (this.ws === tunnel && this.isFresh(conn) &&
            this.pool.length < this.poolSize) {
          this.pool.push(conn); // still unused, keep it warm
        } else {
          closeConn(conn);
        }
      }

      if (this.streams.get(id) === stream) {
        this.closeStream(id, true);
      }

      return;
    }

    if (!conn) {
      this.closeStream(id, true);
      this.refillPool();
      return;
    }

    stream.conn = conn;

    conn.onMessage = (data) => {
      if (this.streams.get(id) !== stream || this.ws !== tunnel) return;

      this.stats.originMessagesIn++;

      let bytes;

      if (data instanceof ArrayBuffer) {
        bytes = new Uint8Array(data);
      } else if (ArrayBuffer.isView(data)) {
        bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      } else {
        this.closeStream(id, true);
        return;
      }

      if (bytes.byteLength > MAX_PAYLOAD) {
        this.closeStream(id, true);
        return;
      }

      this.send(DATA, id, bytes);
    };

    conn.onEnd = () => {
      if (this.streams.get(id) === stream) {
        this.closeStream(id, true);
      }
    };

    // Replace the socket we just consumed (no-op when idle / pool disabled).
    this.refillPool();

    // The socket may have died between pool checkout and now.
    if (conn.dead || conn.ws.readyState !== 1) {
      this.closeStream(id, true);
      return;
    }

    // Go waits for this before reading the client's payload.
    if (!this.send(READY, id)) return;

    for (const bytes of stream.pending) {
      if (!this.writeOrigin(id, stream, bytes)) break;
    }

    stream.pending = [];
    stream.pendingBytes = 0;
  }

  writeOrigin(id, stream, bytes) {
    if (this.streams.get(id) !== stream || !stream.conn) {
      return false;
    }

    try {
      const ws = stream.conn.ws;

      if ((ws.bufferedAmount || 0) > 4 * 1024 * 1024) {
        throw new Error("slow origin");
      }

      ws.send(bytes);
      this.stats.originMessagesOut++;

      return true;
    } catch {
      this.closeStream(id, true);
      return false;
    }
  }

  closeStream(id, notify) {
    const stream = this.streams.get(id);

    // Idempotent: nonexistent streams produce no response.
    if (!stream) return;

    // Delete before close callbacks can run.
    this.streams.delete(id);

    stream.pending = [];
    stream.pendingBytes = 0;

    closeConn(stream.conn);
    this.stats.closes++;

    if (notify) {
      this.send(CLOSE, id);
    }
  }
                                 }
