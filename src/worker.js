// Protocol v2: one fixed Durable Object.  (Worker revision 4)
// - No warm pool (stale idle sockets caused failures)
// - Hedged origin dial: one 10 s budget, a 2nd parallel attempt after 3 s
// - Heartbeat + dead-tunnel detection, jittered reconnect with backoff
// - /health also accepts ?key=<secret> so it works from a browser

const DEFAULT_SECRET =
  "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49";

const DEFAULT_TUNNEL_URL = "https://sdk.live98.ir/__current/location";
const DEFAULT_ORIGIN_URL = "https://cgi.l73.ir/Telegram=@AmyraxVPN";

const OPEN = 1;
const DATA = 2;
const CLOSE = 3;
const PING = 4;
const PONG = 5;
const READY = 7;

// Limit protection (unchanged from your original)
const MAX_PAYLOAD = 2 * 1024 * 1024;
const FORWARD_CHUNK_BYTES = 32 * 1024;
const MAX_PENDING_BYTES = 256 * 1024;
const MAX_STREAMS = 128;
const RECONNECT_MAX_MS = 60000;

// Reconnect
const RECONNECT_MIN_MS = 1000;
const STABLE_MS = 30000; // backoff only resets after this much uptime
const TUNNEL_DIAL_TIMEOUT_MS = 10000;

// Origin dialing (same 10 s total budget as the original)
const ORIGIN_DIAL_TIMEOUT_MS = 10000;
const ORIGIN_HEDGE_MS = 3000; // start a 2nd attempt if the 1st is this slow
const ORIGIN_DIAL_ATTEMPTS = 2;

// Heartbeat (set HEARTBEAT_MS = 0 to disable)
const HEARTBEAT_MS = 25000;
const DEAD_AFTER_MS = 80000;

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

function closeUnaccepted(ws) {
  try {
    ws.accept();
  } catch {
    // Already accepted.
  }

  closeSocket(ws);
}

async function discard(response) {
  try {
    await response.body?.cancel();
  } catch {
    // Nothing to release.
  }
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return difference === 0;
}

// Header auth always works. ?key=<secret> is accepted only where allowed
// (/health), because a browser cannot send an Authorization header.
function authorized(request, url, env, allowQuery) {
  const secret = env.TUNNEL_SECRET || DEFAULT_SECRET;

  if (
    safeEqual(
      request.headers.get("Authorization") || "",
      `Bearer ${secret}`
    )
  ) {
    return true;
  }

  return allowQuery && safeEqual(url.searchParams.get("key") || "", secret);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path !== "/health" && path !== "/start") {
      return new Response("Not found", { status: 404 });
    }

    if (!authorized(request, url, env, path === "/health")) {
      return new Response(
        path === "/health"
          ? "Unauthorized. In a browser use /health?key=<your secret>"
          : "Unauthorized",
        { status: 401 }
      );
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

    this.ws = null;
    this.connecting = null;
    this.streams = new Map();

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
      originDialsFailedFinal: 0,
      hedgedDials: 0,
      deadTunnels: 0,
      lastTunnelDropReason: "",
    };
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;

    if (path === "/health") {
      return Response.json(
        {
          version: "2r4",
          tunnel: this.ws?.readyState === 1 ? "connected" : "disconnected",
          tunnelAgeSeconds: this.ws
            ? Math.floor((Date.now() - this.connectedAt) / 1000)
            : 0,
          streams: this.streams.size,
          pending: [...this.streams.values()].filter((s) => !s.ws).length,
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
          this.dropTunnel(ws, "malformed frame");
          return;
        }

        this.handleFrame(frame);
      });

      ws.addEventListener("close", () => this.dropTunnel(ws, "closed by peer"));
      ws.addEventListener("error", () => this.dropTunnel(ws, "socket error"));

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
        this.dropTunnel(ws, "connect error");
      } else {
        this.scheduleReconnect();
      }

      return false;
    }
  }

  scheduleReconnect() {
    if (this.reconnectScheduled) return;

    this.reconnectScheduled = true;

    // Jitter avoids synchronized retries; the cap protects the limits.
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

      if (Date.now() - this.lastRx > DEAD_AFTER_MS) {
        this.stats.deadTunnels++;
        this.dropTunnel(ws, "heartbeat timeout");
        return;
      }

      this.send(PING, 0);
    }, HEARTBEAT_MS);
  }

  stopHeartbeat() {
    if (this.heartbeat !== null) {
      clearInterval(this.heartbeat);
      this.heartbeat = null;
    }
  }

  dropTunnel(ws, reason = "unknown") {
    // Ignore late events from a replaced tunnel.
    if (this.ws !== ws) return;

    this.stats.lastTunnelDropReason = `${reason} @ ${new Date().toISOString()}`;

    this.ws = null;
    this.stopHeartbeat();
    closeSocket(ws);

    for (const id of [...this.streams.keys()]) {
      this.closeStream(id, false);
    }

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
      this.dropTunnel(ws, "send failed");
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

        if (!stream.ws) {
          if (stream.pendingBytes + payload.byteLength > MAX_PENDING_BYTES) {
            this.closeStream(id, true);
          } else {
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
        this.dropTunnel(this.ws, "unexpected frame");
    }
  }

  // ---------------------------------------------------------------- origin

  // Resolves with an un-accepted origin WebSocket, or null.
  // One 10 s budget. If the first attempt is slow (3 s), a second one runs in
  // parallel and the first to connect wins; if it fails fast, the second
  // starts immediately. The loser is cancelled or closed.
  dialOrigin(stream) {
    return new Promise((resolve) => {
      const attempts = [];
      let done = false;
      let started = 0;
      let failed = 0;
      let hedgeTimer = null;
      let overallTimer = null;

      const settle = (ws) => {
        if (done) return false;
        done = true;

        clearTimeout(hedgeTimer);
        clearTimeout(overallTimer);

        // Only cancel attempts still dialing (never touch the winner).
        for (const attempt of attempts) {
          if (!attempt.finished) attempt.controller.abort();
        }

        if (!ws) this.stats.originDialsFailedFinal++;

        resolve(ws);
        return true;
      };

      const launch = () => {
        if (done || started >= ORIGIN_DIAL_ATTEMPTS) return;

        started++;
        if (started > 1) this.stats.hedgedDials++;

        const attempt = { controller: new AbortController(), finished: false };
        attempts.push(attempt);

        fetch(this.env.ORIGIN_URL, {
          headers: { Upgrade: "websocket" },
          redirect: "manual",
          signal: attempt.controller.signal,
        })
          .then(async (response) => {
            attempt.finished = true;

            if (response.status !== 101 || !response.webSocket) {
              await discard(response);
              throw new Error(`Origin upgrade returned HTTP ${response.status}`);
            }

            return response.webSocket;
          })
          .then((ws) => {
            // Lost the race (or the stream was cancelled): don't leak it.
            if (!settle(ws)) closeUnaccepted(ws);
          })
          .catch(() => {
            attempt.finished = true;

            if (done) return;

            failed++;
            this.stats.originDialFailures++;

            if (started < ORIGIN_DIAL_ATTEMPTS) {
              launch(); // 1st failed fast: retry right away
            } else if (failed >= started) {
              settle(null);
            }
          });
      };

      stream.abortDial = () => settle(null);

      hedgeTimer = setTimeout(launch, ORIGIN_HEDGE_MS);
      overallTimer = setTimeout(() => settle(null), ORIGIN_DIAL_TIMEOUT_MS);

      launch();
    });
  }

  openStream(id) {
    if (this.streams.has(id)) return;

    if (this.streams.size >= MAX_STREAMS || !this.ws) {
      this.send(CLOSE, id);
      return;
    }

    const stream = {
      ws: null,
      pending: [],
      pendingBytes: 0,
      abortDial: null,
    };

    const tunnel = this.ws;

    this.streams.set(id, stream);
    this.stats.opens++;

    this.state.waitUntil(this.bindOrigin(id, stream, tunnel));
  }

  async bindOrigin(id, stream, tunnel) {
    const origin = await this.dialOrigin(stream);

    stream.abortDial = null;

    // Stream cancelled (or tunnel replaced) while we were dialing.
    if (this.streams.get(id) !== stream || this.ws !== tunnel) {
      if (origin) closeUnaccepted(origin);

      if (this.streams.get(id) === stream) {
        this.closeStream(id, true);
      }

      return;
    }

    if (!origin) {
      this.closeStream(id, true);
      return;
    }

    stream.ws = origin;

    origin.addEventListener("message", (event) => {
      if (this.streams.get(id) !== stream || this.ws !== tunnel) return;

      this.stats.originMessagesIn++;

      const data = event.data;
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

      // Split large origin messages into small protocol frames. This keeps a
      // single download from monopolizing the shared tunnel writer and makes
      // scheduling between concurrent streams more responsive.
      for (let offset = 0; offset < bytes.byteLength; offset += FORWARD_CHUNK_BYTES) {
        if (this.streams.get(id) !== stream || this.ws !== tunnel) return;
        const end = Math.min(offset + FORWARD_CHUNK_BYTES, bytes.byteLength);
        if (!this.send(DATA, id, bytes.subarray(offset, end))) return;
      }
    });

    const end = () => {
      if (this.streams.get(id) === stream) {
        this.closeStream(id, true);
      }
    };

    origin.addEventListener("close", end);
    origin.addEventListener("error", end);

    origin.accept();

    // Go waits for this before reading the client's payload.
    if (!this.send(READY, id)) return;

    for (const bytes of stream.pending) {
      if (!this.writeOrigin(id, stream, bytes)) break;
    }

    stream.pending = [];
    stream.pendingBytes = 0;
  }

  writeOrigin(id, stream, bytes) {
    if (this.streams.get(id) !== stream || !stream.ws) {
      return false;
    }

    try {
      if ((stream.ws.bufferedAmount || 0) > 4 * 1024 * 1024) {
        throw new Error("slow origin");
      }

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

    // Idempotent: nonexistent streams produce no response.
    if (!stream) return;

    // Delete before close callbacks can run.
    this.streams.delete(id);

    stream.pending = [];
    stream.pendingBytes = 0;

    if (stream.abortDial) stream.abortDial();

    closeSocket(stream.ws);
    this.stats.closes++;

    if (notify) {
      this.send(CLOSE, id);
    }
  }
          }
