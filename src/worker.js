// Protocol v2: one fixed Durable Object.
// Outgoing WebSockets still incur DO duration billing.
// This version fixes the CLOSE loop and stream lifecycle bugs.

const DEFAULT_SECRET =
  "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49";

const DEFAULT_TUNNEL_URL =
  "https://sdk.live98.ir/__current/location";

const DEFAULT_ORIGIN_URL =
  "https://genius-resident-resolved-alive.trycloudflare.com/ws-632272ec78fbc7d5";

const OPEN = 1;
const DATA = 2;
const CLOSE = 3;
const PING = 4;
const PONG = 5;
const READY = 7;

const MAX_PAYLOAD = 2 * 1024 * 1024;
const MAX_PENDING_BYTES = 256 * 1024;
const MAX_STREAMS = 128;
const RECONNECT_MIN_MS = 5000;
const RECONNECT_MAX_MS = 60000;
const DIAL_TIMEOUT_MS = 10000;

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
    bytes = new Uint8Array(
      data.buffer,
      data.byteOffset,
      data.byteLength
    );
  } else {
    return null;
  }

  if (bytes.byteLength < 9) return null;

  const view = new DataView(
    bytes.buffer,
    bytes.byteOffset,
    bytes.byteLength
  );

  const length = view.getUint32(5);

  if (length > MAX_PAYLOAD || length !== bytes.byteLength - 9) {
    return null;
  }

  const type = bytes[0];
  const id = view.getUint32(1);

  if (![OPEN, DATA, CLOSE, PING, PONG, READY].includes(type)) {
    return null;
  }

  if (type !== DATA && length !== 0) {
    return null;
  }

  if (type === PING || type === PONG) {
    if (id !== 0) return null;
  } else {
    if (id === 0) return null;
  }

  return {
    type,
    id,
    payload: bytes.subarray(9),
  };
}

function closeSocket(ws) {
  if (!ws) return;

  try {
    ws.close(1000, "relay closed");
  } catch {
    // Already closed.
  }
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

    const stub = env.TUNNEL.get(
      env.TUNNEL.idFromName("main")
    );

    return stub.fetch(
      `https://internal/${path === "/health" ? "health" : "keepalive"}`
    );
  },

  async scheduled(_event, env) {
    const stub = env.TUNNEL.get(
      env.TUNNEL.idFromName("main")
    );

    const response = await stub.fetch(
      "https://internal/keepalive"
    );

    if (!response.ok) {
      console.warn("Tunnel keepalive returned", response.status);
    }

    await discard(response);
  },
};

export class TunnelDO {
  constructor(state, env) {
    this.state = state;

    // Built-in defaults: no new variables are required.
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
    };
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;

    if (path === "/health") {
      return Response.json(
        {
          version: 2,
          tunnel:
            this.ws?.readyState === 1
              ? "connected"
              : "disconnected",
          streams: this.streams.size,
          pending: [...this.streams.values()].filter(
            (stream) => !stream.ws
          ).length,
          instanceAgeSeconds: Math.floor(
            (Date.now() - this.started) / 1000
          ),
          ...this.stats,
          note:
            "Counters reset when this object restarts; these are not Cloudflare billing metrics.",
        },
        {
          headers: {
            "Cache-Control": "no-store",
          },
        }
      );
    }

    if (path !== "/keepalive") {
      return new Response("Not found", { status: 404 });
    }

    const ok = await this.ensureTunnel();

    return new Response(
      ok ? "connected" : "disconnected",
      { status: ok ? 200 : 503 }
    );
  }

  async ensureTunnel() {
    if (this.ws?.readyState === 1) {
      return true;
    }

    if (this.connecting) {
      return this.connecting;
    }

    this.connecting = this.connect().finally(() => {
      this.connecting = null;
    });

    return this.connecting;
  }

  async connect() {
    let ws;

    try {
      if (
        !this.env.TUNNEL_SECRET ||
        this.env.TUNNEL_SECRET.length < 32
      ) {
        throw new Error(
          "Tunnel secret must contain at least 32 characters"
        );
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

      // Remove old alarms before connecting, not after.
      await this.state.storage.deleteAlarm();
      this.reconnectScheduled = false;

      const controller = new AbortController();

      const timeout = setTimeout(
        () => controller.abort(),
        DIAL_TIMEOUT_MS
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

        throw new Error(
          `Tunnel upgrade returned HTTP ${response.status}`
        );
      }

      ws = response.webSocket;
      this.ws = ws;

      ws.addEventListener("message", (event) => {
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

      ws.addEventListener("close", () => {
        this.dropTunnel(ws);
      });

      ws.addEventListener("error", () => {
        this.dropTunnel(ws);
      });

      ws.accept();

      this.reconnectDelay = RECONNECT_MIN_MS;
      this.stats.reconnects++;

      return true;
    } catch (error) {
      console.warn(
        "Tunnel connection failed:",
        error.message
      );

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

    const delay = this.reconnectDelay;

    this.reconnectDelay = Math.min(
      delay * 2,
      RECONNECT_MAX_MS
    );

    this.state.waitUntil(
      this.state.storage
        .setAlarm(Date.now() + delay)
        .catch((error) => {
          this.reconnectScheduled = false;

          console.error(
            "Could not schedule reconnect:",
            error.message
          );
        })
    );
  }

  async alarm() {
    this.reconnectScheduled = false;
    await this.ensureTunnel();
  }

  dropTunnel(ws) {
    // Ignore late events from a replaced tunnel.
    if (this.ws !== ws) return;

    this.ws = null;
    closeSocket(ws);

    for (const id of [...this.streams.keys()]) {
      this.closeStream(id, false);
    }

    this.scheduleReconnect();
  }

  send(type, id, payload) {
    const ws = this.ws;

    if (!ws || ws.readyState !== 1) {
      return false;
    }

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

        if (!stream.ws) {
          if (
            stream.pendingBytes + payload.byteLength >
            MAX_PENDING_BYTES
          ) {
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

  openStream(id) {
    if (this.streams.has(id)) return;

    if (
      this.streams.size >= MAX_STREAMS ||
      !this.ws
    ) {
      this.send(CLOSE, id);
      return;
    }

    const stream = {
      ws: null,
      pending: [],
      pendingBytes: 0,
      controller: new AbortController(),
    };

    const tunnel = this.ws;

    this.streams.set(id, stream);
    this.stats.opens++;

    this.state.waitUntil(
      this.dialOrigin(id, stream, tunnel)
    );
  }

  async dialOrigin(id, stream, tunnel) {
    const timeout = setTimeout(
      () => stream.controller.abort(),
      DIAL_TIMEOUT_MS
    );

    let origin;

    try {
      const response = await fetch(this.env.ORIGIN_URL, {
        headers: {
          Upgrade: "websocket",
        },
        redirect: "manual",
        signal: stream.controller.signal,
      });

      if (response.status !== 101 || !response.webSocket) {
        await discard(response);

        throw new Error(
          `Origin upgrade returned HTTP ${response.status}`
        );
      }

      origin = response.webSocket;

      // Do not resurrect a stream cancelled during the dial.
      if (
        this.streams.get(id) !== stream ||
        this.ws !== tunnel ||
        stream.controller.signal.aborted
      ) {
        origin.accept();
        closeSocket(origin);

        if (this.streams.get(id) === stream) {
          this.closeStream(id, true);
        }

        return;
      }

      stream.ws = origin;

      origin.addEventListener("message", (event) => {
        if (
          this.streams.get(id) !== stream ||
          this.ws !== tunnel
        ) {
          return;
        }

        this.stats.originMessagesIn++;

        const data = event.data;

        if (
          !(
            data instanceof ArrayBuffer ||
            ArrayBuffer.isView(data)
          ) ||
          data.byteLength > MAX_PAYLOAD
        ) {
          this.closeStream(id, true);
          return;
        }

        const bytes =
          data instanceof ArrayBuffer
            ? new Uint8Array(data)
            : new Uint8Array(
                data.buffer,
                data.byteOffset,
                data.byteLength
              );

        this.send(DATA, id, bytes);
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
      if (!this.send(READY, id)) {
        return;
      }

      for (const bytes of stream.pending) {
        if (!this.writeOrigin(id, stream, bytes)) {
          break;
        }
      }

      stream.pending = [];
      stream.pendingBytes = 0;
    } catch {
      this.stats.originDialFailures++;

      if (this.streams.get(id) === stream) {
        this.closeStream(id, true);
      }

      if (origin && origin !== stream.ws) {
        try {
          origin.accept();
        } catch {
          // Already accepted.
        }

        closeSocket(origin);
      }
    } finally {
      clearTimeout(timeout);
    }
  }

  writeOrigin(id, stream, bytes) {
    if (this.streams.get(id) !== stream) {
      return false;
    }

    try {
      if (
        (stream.ws.bufferedAmount || 0) >
        4 * 1024 * 1024
      ) {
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

    stream.controller.abort();
    stream.pending = [];
    stream.pendingBytes = 0;

    closeSocket(stream.ws);
    this.stats.closes++;

    if (notify) {
      this.send(CLOSE, id);
    }
  }
      }
