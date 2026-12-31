// Protocol v2 frames, tunnel handshake v7.  (Worker revision 12)
//
// Revision 12 - latency/upload repair (deploy with Go relay r12):
//  - XHTTP upload POSTs are size-or-age launched (128 KB or 12 ms in bulk,
//    immediately for a lone small request), concurrency 4, max 256 KB.
//    r11 sized posts by a fixed 4 ms timer: ~1.4 KB/post, 10 in flight,
//    origin reorder head-of-line blocking, per-stream upload ceiling.
//  - Upload credit is granted on enqueue (bounded by 1 MB queued+inflight
//    per stream), not on POST completion; grant batch 16 KB, tail 5 ms.
//  - POSTs have an 8 s timeout and retry the same seq up to 3x holding
//    their concurrency slot; one transient failure no longer kills the
//    stream, and a hung POST no longer wedges the seq forever.
//  - Origin pool death-spiral fixed: self-initiated expiry closes no longer
//    count as idle deaths (poolExpired == poolDiedIdle == 18353, TTL had
//    ratcheted to 1.2 s, ~2.9 pool dials/sec, origin 503s). TTL 20 s fixed,
//    FIFO take, 2+2, refill only the transport in recent use.
//  - Scheduler: 16 KB DATA slices, young threshold 64 KB, control queue
//    ahead of young data, bulk guaranteed a slice after 256 KB of urgent.
//  - Ping/pong carry an 8-byte timestamp echo (v7): r11 Go fabricated
//    ~1 ms RTTs from warm-trickle pongs and executed healthy tunnels.
//  - INITIAL_WINDOW 4 MB -> 1 MB (Go in sync): per-stream bufferbloat.
//  - Dial EMA from cold dials only; hedges 250/800 ms; one jittered
//    re-dial after final dial failure; first tunnel reconnect ~100 ms.
//
// Revision 11 - wire-speed repair. From live /health: 920-byte XHTTP upload
// POSTs, origin pool switched off 23% of the time, dialWins [1142, 2, 0].
//  - sendOn() defaults its payload: PING, PONG, READY and CLOSE carry none, and
//    reading payload.byteLength without the default threw inside the message
//    listener and killed every tunnel at 0 s.
//  - Upload POSTs are coalesced: XHTTP_COALESCE_MS defaults to 4 and the pump
//    waits for that window unless a full POST is already queued. At 0 every
//    tunnel chunk became its own fetch(), i.e. ~1 KB of URL, padding, Referer
//    and subrequest overhead to deliver 900 bytes. XHTTP_MAX_POST_BYTES
//    defaults to 512 KB, concurrency 10.
//  - A dead pooled socket is retried instead of failing the user's stream
//    (bindOrigin loop), and the pool guard needs 6 of 24 failures instead of
//    3 of 20 before switching off, with a 60 s penalty that doubles instead of
//    a flat 10 minutes. A false disable costs a cold TLS dial on every stream.
//  - Idle sockets dying no longer disable the pool; they shorten the TTL.
//  - Big DATA frames are sliced to 64 KB on the way out so a young stream's
//    frame can be written between the slices. On a 10 Mbit/s uplink one
//    512 KB frame blocked interactive traffic for ~400 ms.
//  - hiQ is paced too (512 KB ceiling) instead of unbounded; bulk pace floor
//    is 128 KB instead of 512 KB, well under a collapsed cwnd.
//  - Upload credit is granted in >= 64 KB blocks again (tail flush 20 ms):
//    at 0 every received DATA frame produced its own WINDOW frame.
//  - MAX_PENDING_BYTES 1 MB (was 256 KB), which a phone outran during a cold
//    dial. Hedge timers now fire past the measured dial time, not into it.
//  - Tunnels reconnect immediately when the object starts; the old 12 s dead
//    gap after a DO restart was waiting for an alarm.
//
// Revision 10 - throughput/interactivity repair: BDP-based tunnel pacing with
// urgent hiQ bypass, per-stream credit window 2 MB, POST ceiling for 413
// safety, upload credit gated by UP_LOW_WATER.
//
// Revision 9 - adaptive layer: dial-hedge timers from measured dial EMA, AIMD
// POST concurrency, warm pool per transport with adaptive TTL, 6 tunnels.
//
// Revision 8 - XHTTP (packet-up) origin leg (XhttpOrigin): a long download GET
// plus sequenced upload POSTs, needs HTTP/2 (ALPN h2) to the origin.
//
// Revision 7 - DO_LOCATION_HINT / DO_NAME, origin pool, priority scheduler.
//
// Revision 6 - upload flow control, faster tunnel recovery, warm pool.
//
// Variables (all optional):
//   TUNNELS              parallel tunnels, 1-8 (default 8)
//   ORIGIN_MODE          fetch (default) | auto | socket
//   ORIGIN_CONNECT_HOST  TCP address to connect to in socket mode
//   ORIGIN_POOL          warm WS sockets, 0-4 (default 4, 0 = off)
//   XHTTP_POOL           pre-opened XHTTP GETs, 0-4 (default 3)
//   XHTTP_MAX_POST_BYTES upload POST ceiling (default 524288)
//   XHTTP_POST_CONCURRENCY  1-16 (default 10)
//   XHTTP_COALESCE_MS    0-50 (default 4)
//   DO_LOCATION_HINT / DO_NAME   where the object runs

const DEFAULT_SECRET =
  "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49";

const DEFAULT_TUNNEL_URL = "https://sdk.live98.ir/__current/location";
const DEFAULT_ORIGIN_URL = "https://geek.l73.ir/Telegram=@AmyraxVPN";

const OPEN = 1;
const DATA = 2;
const CLOSE = 3;
const PING = 4;
const PONG = 5;
const WINDOW = 6; // Go -> Worker: "you may send N more bytes of stream <id>"
const FLAG_BACKPRESSURE = 1; // this stream really stops reading the origin when out of credit
const FLAGS = 8; // Worker -> Go: per-stream flags
const READY = 7;

// Limit protection
const MAX_PAYLOAD = 2 * 1024 * 1024;
const MAX_PENDING_BYTES = 1024 * 1024;
const MAX_STREAMS = 256; // across all tunnels (keep Go in sync)
const RECONNECT_MAX_MS = 20000;

// Per-stream flow control (download direction, origin -> user).
const INITIAL_WINDOW = 1 * 1024 * 1024; // keep in sync with Go initialWindow

// Upload flow control (user -> origin). Credit goes back to Go in blocks of at
// least UP_GRANT_MIN; while the origin socket holds more than UP_LOW_WATER
// unsent bytes the credit is held back and re-checked every UP_POLL_MS.
const UP_GRANT_MIN = 16 * 1024;
const UP_TAIL_MS = 5; // tail flush for a fragment smaller than UP_GRANT_MIN
const UP_LOW_WATER = 1 * 1024 * 1024; // queued+inflight upload bytes per stream before credit is held
const UP_POLL_MS = 5;
const MAX_STREAM_BACKLOG = 32 * 1024 * 1024;
const MAX_TOTAL_BACKLOG = 40 * 1024 * 1024;

// Outbound priority scheduler (Worker -> Go).
const PACE_BYTES = 256 * 1024; // initial socket-buffer target; drainSlot adapts it to the tunnel BDP
const PACE_FLOOR = 64 * 1024;
const PACE_CEIL = 2 * 1024 * 1024;
const HI_PACE_FLOOR = 128 * 1024; // urgent frames keep a much looser ceiling
const PACE_MS = 1;
const YOUNG_DOWN_BYTES = 64 * 1024; // 512 KB made every thumbnail 'urgent': no priority left // the first bytes of a stream are high priority
const DATA_SLICE = 16 * 1024; // a big DATA frame is sliced this small for interleaving
const SCHED_CAP = 24 * 1024 * 1024;
const SCHED_HARD_CAP_BYTES = 48 * 1024 * 1024;

// Tunnels. Override with the TUNNELS variable (1-8).
const TUNNEL_VERSION = "7";
const DEFAULT_TUNNELS = 8;
const MAX_TUNNELS = 8;

// Reconnect (per tunnel)
const RECONNECT_MIN_MS = 100; // first retry fast; backoff doubles from here
const STABLE_MS = 30000; // backoff only resets after this much uptime
const TUNNEL_DIAL_TIMEOUT_MS = 6000;

// Origin dialing: one 10 s budget, extra parallel attempts at the hedge times.
const ORIGIN_DIAL_TIMEOUT_MS = 10000;
const ORIGIN_DIAL_ATTEMPTS = 3;

// Heartbeat (set HEARTBEAT_MS = 0 to disable)
const HEARTBEAT_MS = 15000;
const DEAD_AFTER_MS = 45000;

const HIST_BOUNDS = [250, 500, 1000, 2000, 4000, 8000];
const HIST_LABELS = ["<250ms", "<500ms", "<1s", "<2s", "<4s", "<8s", ">=8s"];

function clampIntEnv(value, min, max, def) {
  const n = Number.parseInt(value, 10);

  if (!Number.isInteger(n)) return def;

  return Math.min(max, Math.max(min, n));
}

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
      if (length > 1 || id === 0) return null; // v6: optional transport byte
      break;
    case CLOSE:
    case READY:
      if (length !== 0 || id === 0) return null;
      break;
    case WINDOW:
      if (length !== 4 || id === 0) return null;
      break;
    case PING:
    case PONG:
      // v7: 8-byte timestamp echo; 0 = legacy peer.
      if ((length !== 0 && length !== 8) || id !== 0) return null;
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

// ------------------------------------------------------------ origin adapters
//
// The DO talks to an origin through one small interface:
//   start()  begin delivering messages        send(bytes)   upstream data
//   close()  close it                         discard()     drop an unused one
//   pause() / resume()                        onMessage / onClose callbacks
//   supportsBackpressure                      true: pause() really stops the origin
//
// FetchOrigin wraps a fetch() WebSocket (no backpressure possible).
// RawOrigin is a WebSocket client written on top of a raw TCP/TLS socket.

class FetchOrigin {
  constructor(ws) {
    this.ws = ws;
    this.kind = "fetch";
    this.supportsBackpressure = false;
    this.onMessage = null;
    this.onClose = null;
    this.started = false;

    ws.addEventListener("message", (event) => {
      if (this.onMessage) this.onMessage(event.data);
    });

    let ended = false;
    const end = () => {
      if (ended) return; // close+error both fire: count once
      ended = true;
      if (this.onClose) this.onClose();
    };

    ws.addEventListener("close", end);
    ws.addEventListener("error", end);
  }

  get readyState() {
    return this.ws.readyState;
  }

  // Bytes accepted by send() that have not left yet.
  buffered() {
    const n = this.ws.bufferedAmount;
    return typeof n === "number" ? n : 0;
  }

  start() {
    if (this.started) return; // a pooled socket was started when it was dialed

    this.started = true;
    this.ws.accept();
  }

  send(bytes) {
    this.ws.send(bytes);
  }

  pause() {}
  resume() {}

  close() {
    closeSocket(this.ws);
  }

  discard() {
    closeUnaccepted(this.ws);
  }
}

// A FIFO that does not copy on shift.
class FrameQueue {
  constructor() {
    this.items = [];
    this.head = 0;
  }

  get length() {
    return this.items.length - this.head;
  }

  push(item) {
    this.items.push(item);
  }

  shift() {
    const item = this.items[this.head];

    this.items[this.head++] = undefined;

    if (this.head > 1024 && this.head * 2 > this.items.length) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }

    return item;
  }

  clear() {
    this.items = [];
    this.head = 0;
  }
}

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function concatBytes(parts, total) {
  const out = new Uint8Array(total);
  let at = 0;

  for (const part of parts) {
    out.set(part, at);
    at += part.byteLength;
  }

  return out;
}

// Incremental WebSocket frame parser (RFC 6455). Feed it socket chunks with
// push(); next() returns complete messages {opcode, payload} or null.
export class FrameParser {
  constructor(maxMessage = MAX_PAYLOAD) {
    this.max = maxMessage;
    this.chunks = [];
    this.head = 0; // read offset inside chunks[0]
    this.avail = 0;
    this.frag = null; // message being reassembled from fragments
  }

  push(chunk) {
    if (chunk && chunk.byteLength) {
      this.chunks.push(chunk);
      this.avail += chunk.byteLength;
    }
  }

  peek(i) {
    let index = 0;
    let offset = this.head + i;

    while (offset >= this.chunks[index].byteLength) {
      offset -= this.chunks[index].byteLength;
      index++;
    }

    return this.chunks[index][offset];
  }

  take(n) {
    if (n === 0) return new Uint8Array(0);

    const first = this.chunks[0];

    // Whole range inside one chunk: no copy.
    if (first.byteLength - this.head >= n) {
      const out = first.subarray(this.head, this.head + n);

      this.head += n;
      this.avail -= n;

      if (this.head === first.byteLength) {
        this.chunks.shift();
        this.head = 0;
      }

      return out;
    }

    const out = new Uint8Array(n);
    let filled = 0;

    while (filled < n) {
      const chunk = this.chunks[0];
      const count = Math.min(chunk.byteLength - this.head, n - filled);

      out.set(chunk.subarray(this.head, this.head + count), filled);
      filled += count;
      this.head += count;

      if (this.head === chunk.byteLength) {
        this.chunks.shift();
        this.head = 0;
      }
    }

    this.avail -= n;
    return out;
  }

  next() {
    for (;;) {
      if (this.avail < 2) return null;

      const b0 = this.peek(0);
      const b1 = this.peek(1);

      if (b0 & 0x70) throw new Error("websocket: reserved bits set");

      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;

      let length = b1 & 0x7f;
      let header = 2;

      if (length === 126) {
        if (this.avail < 4) return null;
        length = (this.peek(2) << 8) | this.peek(3);
        header = 4;
      } else if (length === 127) {
        if (this.avail < 10) return null;

        const high =
          ((this.peek(2) << 24) |
            (this.peek(3) << 16) |
            (this.peek(4) << 8) |
            this.peek(5)) >>>
          0;

        if (high !== 0) throw new Error("websocket: frame too large");

        length =
          this.peek(6) * 0x1000000 +
          ((this.peek(7) << 16) | (this.peek(8) << 8) | this.peek(9));
        header = 10;
      }

      if (length > this.max) throw new Error("websocket: frame too large");

      if (masked) header += 4;

      if (this.avail < header + length) return null;

      const head = this.take(header);
      const payload = this.take(length);

      if (masked) {
        const mask = head.subarray(header - 4, header);
        for (let i = 0; i < length; i++) payload[i] ^= mask[i & 3];
      }

      if (opcode >= 8) {
        if (!fin || length > 125) throw new Error("websocket: bad control frame");
        return { opcode, payload };
      }

      if (opcode === 0) {
        if (!this.frag) throw new Error("websocket: unexpected continuation");

        this.frag.parts.push(payload);
        this.frag.bytes += length;

        if (this.frag.bytes > this.max) {
          throw new Error("websocket: message too large");
        }

        if (fin) {
          const message = {
            opcode: this.frag.opcode,
            payload: concatBytes(this.frag.parts, this.frag.bytes),
          };

          this.frag = null;
          return message;
        }

        continue;
      }

      if (opcode !== 1 && opcode !== 2) throw new Error("websocket: bad opcode");

      if (this.frag) throw new Error("websocket: data frame inside a fragmented message");

      if (fin) return { opcode, payload };

      this.frag = { opcode, parts: [payload], bytes: length };
    }
  }
}

// Client frames must be masked.
export function buildFrame(opcode, payload) {
  const n = payload.byteLength;
  const extra = n < 126 ? 0 : n < 65536 ? 2 : 8;
  const out = new Uint8Array(2 + extra + 4 + n);

  out[0] = 0x80 | opcode;

  let at = 1;

  if (n < 126) {
    out[at++] = 0x80 | n;
  } else if (n < 65536) {
    out[at++] = 0x80 | 126;
    out[at++] = n >>> 8;
    out[at++] = n & 255;
  } else {
    out[at++] = 0x80 | 127;
    at += 4; // upper 32 bits of the length stay 0
    out[at++] = (n >>> 24) & 255;
    out[at++] = (n >>> 16) & 255;
    out[at++] = (n >>> 8) & 255;
    out[at++] = n & 255;
  }

  const mask = crypto.getRandomValues(new Uint8Array(4));
  out.set(mask, at);
  at += 4;

  for (let i = 0; i < n; i++) out[at + i] = payload[i] ^ mask[i & 3];

  return out;
}

class RawOrigin {
  constructor({ socket, secure, reader, writer, leftover }) {
    this.kind = "socket";
    this.supportsBackpressure = true;
    this.socket = socket;
    this.secure = secure;
    this.reader = reader;
    this.writer = writer;
    this.parser = new FrameParser();
    this.onMessage = null;
    this.onClose = null;

    this.readyState = 1;
    this.closed = false;
    this.started = false;
    this.paused = false;
    this.resumeWaiter = null;
    this.writeChain = Promise.resolve();
    this.pendingBytes = 0;

    if (leftover && leftover.byteLength) this.parser.push(leftover);
  }

  start() {
    if (this.started) return;
    this.started = true;
    this.readLoop();
  }

  // Stop pulling data from the socket. The kernel's receive window fills, the
  // origin's TCP send blocks, and the origin stops reading its destination.
  pause() {
    this.paused = true;
  }

  resume() {
    if (!this.paused) return;

    this.paused = false;

    if (this.resumeWaiter) {
      const wake = this.resumeWaiter;
      this.resumeWaiter = null;
      wake();
    }
  }

  async readLoop() {
    try {
      if (!this.deliver()) return;

      while (!this.closed) {
        while (this.paused && !this.closed) {
          await new Promise((resolve) => {
            this.resumeWaiter = resolve;
          });
        }

        if (this.closed) break;

        const { value, done } = await this.reader.read();

        if (done) break;

        this.parser.push(value);

        if (!this.deliver()) return;
      }
    } catch {
      // Protocol error or socket failure: handled by terminate() below.
    } finally {
      this.terminate();
    }
  }

  // Hands complete messages to the callbacks. False once closed.
  deliver() {
    for (;;) {
      const message = this.parser.next();

      if (!message) return !this.closed;

      switch (message.opcode) {
        case 2:
          if (this.onMessage) this.onMessage(message.payload);
          break;

        case 9: // ping
          this.enqueue(buildFrame(10, message.payload));
          break;

        case 10: // pong
          break;

        case 8: // close
          this.terminate();
          return false;

        default: // text frames are not part of this protocol
          this.terminate();
          return false;
      }

      if (this.closed) return false;
    }
  }

  buffered() {
    return this.pendingBytes;
  }

  enqueue(frame) {
    const size = frame.byteLength;

    this.pendingBytes += size;

    this.writeChain = this.writeChain
      .then(() => this.writer.write(frame))
      .then(
        () => {
          this.pendingBytes -= size;
        },
        () => {
          this.pendingBytes -= size;
          this.terminate();
        }
      );
  }

  send(bytes) {
    if (this.closed) throw new Error("origin closed");

    this.enqueue(buildFrame(2, bytes));
  }

  close() {
    this.terminate();
  }

  discard() {
    this.terminate();
  }

  terminate() {
    if (this.closed) return;

    this.closed = true;
    this.readyState = 3;

    try {
      this.reader.cancel();
    } catch {
      // Already released.
    }

    try {
      this.writer.abort();
    } catch {
      // Already released.
    }

    try {
      (this.secure || this.socket).close();
    } catch {
      // Already closed.
    }

    if (this.resumeWaiter) {
      const wake = this.resumeWaiter;
      this.resumeWaiter = null;
      wake();
    }

    if (this.onClose) this.onClose();
  }
}

let socketConnectOverride = null;

// Test hook: lets the tests supply a fake connect().
export function __setSocketConnect(fn) {
  socketConnectOverride = fn;
}

async function getConnect() {
  if (socketConnectOverride) return socketConnectOverride;

  const module = await import("cloudflare:sockets");

  return module.connect;
}

function headerEnd(bytes) {
  for (let i = 0; i + 3 < bytes.length; i++) {
    if (
      bytes[i] === 13 &&
      bytes[i + 1] === 10 &&
      bytes[i + 2] === 13 &&
      bytes[i + 3] === 10
    ) {
      return i;
    }
  }

  return -1;
}

// TCP + TLS + HTTP upgrade to a WebSocket, all by hand.
export async function openRawOrigin(connect, originURL, connectHost, signal) {
  const url = new URL(originURL);
  const host = url.hostname;
  const port = url.port ? Number(url.port) : 443;
  const hostHeader = url.port ? `${host}:${url.port}` : host;
  const target = url.pathname + url.search;

  const socket = connect(
    { hostname: connectHost || host, port },
    { secureTransport: "starttls", allowHalfOpen: false }
  );

  const kill = () => {
    try {
      socket.close();
    } catch {
      // Already closed.
    }
  };

  if (signal) {
    if (signal.aborted) {
      kill();
      throw new Error("aborted");
    }

    signal.addEventListener("abort", kill, { once: true });
  }

  try {
    const secure = socket.startTls({ expectedServerHostname: host });
    const writer = secure.writable.getWriter();
    const reader = secure.readable.getReader();

    const keyBytes = crypto.getRandomValues(new Uint8Array(16));
    const key = btoa(String.fromCharCode(...keyBytes));

    await writer.write(
      new TextEncoder().encode(
        `GET ${target} HTTP/1.1\r\n` +
          `Host: ${hostHeader}\r\n` +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Key: ${key}\r\n` +
          "Sec-WebSocket-Version: 13\r\n\r\n"
      )
    );

    let buffered = new Uint8Array(0);
    let end = -1;

    while (end < 0) {
      const { value, done } = await reader.read();

      if (done) throw new Error("origin closed during the handshake");

      buffered = concatBytes([buffered, value], buffered.length + value.length);
      end = headerEnd(buffered);

      if (end < 0 && buffered.length > 16384) {
        throw new Error("origin handshake response too large");
      }
    }

    const lines = new TextDecoder().decode(buffered.subarray(0, end)).split("\r\n");
    const status = /^HTTP\/1\.[01] (\d{3})/.exec(lines[0]);

    if (!status || status[1] !== "101") {
      throw new Error(`Origin upgrade returned HTTP ${status ? status[1] : "?"}`);
    }

    let accept = "";

    for (const line of lines.slice(1)) {
      const colon = line.indexOf(":");

      if (colon > 0 && line.slice(0, colon).trim().toLowerCase() === "sec-websocket-accept") {
        accept = line.slice(colon + 1).trim();
      }
    }

    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-1", new TextEncoder().encode(key + WS_GUID))
    );

    if (accept !== btoa(String.fromCharCode(...digest))) {
      throw new Error("origin sent a bad Sec-WebSocket-Accept");
    }

    return new RawOrigin({
      socket,
      secure,
      reader,
      writer,
      leftover: buffered.subarray(end + 4),
    });
  } catch (error) {
    kill();
    throw error;
  }
}


// ------------------------------------------------------------ XHTTP origin
//
// A packet-up XHTTP client for the origin, implementing the same adapter
// interface as FetchOrigin/RawOrigin:
//
//   download: GET  {base}/{sessionId}         long-lived streaming response
//   upload:   POST {base}/{sessionId}/{seq}   one packet per POST, seq from 0
//
// {base} is the ORIGIN_XHTTP_URL path normalised to a trailing slash; the URL
// query of ORIGIN_XHTTP_URL is kept on every request. Every request carries the
// x_padding camouflage Xray clients send - as a Referer header and, with the
// same value, as a fallback URL query parameter in case a middlebox strips
// Referer (Xray's hub accepts either).
//
// Uploads are queued and POSTed with limited concurrency. Packets get seq
// numbers in launch order; POSTs may complete out of order and the origin
// resequences them. Consecutive queued packets are coalesced into one POST of
// up to maxPostBytes. From idle, the pump waits coalesceMs so a burst of small
// tunnel chunks becomes one large POST instead of one fetch() each; a full POST
// worth of data skips the wait, so nothing is delayed.
//
// Upload credit back to Go is returned only when a POST completes with HTTP 200
// - the moment the origin has accepted those bytes - via onUploadAck. That is
// the backpressure signal: Go's upload window then bounds how much can pile up
// here.
//
// pause()/resume() stop/start reading the download response, applying HTTP/2
// flow-control backpressure to the origin, so this transport claims
// supportsBackpressure.

export class XhttpOrigin {
  constructor({
    controller,
    sessionId,
    originStr,
    basePath,
    search,
    maxPostBytes,
    postConcurrency,
    padMin,
    padMax,
    coalesceMs,
  }) {
    this.kind = "xhttp";
    this.supportsBackpressure = true;
    this.controller = controller;
    this.sessionId = sessionId;
    this.originStr = originStr; // e.g. https://geek.l73.ir
    this.basePath = basePath; // normalised, trailing slash
    this.search = search || ""; // ORIGIN_XHTTP_URL query, kept verbatim
    this.maxPostBytes = maxPostBytes;
    this.postConcurrency = postConcurrency;
    this.padMin = padMin;
    this.padMax = padMax;
    this.coalesceMs = coalesceMs || 0;
    this.postTimer = null;

    this.reader = null;
    this.readyState = 1;
    this.closed = false;
    this.started = false;
    this.paused = false;
    this.resumeWaiter = null;
    this.closeFired = false;

    this.queue = new FrameQueue(); // upload packets waiting for a POST slot
    this.queuedBytes = 0;
    this.queuedSince = 0; // when the oldest queued byte arrived
    this.inflightPosts = 0;
    this.inflightBytes = 0;
    this.seq = 0;
    this.bulkUntil = 0; // coalesce while a bulk upload is in progress
    this.postedBytes = 0;

    this.onMessage = null;
    this.onClose = null;
    this.onUploadAck = null; // (bytes) => void, per completed POST
    this.onPostResult = null; // (ok, bytes) => void, stats hook
    this.lastError = "";
  }

  makePad() {
    const n = this.padMin + Math.floor(Math.random() * (this.padMax - this.padMin + 1));
    return "X".repeat(n);
  }

  // { url, referer } for a request to {base}/{session}{suffix}.
  requestTarget(suffix) {
    const pad = this.makePad();
    const joiner = this.search ? "&" : "?";
    const url = `${this.originStr}${this.basePath}${this.sessionId}${suffix}${this.search}${joiner}x_padding=${pad}`;
    const referer = `${this.originStr}${this.basePath}?x_padding=${pad}`;

    return { url, referer };
  }

  buffered() {
    return this.queuedBytes + this.inflightBytes;
  }

  start() {
    if (this.started || this.closed) return;

    this.started = true;
    this.readLoop();
  }

  pause() {
    this.paused = true;
  }

  resume() {
    if (!this.paused) return;

    this.paused = false;

    if (this.resumeWaiter) {
      const wake = this.resumeWaiter;
      this.resumeWaiter = null;
      wake();
    }
  }

  async readLoop() {
    try {
      while (!this.closed) {
        while (this.paused && !this.closed) {
          await new Promise((resolve) => {
            this.resumeWaiter = resolve;
          });
        }

        if (this.closed) break;

        const { value, done } = await this.reader.read();

        if (done) break;

        if (value && value.byteLength && this.onMessage) this.onMessage(value);
      }
    } catch {
      // Aborted by close(), or the response stream failed.
    } finally {
      this.terminate(true);
    }
  }

  send(bytes) {
    if (this.closed) throw new Error("origin closed");

    const max = this.maxPostBytes;

    if (this.queue.length === 0) this.queuedSince = Date.now();

    for (let off = 0; off < bytes.byteLength; off += max) {
      const slice = bytes.subarray(off, Math.min(off + max, bytes.byteLength));

      this.queue.push(slice);
      this.queuedBytes += slice.byteLength;
    }

    this.maybePumpPosts();
  }

  // Size-or-age launch policy. r11 launched whatever a fixed 4 ms timer
  // found (~1.4 KB/post): concurrency slots filled with parallel tiny
  // POSTs that complete out of order and head-of-line block at the origin
  // reorder buffer. Now: a lone small request (nothing in flight, not in a
  // bulk upload) goes immediately; in bulk, wait until 128 KB is queued or
  // the oldest byte is coalesceMs old, whichever first.
  maybePumpPosts() {
    if (this.closed || this.queue.length === 0) return;
    if (this.inflightPosts >= this.postLimit()) return; // completion re-pumps

    const target = Math.min(this.maxPostBytes, 128 * 1024);
    const bulk = this.inflightPosts > 0 || Date.now() < this.bulkUntil;

    if (this.queuedBytes >= target || !bulk || this.coalesceMs <= 0) {
      this.pumpPosts();
      return;
    }

    if (this.postTimer) return;

    const age = Date.now() - (this.queuedSince || Date.now());
    const wait = Math.max(0, this.coalesceMs - age);

    this.postTimer = setTimeout(() => {
      this.postTimer = null;
      this.pumpPosts();
    }, wait);
  }

  // May be a number or a () => number supplied by TunnelDO (AIMD window).
  postLimit() {
    const v = this.postConcurrency;
    const n = typeof v === "function" ? v() : v;

    return Math.max(1, n || 1);
  }

  pumpPosts() {
    if (this.closed) return;

    while (this.inflightPosts < this.postLimit() && this.queue.length > 0) {
      // Coalesce whatever is already queued into one POST (no waiting for
      // more data, so small requests are never delayed by this).
      const parts = [];
      let total = 0;

      for (let i = this.queue.head; i < this.queue.items.length && total < this.maxPostBytes; i++) {
        const item = this.queue.items[i];

        if (total > 0 && total + item.byteLength > this.maxPostBytes) break;

        parts.push(item);
        total += item.byteLength;

        if (parts.length >= 512) break;
      }

      for (let i = 0; i < parts.length; i++) this.queue.shift();

      this.queuedBytes -= total;
      if (this.queue.length === 0) this.queuedSince = 0;
      if (total >= 32 * 1024) this.bulkUntil = Date.now() + 2000;

      const body = parts.length === 1 ? parts[0] : concatBytes(parts, total);
      const seq = this.seq++;

      this.inflightPosts++;
      this.inflightBytes += total;

      this.launchPost(body, total, seq);
    }
  }

  async launchPost(body, total, seq, attempt = 0) {
    let failed = null;
    let status = 0;

    // Per-POST timeout: a hung POST otherwise wedges its seq forever while
    // the origin buffers every later post (upload freeze, then session
    // kill at scMaxBufferedPosts).
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const onSessionAbort = () => controller.abort();
    this.controller.signal.addEventListener("abort", onSessionAbort, { once: true });

    try {
      const { url, referer } = this.requestTarget(`/${seq}`);

      const response = await fetch(url, {
        method: "POST",
        body,
        headers: { Referer: referer },
        redirect: "manual",
        signal: controller.signal,
      });

      status = response.status;

      await discard(response);

      if (status !== 200) throw new Error(`Origin XHTTP upload returned HTTP ${status}`);
    } catch (error) {
      failed = error;
    } finally {
      clearTimeout(timer);
      this.controller.signal.removeEventListener("abort", onSessionAbort);
    }

    if (this.closed) {
      this.inflightPosts--;
      this.inflightBytes -= total;
      return;
    }

    if (failed) {
      this.lastError = String(failed?.message || failed);

      // Retry the same seq, holding the concurrency slot so later seqs do
      // not keep launching ahead of the gap. A duplicate seq is dropped by
      // the origin reorder buffer, so retrying is safe. 4xx (except 429)
      // will not heal by retrying.
      const retryable = status === 0 || status === 429 || status >= 500;
      if (retryable && attempt < 3) {
        const backoff = [50, 200, 800][attempt];
        setTimeout(() => {
          if (this.closed) {
            this.inflightPosts--;
            this.inflightBytes -= total;
            return;
          }
          this.launchPost(body, total, seq, attempt + 1);
        }, backoff);
        return;
      }

      this.inflightPosts--;
      this.inflightBytes -= total;
      if (this.onPostResult) this.onPostResult(false, total);
      this.terminate(true);
      return;
    }

    this.inflightPosts--;
    this.inflightBytes -= total;
    this.postedBytes += total;
    // Only a genuinely bulk stream stays in coalescing mode; a lone small
    // request must not make the next small request wait.
    if (total >= 32 * 1024 || this.queuedBytes > 0) {
      this.bulkUntil = Date.now() + 2000;
    }

    if (this.onPostResult) this.onPostResult(true, total);
    if (this.onUploadAck) this.onUploadAck(total);

    this.maybePumpPosts();
  }

  close() {
    this.terminate(true);
  }

  discard() {
    this.terminate(false);
  }

  terminate(fireCallback = true) {
    if (this.closed) return;

    this.closed = true;
    this.readyState = 3;

    try {
      this.controller.abort();
    } catch {
      // Already aborted.
    }

    if (this.reader) {
      try {
        Promise.resolve(this.reader.cancel()).catch(() => {});
      } catch {
        // Already released.
      }
    }

    if (this.resumeWaiter) {
      const wake = this.resumeWaiter;
      this.resumeWaiter = null;
      wake();
    }

    if (this.postTimer) {
      clearTimeout(this.postTimer);
      this.postTimer = null;
    }

    if (fireCallback && this.onClose && !this.closeFired) {
      this.closeFired = true;
      this.onClose();
    }
  }
}

// Opens the download side of a packet-up session and resolves once the origin
// has answered HTTP 200 (the XHTTP equivalent of a WS 101). The returned origin
// is not started yet; start() begins delivering download chunks, and send() may
// be called from then on.
export async function openXhttpOrigin(originURL, opts, signal) {
  const url = new URL(originURL);

  if (url.protocol !== "https:") {
    throw new Error("XHTTP origin must be an HTTPS URL");
  }

  let basePath = url.pathname || "/";

  if (!basePath.endsWith("/")) basePath += "/";

  const controller = new AbortController();

  if (signal) {
    if (signal.aborted) {
      controller.abort();
    } else {
      signal.addEventListener("abort", () => controller.abort(), { once: true });
    }
  }

  const origin = new XhttpOrigin({
    controller,
    sessionId: crypto.randomUUID(),
    originStr: url.origin,
    basePath,
    search: url.search,
    maxPostBytes: opts.maxPostBytes,
    postConcurrency: opts.postConcurrency,
    padMin: opts.padMin,
    padMax: opts.padMax,
    coalesceMs: opts.coalesceMs,
  });

  try {
    const { url: downloadURL, referer } = origin.requestTarget("");

    const response = await fetch(downloadURL, {
      headers: { Referer: referer },
      redirect: "manual",
      signal: controller.signal,
    });

    if (response.status !== 200) {
      await discard(response);
      throw new Error(`Origin XHTTP download returned HTTP ${response.status}`);
    }

    if (!response.body) throw new Error("Origin XHTTP download has no body to stream");

    origin.reader = response.body.getReader();

    return origin;
  } catch (error) {
    origin.discard();
    throw error;
  }
}


function describeOrigin(raw) {
  try {
    const u = new URL(raw);

    return u.origin + u.pathname;
  } catch {
    return "(invalid URL)";
  }
}

function prettyJson(body, init = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    ...init,
    headers: { "Content-Type": "application/json", ...(init.headers || {}) },
  });
}

const DO_HINTS = new Set(["wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"]);

// The one tunnel object. DO_NAME picks which object (a new name = a new object,
// created near the first caller or at DO_LOCATION_HINT).
export function tunnelStub(env) {
  const name = String(env.DO_NAME || "main");
  const id = env.TUNNEL.idFromName(name);
  const hint = String(env.DO_LOCATION_HINT || "").toLowerCase();

  return DO_HINTS.has(hint)
    ? env.TUNNEL.get(id, { locationHint: hint })
    : env.TUNNEL.get(id);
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

    const stub = tunnelStub(env);

    return stub.fetch(
      `https://internal/${path === "/health" ? "health" : "keepalive"}`
    );
  },

  async scheduled(_event, env) {
    const stub = tunnelStub(env);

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
      // Packet-up XHTTP origin. Defaults to the WS origin (same host/path),
      // but is deliberately separate so the two paths can diverge.
      ORIGIN_XHTTP_URL: env.ORIGIN_XHTTP_URL || env.ORIGIN_URL || DEFAULT_ORIGIN_URL,
      ORIGIN_CONNECT_HOST: env.ORIGIN_CONNECT_HOST || "",
      DO_NAME: env.DO_NAME || "main",
      DO_LOCATION_HINT: env.DO_LOCATION_HINT || "",
    };

    const configured = Number.parseInt(env.TUNNELS, 10);
    const count =
      Number.isInteger(configured) &&
      configured >= 1 &&
      configured <= MAX_TUNNELS
        ? configured
        : DEFAULT_TUNNELS;

    this.slots = Array.from({ length: count }, (_, index) => ({
      index,
      ws: null,
      connecting: null,
      connectedAt: 0,
      lastRx: 0,
      reconnectDelay: RECONNECT_MIN_MS,
      nextAttempt: 0, // 0 = no reconnect pending
      lastDrop: "",
      ctrlQ: new FrameQueue(), // control frames: ahead of all DATA
      hiQ: new FrameQueue(), // frames waiting to be written: urgent ...
      loQ: new FrameQueue(), // ... and bulk
      hiBytesSinceLo: 0,
      pumpTimer: null,
      paceBytes: PACE_BYTES, // adaptive shallow-buffer target (see drainSlot)
      paceAt: 0,
      paceSent: 0,
      pingAt: 0, // heartbeat PING send time (RTT measurement)
      rttMinMs: 0, // heartbeat-measured tunnel RTT (drives paceBytes)
    }));
    this.schedBytes = 0; // bytes waiting in the scheduler queues, all tunnels

    const mode = String(env.ORIGIN_MODE || "fetch").toLowerCase();

    this.originMode = mode === "socket" || mode === "auto" ? mode : "fetch";

    const poolSize = Number.parseInt(env.ORIGIN_POOL, 10);
    const poolTtl = Number.parseInt(env.ORIGIN_POOL_TTL_MS, 10);
    const poolDemand = Number.parseInt(env.ORIGIN_POOL_DEMAND_MS, 10);

    // On by default (4). ORIGIN_POOL=0 turns it off.
    this.poolSize = Number.isInteger(poolSize) && poolSize >= 0 && poolSize <= 4 ? poolSize : 2;
    this.poolDisabledUntil = 0; // the guard switches the pool off for a while
    this.poolOutcomes = []; // last 24 pooled hand-outs: 1 = failed right away, 0 = worked
    this.poolTtlMs = Number.isInteger(poolTtl) && poolTtl >= 5000 ? poolTtl : 20000; // fixed; adaptive shrink was a death spiral
    this.poolBackoffMs = 60 * 1000; // grows on repeated disables, capped at 10 min
    this.poolDemandMs = Number.isInteger(poolDemand) && poolDemand >= 500 ? poolDemand : 15000;
    this.pool = []; // { origin, born, transport }, idle sockets waiting for a stream
    this.poolWarming = 0; // WS warm dials in flight
    this.poolWarmingXhttp = 0; // XHTTP warm GETs in flight
    this.poolGoodStreak = 0; // consecutive good pooled hand-outs (TTL learning)
    this.poolTimer = null;
    this.lastOpenAt = 0;
    this.lastOpenAtByTransport = { ws: 0, xhttp: 0 };
    this.lastRefillAt = 0;
    this.socketDisabledUntil = 0; // auto mode: pause socket dials after repeated failures
    this.socketFailStreak = 0;
    this.dialEmaMs = 700; // learned origin-dial latency (drives hedge timers)

    // Packet-up XHTTP origin client tunables (see XhttpOrigin).
    this.xhttpMaxPostBytes = clampIntEnv(env.XHTTP_MAX_POST_BYTES, 16384, 1000000, 262144);
    this.xhttpPostConcurrency = clampIntEnv(env.XHTTP_POST_CONCURRENCY, 1, 16, 4);
    this.xhttpPostWindow = this.xhttpPostConcurrency; // fixed: AIMD punished every stream for one failure
    this.xhttpPoolSize = clampIntEnv(env.XHTTP_POOL, 0, 4, 2); // pre-opened XHTTP GETs
    this.xhttpPadMin = clampIntEnv(env.XHTTP_PADDING_MIN, 1, 8000, 100);
    this.xhttpPadMax = clampIntEnv(env.XHTTP_PADDING_MAX, this.xhttpPadMin, 8000, 300);
    // Coalescing window before launching an upload POST from idle, so a burst
    // of small tunnel chunks becomes few large POSTs (0 = instant).
    this.xhttpCoalesceMs = clampIntEnv(env.XHTTP_COALESCE_MS, 0, 50, 12); // max age of oldest queued byte in bulk

    this.streams = new Map(); // id -> stream (each pinned to one slot)
    this.heartbeat = null;
    this.alarmAt = 0;
    this.inflight = 0;
    this.backlogBytes = 0;
    this.events = [];
    this.upDeferred = new Map(); // id -> stream whose upload credit is held back
    this.upTimer = null;
    this.dialHist = new Array(HIST_LABELS.length).fill(0);
    this.started = Date.now();
    this.event("Durable Object started");

    this.colo = "";
    this.coloCountry = "";
    this.coloProbeMs = 0;

    if (env.DETECT_COLO !== "0") this.state.waitUntil(this.detectColo());

    // Connect immediately. Without this a restart waited for the alarm or the
    // 1-minute cron: a 12 s dead window on every object restart, and every
    // stream on it died.
    this.state.waitUntil(this.ensureAll().catch(() => {}));

    this.stats = {
      tunnelMessagesIn: 0,
      tunnelMessagesOut: 0,
      originMessagesIn: 0,
      originMessagesOut: 0,
      opens: 0,
      closes: 0,
      unknownCloses: 0,
      malformed: 0,
      tunnelConnects: 0,
      deadTunnels: 0,
      originDialFailures: 0,
      originDialsFailedFinal: 0,
      hedgedDials: 0,
      dialWins: new Array(ORIGIN_DIAL_ATTEMPTS).fill(0),
      dialsInFlightPeak: 0,
      lastDialError: "",
      backlogBypass: 0,
      backlogPeakBytes: 0,
      windowFramesIn: 0,
      bpStreams: 0,
      fetchDials: 0,
      socketDials: 0,
      socketDialFailures: 0,
      dialWinsByMode: { fetch: 0, socket: 0, xhttp: 0 },
      xhttpDials: 0,
      xhttpPosts: 0,
      xhttpPostBytes: 0,
      xhttpPostFailures: 0,
      tunnelBufferedPeak: 0,
      originBufferedPeak: 0,
      poolHits: 0,
      poolMisses: 0,
      poolDials: 0,
      poolDialFailures: 0,
      poolExpired: 0,
      poolDiedIdle: 0,
      poolUnsolicited: 0,
      poolBad: 0,
      poolDisabled: 0,
      poolRetries: 0,
      upWindowFramesOut: 0,
      upDeferrals: 0,
      upBufferedPeak: 0,
      tunnelDrops: 0,
      schedPaced: 0, // times the socket was full and frames had to wait
      schedCapFlushes: 0, // times the bulk queue hit its cap and was sent at once
      schedPeakBytes: 0,
      dataSlices: 0,
    };
  }

  event(message) {
    const stamp = new Date().toISOString().slice(5, 19).replace("T", " ") + "Z";

    this.events.push(`${stamp} ${message}`);

    if (this.events.length > 60) this.events.shift();
  }

  // Where does this Durable Object run? (Cloudflare's own trace endpoint.)
  async detectColo() {
    const started = Date.now();

    try {
      const response = await fetch("https://www.cloudflare.com/cdn-cgi/trace", {
        signal: AbortSignal.timeout(4000),
      });
      const text = await response.text();
      const pick = (key) => (new RegExp(`^${key}=(.*)$`, "m").exec(text) || [])[1] || "";

      this.colo = pick("colo");
      this.coloCountry = pick("loc");
      this.coloProbeMs = Date.now() - started;
      this.event(`running in Cloudflare colo ${this.colo || "?"} (${this.coloCountry || "?"})`);
    } catch {
      this.colo = "unknown";
    }
  }

  connectedCount() {
    return this.slots.filter((s) => s.ws?.readyState === 1).length;
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;

    if (path === "/health") {
      const now = Date.now();
      const perSlot = new Map();
      const perTransport = { ws: 0, xhttp: 0 };

      for (const stream of this.streams.values()) {
        perSlot.set(stream.slot.index, (perSlot.get(stream.slot.index) || 0) + 1);
        perTransport[stream.transport === "xhttp" ? "xhttp" : "ws"]++;
      }

      const connected = this.connectedCount();

      return prettyJson(
        {
          version: "2r12",
          startedAt: new Date(this.started).toISOString(),
          originMode: this.originMode,
          socketDisabledForMs: Math.max(0, this.socketDisabledUntil - now),
          tunnel: connected > 0 ? "connected" : "disconnected",
          tunnelsConnected: connected,
          tunnelsConfigured: this.slots.length,
          tunnels: this.slots.map((s) => ({
            slot: s.index,
            state: s.ws?.readyState === 1 ? "connected" : "disconnected",
            ageSeconds: s.ws ? Math.floor((now - s.connectedAt) / 1000) : 0,
            streams: perSlot.get(s.index) || 0,
            retryInMs: s.nextAttempt ? Math.max(0, s.nextAttempt - now) : 0,
            lastDrop: s.lastDrop,
            paceKB: Math.round((s.paceBytes || PACE_BYTES) / 1024),
            rttMs: s.rttMinMs || 0,
          })),
          streams: this.streams.size,
          streamsByTransport: perTransport,
          origins: {
            ws: describeOrigin(this.env.ORIGIN_URL),
            xhttpPacketUp: describeOrigin(this.env.ORIGIN_XHTTP_URL),
            xhttpMaxPostBytes: this.xhttpMaxPostBytes,
            xhttpPostConcurrency: this.xhttpPostConcurrency,
            xhttpPadding: `${this.xhttpPadMin}-${this.xhttpPadMax}`,
            xhttpPoolSize: this.xhttpPoolSize,
            xhttpPostWindow: Math.round(this.xhttpPostWindow * 10) / 10,
            xhttpPostBytesPerPost: this.stats.xhttpPosts
              ? Math.round(this.stats.xhttpPostBytes / this.stats.xhttpPosts)
              : 0,
            dialEmaMs: Math.round(this.dialEmaMs),
            hedgeNextMs: this.hedgeTimes(),
            note: "xhttp streams need HTTP/2 (ALPN h2) to the origin; padding range must fit the origin's xPaddingBytes",
          },
          pending: [...this.streams.values()].filter((s) => !s.ws).length,
          dialsInFlight: this.inflight,
          uploadCreditHeldBack: this.upDeferred.size,
          uploadQueuedKB: Math.round(
            [...this.streams.values()].reduce(
              (a, st) => a + (st.ws?.buffered ? st.ws.buffered() : 0),
              0
            ) / 1024
          ),
          scheduler: {
            queuedKB: Math.round(this.schedBytes / 1024),
            urgentFrames: this.slots.reduce((a, sl) => a + sl.ctrlQ.length + sl.hiQ.length, 0),
            bulkFrames: this.slots.reduce((a, sl) => a + sl.loQ.length, 0),
            capKB: SCHED_CAP / 1024,
            paceKB: PACE_BYTES / 1024,
            sliceKB: DATA_SLICE / 1024,
          },
          location: {
            colo: this.colo,
            country: this.coloCountry,
            probeMs: this.coloProbeMs,
            doName: this.env.DO_NAME,
            locationHint: this.env.DO_LOCATION_HINT || "(none: created near its first caller)",
            tip: "if rttMinMs on the Go relay's /health is high, try DO_LOCATION_HINT=me (or eeur / weur) with a NEW DO_NAME",
          },
          originPool: {
            size: this.poolSize,
            idleNow: this.pool.length,
            ttlMs: this.poolTtlMs,
            disabledForMs: Math.max(0, this.poolDisabledUntil - now),
            backoffMs: this.poolBackoffMs,
          },
          backlogBytes: this.backlogBytes,
          dialTime: Object.fromEntries(
            HIST_LABELS.map((label, i) => [label, this.dialHist[i]])
          ),
          instanceAgeSeconds: Math.floor((now - this.started) / 1000),
          recentEvents: this.events,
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

    await this.ensureAll();

    const connected = this.connectedCount();

    return new Response(
      connected > 0 ? `connected ${connected}/${this.slots.length}` : "disconnected",
      { status: connected > 0 ? 200 : 503 }
    );
  }

  // --------------------------------------------------------------- tunnels

  async ensureAll() {
    await Promise.all(this.slots.map((slot) => this.ensureSlot(slot)));
  }

  async ensureSlot(slot) {
    if (slot.ws?.readyState === 1) return true;
    if (slot.connecting) return slot.connecting;

    slot.connecting = this.connect(slot).finally(() => {
      slot.connecting = null;
    });

    return slot.connecting;
  }

  async connect(slot) {
    let ws;

    // An attempt is under way: no reconnect is pending any more.
    slot.nextAttempt = 0;

    try {
      if (!this.env.TUNNEL_SECRET || this.env.TUNNEL_SECRET.length < 32) {
        throw new Error("Tunnel secret must contain at least 32 characters");
      }

      const tunnelURL = new URL(this.env.TUNNEL_URL);
      const originURL = new URL(this.env.ORIGIN_URL);
      const xhttpOriginURL = new URL(this.env.ORIGIN_XHTTP_URL);

      if (
        [tunnelURL, originURL, xhttpOriginURL].some(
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
            "X-Tunnel-Version": TUNNEL_VERSION,
            "X-Tunnel-Slot": String(slot.index),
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
      slot.ws = ws;
      slot.connectedAt = Date.now();
      slot.lastRx = slot.connectedAt;

      ws.addEventListener("message", (event) => {
        if (slot.ws !== ws) return;

        slot.lastRx = Date.now();
        this.stats.tunnelMessagesIn++;

        const frame = decodeFrame(event.data);

        if (!frame) {
          this.stats.malformed++;
          this.dropSlot(slot, ws, "malformed frame");
          return;
        }

        this.handleFrame(slot, frame);
      });

      ws.addEventListener("close", (event) => {
        const code = event && event.code !== undefined ? event.code : "?";
        const why = event && event.reason ? `: ${event.reason}` : "";

        this.dropSlot(slot, ws, `closed by peer (code ${code}${why})`);
      });

      ws.addEventListener("error", (event) => {
        const why = event && event.message ? `: ${event.message}` : "";

        this.dropSlot(slot, ws, `socket error${why}`);
      });

      ws.accept();

      this.startHeartbeat();
      this.stats.tunnelConnects++;
      this.event(`tunnel ${slot.index} connected`);

      // No reconnect pending for this slot any more.
      if (this.slots.some((s) => !s.ws && s.nextAttempt)) {
        this.armAlarm();
      } else if (this.alarmAt) {
        this.alarmAt = 0;
        this.state.waitUntil(
          this.state.storage.deleteAlarm().catch(() => {})
        );
      }

      return true;
    } catch (error) {
      slot.lastDrop = `connect failed: ${error.message}`;
      this.event(`tunnel ${slot.index} connect failed: ${error.message}`);
      console.warn(`Tunnel ${slot.index} connection failed:`, error.message);

      if (ws && slot.ws === ws) {
        this.dropSlot(slot, ws, `connect error: ${error.message}`);
      } else {
        this.scheduleReconnect(slot);
      }

      return false;
    }
  }

  scheduleReconnect(slot) {
    if (slot.nextAttempt) return; // already pending

    // Jitter avoids synchronized retries; the cap protects the limits.
    const base = slot.reconnectDelay;
    const delay = Math.round(base * (0.75 + Math.random() * 0.5));

    slot.reconnectDelay = Math.min(base * 2, RECONNECT_MAX_MS);
    slot.nextAttempt = Date.now() + delay;

    this.armAlarm();
  }

  // One Durable Object alarm serves all tunnels: it is set to the earliest
  // pending reconnect time.
  armAlarm() {
    let next = 0;

    for (const slot of this.slots) {
      if (!slot.ws && slot.nextAttempt) {
        next = next ? Math.min(next, slot.nextAttempt) : slot.nextAttempt;
      }
    }

    if (!next || next === this.alarmAt) return;

    this.alarmAt = next;

    this.state.waitUntil(
      this.state.storage.setAlarm(next).catch((error) => {
        this.alarmAt = 0;
        console.error("Could not schedule reconnect:", error.message);
      })
    );
  }

  async alarm() {
    this.alarmAt = 0;

    const now = Date.now();

    const due = this.slots.filter(
      (s) => !s.ws && !s.connecting && s.nextAttempt && s.nextAttempt <= now + 50
    );

    await Promise.all(due.map((slot) => this.ensureSlot(slot)));

    this.armAlarm();
  }

  startHeartbeat() {
    if (this.heartbeat !== null || !HEARTBEAT_MS) return;

    this.heartbeat = setInterval(() => {
      const now = Date.now();
      let any = false;

      for (const slot of this.slots) {
        const ws = slot.ws;
        if (!ws) continue;

        any = true;

        if (now - slot.lastRx > DEAD_AFTER_MS) {
          this.stats.deadTunnels++;
          this.dropSlot(slot, ws, "heartbeat timeout");
          continue;
        }

        slot.pingAt = now;
        const ts = new Uint8Array(8);
        // uint64 nanoseconds, same format the Go relay uses, so either
        // side's ping measures correctly when echoed.
        new DataView(ts.buffer).setBigUint64(0, BigInt(now) * 1000000n);
        this.sendOn(slot, PING, 0, ts);
      }

      if (!any) this.stopHeartbeat();
    }, HEARTBEAT_MS);
  }

  stopHeartbeat() {
    if (this.heartbeat !== null) {
      clearInterval(this.heartbeat);
      this.heartbeat = null;
    }
  }

  dropSlot(slot, ws, reason = "unknown") {
    // Ignore late events from a replaced tunnel.
    if (slot.ws !== ws) return;

    slot.lastDrop = `${reason} @ ${new Date().toISOString()}`;
    this.stats.tunnelDrops++;
    this.event(
      `tunnel ${slot.index} dropped after ${Math.round((Date.now() - slot.connectedAt) / 1000)} s: ${reason}`
    );
    slot.ws = null;
    closeSocket(ws);
    this.discardQueued(slot);

    // Only the streams riding on this tunnel die; the others keep running.
    for (const [id, stream] of [...this.streams]) {
      if (stream.slot === slot) this.closeStream(id, false);
    }

    // Only reset the backoff if the tunnel was actually stable.
    if (Date.now() - slot.connectedAt >= STABLE_MS) {
      slot.reconnectDelay = RECONNECT_MIN_MS;
    }

    this.scheduleReconnect(slot);
  }

  // Queue one frame for Go. Urgent frames (control frames, the first bytes of a
  // stream) are written before bulk ones; see pump(). `stream` is only needed
  // for a CLOSE sent after the stream was removed from this.streams.
  //
  // payload defaults to empty: PING, PONG, READY and CLOSE all carry none.
  sendOn(slot, type, id, payload = new Uint8Array(0), stream) {
    const ws = slot.ws;

    if (!ws || ws.readyState !== 1) return false;

    const info = stream || (id ? this.streams.get(id) : null);

    let high = true;
    let ctrl = type !== DATA && type !== CLOSE;

    if (type === DATA && info) {
      high = info.downSent + payload.byteLength <= YOUNG_DOWN_BYTES;
      info.downSent += payload.byteLength;
      info.lastDownHigh = high;
    } else if (type === CLOSE && info) {
      // A CLOSE must not overtake the stream's own bulk data.
      high = info.lastDownHigh !== false;
      ctrl = false;
    }

    const total = 9 + payload.byteLength;

    if (!high) {
      // Bounded memory: past the cap the whole bulk queue is sent at once
      // (order kept), which is how big downloads were always handled.
      if (this.schedBytes + total > SCHED_HARD_CAP_BYTES) {
        this.stats.schedCapFlushes++;
        this.drainSlot(slot, true);
      } else if (this.schedBytes + total > SCHED_CAP) {
        // Soft cap: drain urgent frames now, keep bulk paced. Force-flushing
        // the whole bulk queue (24 MB) into the socket buffer is what froze
        // interactive traffic during big downloads.
        this.drainSlot(slot, false);
      }
    }

    const queue = ctrl ? slot.ctrlQ : high ? slot.hiQ : slot.loQ;

    // A big DATA frame is sliced so a young stream's frame can be written
    // between the slices instead of waiting for the whole frame on a slow
    // uplink (512 KB on 10 Mbit/s is ~400 ms of blocked interactive traffic).
    // Every slice of one payload goes to the same queue, or they reorder.
    if (type === DATA && payload.byteLength > DATA_SLICE) {
      for (let off = 0; off < payload.byteLength; off += DATA_SLICE) {
        const part = payload.subarray(off, Math.min(off + DATA_SLICE, payload.byteLength));
        const frame = encodeFrame(DATA, id, part);

        queue.push(frame);
        this.schedBytes += frame.byteLength;
        this.stats.dataSlices++;
      }
    } else {
      const frame = encodeFrame(type, id, payload);

      queue.push(frame);
      this.schedBytes += frame.byteLength;
    }

    if (this.schedBytes > this.stats.schedPeakBytes) {
      this.stats.schedPeakBytes = this.schedBytes;
    }

    this.pump(slot);

    return true;
  }

  // Write queued frames while the socket's own buffer is shallow. Urgent first.
  pump(slot) {
    this.drainSlot(slot, false);
  }

  drainSlot(slot, force) {
    const ws = slot.ws;

    if (!ws) {
      this.discardQueued(slot);
      return;
    }

    // Adapt this tunnel's socket-buffer target to the bandwidth-delay product:
    // keep roughly (1.2 x RTT + 30 ms) worth of measured rate in flight,
    // clamped 128 KB - 2 MB. The floor stays well under a collapsed cwnd so
    // bulk cannot bury interactive frames; the ceiling stops a fast path from
    // queueing a megabyte of latency.
    {
      const now = Date.now();

      if (!slot.paceAt) {
        slot.paceAt = now;
        slot.paceSent = 0;
      } else if (now - slot.paceAt >= 200 && slot.paceSent > 0) {
        const rate = slot.paceSent / ((now - slot.paceAt) / 1000);
        const rttSec = (slot.rttMinMs || 150) / 1000;

        slot.paceBytes = Math.min(
          PACE_CEIL,
          Math.max(PACE_FLOOR, Math.round(rate * (rttSec * 1.2 + 0.03)))
        );
        slot.paceAt = now;
        slot.paceSent = 0;
      }
    }

    while (slot.ctrlQ.length > 0 || slot.hiQ.length > 0 || slot.loQ.length > 0) {
      // Bulk guarantee: after 256 KB of urgent DATA, one bulk frame goes
      // through, so a continuous stream of young objects cannot starve a
      // download into chunk-by-chunk bursts.
      const serveLo =
        slot.loQ.length > 0 &&
        (slot.hiQ.length === 0 || slot.hiBytesSinceLo >= 256 * 1024);
      const fromHi = !serveLo && slot.hiQ.length > 0;
      const fromCtrl = !serveLo && !fromHi && slot.ctrlQ.length > 0;

      const buffered = ws.bufferedAmount;

      // hiQ keeps a much higher ceiling but is no longer unbounded: twenty
      // young streams each pushing 512 KB would otherwise bury everything in
      // a socket whose cwnd is a few KB.
      const limit =
        fromCtrl || fromHi ? Math.max(slot.paceBytes, HI_PACE_FLOOR) : slot.paceBytes;

      if (!force && typeof buffered === "number" && buffered >= limit) {
        this.stats.schedPaced++;
        this.schedulePump(slot);
        return;
      }

      const frame = fromCtrl
        ? slot.ctrlQ.shift()
        : fromHi
          ? slot.hiQ.shift()
          : slot.loQ.shift();
      if (fromHi) slot.hiBytesSinceLo += frame.byteLength;
      else if (serveLo) slot.hiBytesSinceLo = 0;

      this.schedBytes -= frame.byteLength;

      try {
        ws.send(frame);
        slot.paceSent += frame.byteLength;
        this.stats.tunnelMessagesOut++;
      } catch {
        this.dropSlot(slot, ws, "send failed");
        return;
      }
    }

    const buffered = ws.bufferedAmount;

    if (typeof buffered === "number" && buffered > this.stats.tunnelBufferedPeak) {
      this.stats.tunnelBufferedPeak = buffered;
    }
  }

  schedulePump(slot) {
    if (slot.pumpTimer !== null) return;

    slot.pumpTimer = setTimeout(() => {
      slot.pumpTimer = null;
      this.pump(slot);
    }, PACE_MS);
  }

  discardQueued(slot) {
    for (const queue of [slot.ctrlQ, slot.hiQ, slot.loQ]) {
      while (queue.length > 0) this.schedBytes -= queue.shift().byteLength;
    }

    if (slot.pumpTimer !== null) {
      clearTimeout(slot.pumpTimer);
      slot.pumpTimer = null;
    }
  }

  handleFrame(slot, { type, id, payload }) {
    switch (type) {
      case OPEN: {
        // v6: payload is one transport byte (1 = ws, 2 = xhttp packet-up).
        // Empty payload (v5 and older Go) means ws.
        const transport = payload.byteLength && payload[0] === 2 ? "xhttp" : "ws";

        this.openStream(id, slot, transport);
        break;
      }

      case DATA: {
        const stream = this.streams.get(id);
        if (!stream || stream.slot !== slot) return;

        if (!stream.ws) {
          // Pipelined data that arrived while the origin is still dialing.
          if (stream.pendingBytes + payload.byteLength > MAX_PENDING_BYTES) {
            this.closeStream(id, true);
          } else {
            stream.pending.push(payload);
            stream.pendingBytes += payload.byteLength;
          }
        } else if (this.writeOrigin(id, stream, payload)) {
          // XHTTP packets are credited by XhttpOrigin when their POST
          // completes (onUploadAck), not when they are queued here.
          if (!stream.creditOnAck) this.noteUploaded(id, stream, payload.byteLength);
        }

        break;
      }

      case CLOSE: {
        const stream = this.streams.get(id);

        if (!stream || stream.slot !== slot) {
          this.stats.unknownCloses++;
          break;
        }

        // Never echo a remote CLOSE.
        this.closeStream(id, false);
        break;
      }

      case WINDOW: {
        const stream = this.streams.get(id);
        if (!stream || stream.slot !== slot) return;

        this.stats.windowFramesIn++;

        const credit = new DataView(
          payload.buffer,
          payload.byteOffset,
          payload.byteLength
        ).getUint32(0);

        stream.credit += credit;
        this.flushDown(id, stream);
        break;
      }

      case PING:
        // Echo the timestamp payload (v7) so the peer measures its own ping.
        this.sendOn(slot, PONG, 0, payload);
        break;

      case PONG: {
        let sentAt = slot.pingAt;
        if (payload.byteLength === 8) {
          sentAt =
            Number(
              new DataView(
                payload.buffer,
                payload.byteOffset,
                payload.byteLength
              ).getBigUint64(0) / 1000000n
            ) || slot.pingAt;
        }
        if (sentAt) {
          const rtt = Date.now() - sentAt;
          slot.pingAt = 0;
          if (rtt >= 0 && rtt < 30000) {
            if (!slot.rttMinMs || rtt < slot.rttMinMs) {
              slot.rttMinMs = rtt;
            } else {
              slot.rttMinMs = Math.round(slot.rttMinMs + (rtt - slot.rttMinMs) * 0.05);
            }
          }
        }
        break;
      }

      default:
        this.stats.malformed++;
        this.dropSlot(slot, slot.ws, "unexpected frame");
    }
  }

  // ---------------------------------------------------------------- origin

  // Which way attempt number `attemptNo` of this stream should dial.
  pickMode(attemptNo, stream) {
    if (stream?.transport === "xhttp") return "xhttp";
    if (this.originMode === "fetch") return "fetch";
    if (this.originMode === "socket") return "socket";

    // auto: first attempt over a raw socket, every hedge/retry over fetch()
    return attemptNo === 1 && Date.now() >= this.socketDisabledUntil
      ? "socket"
      : "fetch";
  }

  noteSocketResult(success) {
    if (success) {
      this.socketFailStreak = 0;
      return;
    }

    this.stats.socketDialFailures++;

    if (this.originMode !== "auto") return;

    // Typically "cannot connect to a Cloudflare address": stop trying for a while.
    if (++this.socketFailStreak >= 3) {
      this.socketFailStreak = 0;
      this.socketDisabledUntil = Date.now() + 10 * 60 * 1000;
    }
  }

  async dialOnce(mode, signal, stream) {
    if (mode === "xhttp") {
      this.stats.xhttpDials++;

      const origin = await openXhttpOrigin(
        this.env.ORIGIN_XHTTP_URL,
        {
          maxPostBytes: this.xhttpMaxPostBytes,
          postConcurrency: () => Math.max(1, Math.round(this.xhttpPostWindow)),
          padMin: this.xhttpPadMin,
          padMax: this.xhttpPadMax,
          coalesceMs: this.xhttpCoalesceMs,
        },
        signal
      );

      origin.onPostResult = (ok, bytes) => {
        if (ok) {
          this.stats.xhttpPosts++;
          this.stats.xhttpPostBytes += bytes;
        } else {
          this.stats.xhttpPostFailures++;
        }
      };

      return origin;
    }

    if (mode === "socket") {
      this.stats.socketDials++;

      const connect = await getConnect();

      return openRawOrigin(
        connect,
        this.env.ORIGIN_URL,
        this.env.ORIGIN_CONNECT_HOST,
        signal
      );
    }

    this.stats.fetchDials++;

    const response = await fetch(this.env.ORIGIN_URL, {
      headers: { Upgrade: "websocket" },
      redirect: "manual",
      signal,
    });

    if (response.status !== 101 || !response.webSocket) {
      await discard(response);
      throw new Error(`Origin upgrade returned HTTP ${response.status}`);
    }

    return new FetchOrigin(response.webSocket);
  }

  // ---- warm pool ----

  poolSizeFor(transport) {
    return transport === "xhttp" ? this.xhttpPoolSize : this.poolSize;
  }

  poolWarmingFor(transport) {
    return transport === "xhttp" ? this.poolWarmingXhttp : this.poolWarming;
  }

  poolActive(transport = "ws") {
    return this.poolSizeFor(transport) > 0 && Date.now() >= this.poolDisabledUntil;
  }

  // Self-protection: the pool must never make things worse. If pooled sockets
  // keep failing right after they were handed out, switch it off for a while -
  // but only on real evidence, because a false disable costs a cold TLS dial on
  // every stream until it expires.
  poolOutcome(bad) {
    this.poolOutcomes.push(bad ? 1 : 0);

    if (this.poolOutcomes.length > 24) this.poolOutcomes.shift();

    if (bad) {
      this.stats.poolBad = (this.stats.poolBad || 0) + 1;
      this.poolGoodStreak = 0;
    } else {
      this.poolGoodStreak++;
    }
    // TTL is fixed (20 s): adapting it from idle-death ratios ratcheted it
    // to 1.2 s because self-initiated expiry closes counted as deaths.

    const failures = this.poolOutcomes.reduce((a, b) => a + b, 0);

    // 3 of 20 (15%) is ordinary noise; 6 of 24 (25%) is a real problem.
    if (failures >= 6) {
      this.disablePool(`${failures} of the last ${this.poolOutcomes.length} pooled sockets failed right after use`);
    }
  }

  disablePool(reason) {
    if (Date.now() < this.poolDisabledUntil) return; // already off

    const forMs = this.poolBackoffMs;

    this.poolDisabledUntil = Date.now() + forMs;
    this.poolBackoffMs = Math.min(10 * 60 * 1000, Math.round(this.poolBackoffMs * 2));
    this.poolOutcomes = [];
    this.stats.poolDisabled = (this.stats.poolDisabled || 0) + 1;
    this.event(`origin pool switched off for ${Math.round(forMs / 1000)} s: ${reason}`);

    for (const entry of [...this.pool]) { entry.retiring = true; entry.origin.close(); }
    this.pool = [];
  }

  // A fresh idle socket of this transport, or null. Newest first; dead or
  // old ones of that transport are dropped (the other transport's entries
  // are left for the pool timer).
  takePooled(transport = "ws") {
    const now = Date.now();

    if (!this.poolActive(transport)) return null;

    // FIFO: oldest first. LIFO reliably expired the oldest entries unused.
    for (let i = 0; i < this.pool.length; i++) {
      if (this.pool[i].transport !== transport) continue;

      const entry = this.pool[i];
      this.pool.splice(i, 1);

      if (entry.origin.readyState === 1 && now - entry.born < this.poolTtlMs) {
        entry.origin.onMessage = null;
        entry.origin.onClose = null;
        entry.origin.pooled = true;
        return entry.origin;
      }

      this.stats.poolExpired++;
      entry.retiring = true; // self-initiated: not an idle death
      entry.origin.close();
      i--; // entries shifted; keep scanning this transport
    }

    return null;
  }

  poolRemove(entry) {
    const at = this.pool.indexOf(entry);

    if (at >= 0) this.pool.splice(at, 1);
  }

  // Keeps idle sockets of one transport ready, but only while streams are
  // being opened: an idle tunnel makes no extra connections.
  refillPool(transport = "ws") {
    if (!this.poolActive(transport) || this.connectedCount() === 0) return;
    // Only the transport actually in use: refilling both every second was
    // most of the 22k pool dials.
    if (Date.now() - (this.lastOpenAtByTransport[transport] || 0) > 5000) return;

    const idle = this.pool.filter((e) => e.transport === transport).length;
    const want = this.poolSizeFor(transport) - idle - this.poolWarmingFor(transport);

    for (let i = 0; i < want; i++) {
      if (transport === "xhttp") this.poolWarmingXhttp++;
      else this.poolWarming++;

      this.state.waitUntil(this.warmOne(transport));
    }
  }

  async warmOne(transport = "ws") {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);

    try {
      this.stats.poolDials++;

      const origin = await this.dialOnce(
        transport === "xhttp" ? "xhttp" : "fetch",
        controller.signal,
        null
      );

      // The pool was switched off while this socket was being dialed.
      if (!this.poolActive(transport)) {
        origin.discard();
        return;
      }

      const entry = { origin, born: Date.now(), transport };

      // Idle sockets must not talk, and a close while idle takes them out.
      origin.onMessage = () => {
        this.stats.poolUnsolicited++;
        this.poolRemove(entry);
        origin.close();
      };

      origin.onClose = () => {
        this.poolRemove(entry);
        if (entry.retiring) return; // we closed it (expiry/disable): not a death
        this.stats.poolDiedIdle++;
      };

      origin.start(); // so close events are delivered while idle
      this.pool.push(entry);
    } catch {
      this.stats.poolDialFailures++;
    } finally {
      clearTimeout(timer);

      if (transport === "xhttp") this.poolWarmingXhttp--;
      else this.poolWarming--;
    }
  }

  startPoolTimer() {
    if (this.poolTimer !== null || (this.poolSize === 0 && this.xhttpPoolSize === 0)) return;

    this.poolTimer = setInterval(() => { // expiry only; refill is demand-driven
      const now = Date.now();

      for (const entry of [...this.pool]) {
        if (entry.origin.readyState !== 1 || now - entry.born >= this.poolTtlMs) {
          this.poolRemove(entry);
          this.stats.poolExpired++;
          entry.retiring = true;
          entry.origin.close();
        }
      }

      if (now - this.lastOpenAt > this.poolDemandMs) {
        // No streams for a while: let the pool run dry and stop the timer.
        if (this.pool.length === 0 && this.poolWarming === 0 && this.poolWarmingXhttp === 0) {
          clearInterval(this.poolTimer);
          this.poolTimer = null;
        }

        return;
      }

      this.refillPool("ws"); // no-ops unless that transport opened recently
      this.refillPool("xhttp");
    }, 5000);
  }

  // Resolves with an origin connection (not started yet), or null.
  // Attempts start at 0 ms and at the adaptive hedge times (if nothing connected
  // yet); a fast failure starts the next attempt immediately. The first
  // attempt to connect wins and the rest are cancelled or closed.
  dialOrigin(stream) {
    // Warm pool (per transport): pre-opened WS sockets / XHTTP GETs.
    if (this.poolActive(stream.transport)) {
      const pooled = this.takePooled(stream.transport);

      if (pooled) {
        this.stats.poolHits++;
        this.refillPool(stream.transport);
        return Promise.resolve(pooled);
      }

      this.stats.poolMisses++;
    }

    return new Promise((resolve) => {
      const attempts = [];
      const timers = [];
      let done = false;
      let started = 0;
      let failed = 0;

      const settle = (origin, attemptNo, mode, countFailure = true) => {
        if (done) return false;
        done = true;

        for (const timer of timers) clearTimeout(timer);

        // Only cancel attempts still dialing (never touch the winner).
        for (const attempt of attempts) {
          if (!attempt.finished) attempt.controller.abort();
        }

        if (origin) {
          this.stats.dialWins[attemptNo - 1]++;
          this.stats.dialWinsByMode[mode]++;
        } else if (countFailure) {
          this.stats.originDialsFailedFinal++;
        }

        resolve(origin);
        return true;
      };

      const launch = () => {
        if (done || started >= ORIGIN_DIAL_ATTEMPTS) return;

        started++;
        const attemptNo = started;
        const mode = this.pickMode(attemptNo, stream);

        if (attemptNo > 1) this.stats.hedgedDials++;

        const attempt = { controller: new AbortController(), finished: false };
        attempts.push(attempt);

        this.inflight++;
        if (this.inflight > this.stats.dialsInFlightPeak) {
          this.stats.dialsInFlightPeak = this.inflight;
        }

        const end = () => {
          if (!attempt.finished) {
            attempt.finished = true;
            this.inflight--;
          }
        };

        (async () => {
          try {
            const origin = await this.dialOnce(mode, attempt.controller.signal, stream);

            end();

            if (mode === "socket") this.noteSocketResult(true);

            // Lost the race (or the stream was cancelled): don't leak it.
            if (!settle(origin, attemptNo, mode)) origin.discard();
          } catch (error) {
            end();

            if (done) return;

            failed++;
            this.stats.originDialFailures++;
            this.stats.lastDialError = `${mode}: ${String(error?.message || error)}`;

            if (mode === "socket") this.noteSocketResult(false);

            if (started < ORIGIN_DIAL_ATTEMPTS) {
              launch(); // fast failure: try again right away
            } else if (failed >= started) {
              settle(null, 0, mode);
            }
          }
        })();
      };

      stream.abortDial = () => settle(null, 0, "fetch", false);

      for (const ms of this.hedgeTimes()) {
        timers.push(setTimeout(launch, ms));
      }

      timers.push(setTimeout(() => settle(null, 0, "fetch"), ORIGIN_DIAL_TIMEOUT_MS));

      launch();
    });
  }

  // Adaptive hedge timers from the learned dial latency. The EMA tracks a
  // *successful* dial, which for a cold origin includes the TLS handshake
  // (~3 RTT). Hedging at 0.75x of it fired before the first attempt could
  // realistically finish: dialWins was [1142, 2, 0].
  hedgeTimes() {
    const h1 = Math.min(800, Math.max(250, Math.round(this.dialEmaMs * 1.6)));
    const h2 = h1 + Math.min(1600, Math.max(500, Math.round(this.dialEmaMs * 2.4)));

    return [h1, h2];
  }

  observeDial(ms) {
    this.dialEmaMs = Math.round(this.dialEmaMs * 0.8 + ms * 0.2);

    let i = 0;

    while (i < HIST_BOUNDS.length && ms >= HIST_BOUNDS[i]) i++;

    this.dialHist[i]++;
  }

  openStream(id, slot, transport = "ws") {
    if (this.streams.has(id)) return;

    if (this.streams.size >= MAX_STREAMS || !slot.ws) {
      this.sendOn(slot, CLOSE, id);
      return;
    }

    const stream = {
      slot,
      transport, // "ws" (ORIGIN_URL) or "xhttp" (packet-up ORIGIN_XHTTP_URL)
      tunnel: slot.ws,
      ws: null, // the origin connection once dialed
      bp: false, // true when the origin supports real backpressure
      pending: [],
      pendingBytes: 0,
      abortDial: null,
      opened: Date.now(),
      credit: INITIAL_WINDOW,
      outQueue: [],
      outHead: 0,
      outBytes: 0,
      upOwed: 0, // upload bytes handed to the origin, not yet credited to Go
      upFlushTimer: null, // pending tail-flush of small upOwed (see noteUploaded)
      creditOnAck: false, // xhttp: credit arrives via onUploadAck (POST done)
      downSent: 0, // bytes of this stream handed to the scheduler so far
      lastDownHigh: true, // priority class of the stream's last DATA frame
      pooledAt: 0,
      gotDown: false,
    };

    this.streams.set(id, stream);
    this.stats.opens++;
    this.lastOpenAt = Date.now();
    this.lastOpenAtByTransport[transport] = this.lastOpenAt;
    this.startPoolTimer();

    // Throttled: refilling on every single open made the pool churn origin
    // sessions that were never used.
    if (Date.now() - this.lastRefillAt > 200) {
      this.lastRefillAt = Date.now();
      this.refillPool(transport);
    }

    this.state.waitUntil(this.bindOrigin(id, stream));
  }

  async bindOrigin(id, stream, startAttempt = 0) {
    for (let attempt = startAttempt; ; attempt++) {
      const { slot, tunnel } = stream;

      stream.ws = null;
      const origin = await this.dialOrigin(stream);

      stream.abortDial = null;

      // Stream cancelled (or its tunnel replaced) while we were dialing.
      if (this.streams.get(id) !== stream || slot.ws !== tunnel) {
        if (origin) origin.discard();

        if (this.streams.get(id) === stream) {
          this.closeStream(id, true);
        }

        return;
      }

      if (!origin) {
        // One jittered re-dial before failing the user's stream: a transient
        // origin 503 otherwise surfaces as a hung-then-retried app request.
        if (attempt < 1 && this.streams.get(id) === stream) {
          await new Promise((r) => setTimeout(r, 100 + Math.random() * 200));
          if (this.streams.get(id) === stream) continue;
        }
        this.closeStream(id, true);
        return;
      }

      // Cold dials only: pool hits (~0 ms) polluted the EMA to 5 ms and
      // pinned hedge timers at their floors.
      if (!origin.pooled) this.observeDial(Date.now() - stream.opened);

      stream.ws = origin;
      stream.pooledAt = origin.pooled ? Date.now() : 0;
      stream.gotDown = false;

      let retrying = false;

      if (origin.kind === "xhttp") {
        // Credit on enqueue, bounded by UP_LOW_WATER queued+inflight in
        // grantUp. r11 credited only on POST completion, clocking Go's
        // window by origin POST latency + tunnel RTT.
        stream.creditOnAck = false;
        origin.onUploadAck = null;
      }

      origin.onMessage = (data) => {
        if (this.streams.get(id) !== stream || slot.ws !== tunnel) return;

        this.stats.originMessagesIn++;

        if (!stream.gotDown) {
          stream.gotDown = true;
          if (stream.pooledAt) this.poolOutcome(false);

          // The origin is really talking: the pipelined bytes are consumed and
          // a retry would duplicate them.
          stream.pending = [];
          stream.pendingBytes = 0;
        }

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

        this.pushDown(id, stream, bytes);
      };

      origin.onClose = () => {
        if (this.streams.get(id) !== stream || retrying) return;

        // A pooled socket the origin killed before it sent anything: the pool
        // handed out a corpse. Re-dial instead of failing the user's request.
        if (stream.pooledAt && !stream.gotDown && Date.now() - stream.pooledAt < 1500 && attempt < 2) {
          stream.pooledAt = 0;
          this.poolOutcome(true);
          retrying = true;
          this.stats.poolRetries++;

          // `pending` was not consumed, so the request bytes are still here and
          // are re-flushed by the next bind. Data arriving meanwhile re-queues.
          stream.ws = null;
          this.state.waitUntil(this.bindOrigin(id, stream, attempt + 1));
          return;
        }

        this.closeStream(id, true);
      };

      origin.start();

      // Tell Go this stream has real backpressure: it will then hand out credit
      // only once the user really has the data. Must come before READY.
      if (origin.supportsBackpressure) {
        stream.bp = true;
        this.stats.bpStreams++;

        if (!this.sendOn(slot, FLAGS, id, new Uint8Array([FLAG_BACKPRESSURE]))) return;
      }

      // Tells Go the origin is connected (Go may already have sent the first
      // bytes, which were buffered in `pending`).
      if (!this.sendOn(slot, READY, id)) return;

      let flushed = 0;

      for (const bytes of stream.pending) {
        if (!this.writeOrigin(id, stream, bytes)) break;
        flushed += bytes.byteLength;
      }

      if (stream.gotDown) {
        stream.pending = [];
        stream.pendingBytes = 0;
      }

      if (flushed > 0 && !stream.creditOnAck) this.noteUploaded(id, stream, flushed);

      return;
    }
  }

  // ---- upload credit (user -> origin) ----

  // Data of this stream has been handed to the origin socket: give Go credit
  // for it, unless the origin socket is congested.
  noteUploaded(id, stream, bytes) {
    stream.upOwed += bytes;
    this.grantUp(id, stream, false);

    // Tail flush: a final fragment below UP_GRANT_MIN would otherwise wait for
    // more upload data that may never arrive, leaving Go's upload window
    // permanently short by that amount for this stream.
    if (stream.upOwed > 0 && stream.upOwed < UP_GRANT_MIN && !stream.upFlushTimer) {
      stream.upFlushTimer = setTimeout(() => {
        stream.upFlushTimer = null;

        if (this.streams.get(id) === stream) this.grantUp(id, stream, true);
      }, UP_TAIL_MS);
    }
  }

  grantUp(id, stream, force) {
    if (stream.upOwed <= 0 || !stream.ws) return;
    if (!force && stream.upOwed < UP_GRANT_MIN) return;

    const buffered = stream.ws.buffered();

    if (buffered > this.stats.upBufferedPeak) this.stats.upBufferedPeak = buffered;

    if (buffered > UP_LOW_WATER) {
      // The origin is not taking data as fast as it arrives: hold the credit
      // back, so Go stops sending (and the phone gets TCP backpressure).
      if (!this.upDeferred.has(id)) {
        this.upDeferred.set(id, stream);
        this.stats.upDeferrals++;
        this.startUpTimer();
      }

      return;
    }

    const owed = stream.upOwed;
    stream.upOwed = 0;
    this.upDeferred.delete(id);

    if (stream.upFlushTimer) {
      clearTimeout(stream.upFlushTimer);
      stream.upFlushTimer = null;
    }

    const payload = new Uint8Array(4);
    new DataView(payload.buffer).setUint32(0, Math.min(owed, 0xffffffff));

    this.stats.upWindowFramesOut++;
    this.sendOn(stream.slot, WINDOW, id, payload);
  }

  startUpTimer() {
    if (this.upTimer !== null) return;

    this.upTimer = setInterval(() => this.tickUp(), UP_POLL_MS);
  }

  tickUp() {
    for (const [id, stream] of [...this.upDeferred]) {
      if (this.streams.get(id) !== stream) {
        this.upDeferred.delete(id);
        continue;
      }

      this.grantUp(id, stream, true);
    }

    if (this.upDeferred.size === 0 && this.upTimer !== null) {
      clearInterval(this.upTimer);
      this.upTimer = null;
    }
  }

  // Origin -> Go. Sends right away while the stream has credit and nothing is
  // waiting; otherwise the data waits in the stream's own queue (and, for a
  // socket origin, the socket is paused so the origin itself slows down).
  pushDown(id, stream, bytes) {
    const length = bytes.byteLength;

    if (stream.outHead === stream.outQueue.length && stream.credit > 0) {
      stream.credit -= length;
      this.sendOn(stream.slot, DATA, id, bytes);

      if (stream.credit <= 0) stream.ws.pause();

      return;
    }

    if (
      stream.outBytes + length > MAX_STREAM_BACKLOG ||
      this.backlogBytes + length > MAX_TOTAL_BACKLOG
    ) {
      // Too much is waiting here. Do NOT close the stream (that is what made
      // downloads fail): hand everything over, in order, and let the Go relay
      // (which has disk to spare) do the waiting.
      this.stats.backlogBypass++;
      this.flushDown(id, stream, true);

      if (this.streams.get(id) !== stream) return;

      stream.credit -= length;
      this.sendOn(stream.slot, DATA, id, bytes);
      return;
    }

    stream.outQueue.push(bytes);
    stream.outBytes += length;
    this.backlogBytes += length;

    if (this.backlogBytes > this.stats.backlogPeakBytes) {
      this.stats.backlogPeakBytes = this.backlogBytes;
    }

    stream.ws.pause();
  }

  flushDown(id, stream, force = false) {
    while (
      stream.outHead < stream.outQueue.length &&
      (force || stream.credit > 0) &&
      this.streams.get(id) === stream
    ) {
      const bytes = stream.outQueue[stream.outHead];
      stream.outQueue[stream.outHead++] = null;

      stream.outBytes -= bytes.byteLength;
      this.backlogBytes -= bytes.byteLength;
      stream.credit -= bytes.byteLength;

      if (!this.sendOn(stream.slot, DATA, id, bytes)) return;
    }

    if (stream.outHead === stream.outQueue.length) {
      stream.outQueue = [];
      stream.outHead = 0;
    } else if (stream.outHead > 256) {
      stream.outQueue = stream.outQueue.slice(stream.outHead);
      stream.outHead = 0;
    }

    // Queue empty and credit available: let the origin talk again.
    if (
      stream.ws &&
      stream.outHead === stream.outQueue.length &&
      stream.credit > 0 &&
      this.streams.get(id) === stream
    ) {
      stream.ws.resume();
    }
  }

  writeOrigin(id, stream, bytes) {
    if (this.streams.get(id) !== stream || !stream.ws) {
      return false;
    }

    try {
      stream.ws.send(bytes);
      this.stats.originMessagesOut++;

      const buffered = stream.ws.ws?.bufferedAmount;

      if (typeof buffered === "number" && buffered > this.stats.originBufferedPeak) {
        this.stats.originBufferedPeak = buffered;
      }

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

    this.backlogBytes -= stream.outBytes;
    stream.outBytes = 0;
    stream.outQueue = [];
    stream.outHead = 0;
    this.upDeferred.delete(id);

    if (stream.upFlushTimer) {
      clearTimeout(stream.upFlushTimer);
      stream.upFlushTimer = null;
    }

    if (stream.abortDial) stream.abortDial();

    if (stream.ws) stream.ws.close();
    this.stats.closes++;

    if (notify) {
      this.sendOn(stream.slot, CLOSE, id, undefined, stream);
    }
  }
}
