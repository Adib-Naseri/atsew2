// Protocol v2 frames, tunnel handshake v6.  (Worker revision 10)
//
// Revision 10 - throughput/interactivity repair (r9 regression fixes, from
// live /health evidence: paceKB pinned at the 32 KB floor on every tunnel,
// per-stream credit windows stuck at their 512 KB floor):
//  - Tunnel pacing is BDP-based now: urgent hiQ frames (READY/WINDOW/PONG,
//    young-stream data) bypass the socket-buffer limit entirely; only bulk
//    loQ frames are paced, to clamp(rate x (1.5xRTT + 50ms), 512KB, 4MB)
//    using heartbeat-measured RTT. (r9 paced everything at 20ms-of-rate
//    with a 32KB floor measured while throttled - a self-locking ceiling
//    that also froze interactive traffic behind bulk downloads.)
//  - Per-stream credit window 512KB -> 2MB (matches Go initialWindow).
//  - XHTTP POSTs capped at 64KB by default (was 1MB): upload credit cycles
//    in milliseconds instead of waiting for a megabyte to crawl up a lossy
//    uplink, and interactive packets stop queuing behind huge POSTs in the
//    origin's seq reorder. UP_LOW_WATER raised 512KB -> 4MB so the
//    upload-credit gate does not slam shut on legitimate in-flight bytes.
//  - Scheduler soft cap no longer force-flushes the bulk queue into the
//    socket; force-flush only at a 48MB hard cap.
//
// Revision 9 - adaptive/self-tuning layer (live signals, no fixed constants
// where a measurement exists):
//  - Dial hedging learns from measured origin-dial latency (EMA): hedge
//    timers = ~0.75x / ~1.65x EMA instead of fixed 700/1800 ms.
//  - Tunnel scheduler pacing (PACE_BYTES) adapts per tunnel from measured
//    drain rate (20 ms of throughput, clamped 32-512 KB).
//  - XHTTP POST concurrency is AIMD-tuned per Durable Object (additive
//    increase on POST success, halving on failure) - it learns how much
//    POST parallelism the origin/CF path actually sustains.
//  - Warm pool exists per transport now: WS sockets (ORIGIN_POOL, default 4)
//    and pre-opened XHTTP download GETs (XHTTP_POOL, default 2), sharing the
//    same self-protection guard. Pool TTL adapts: grows toward 6 s while
//    pooled hand-outs keep succeeding, halves on failures.
//  - 6 tunnels by default (path diversity on lossy links; TUNNELS=1..6).
//  - All adaptive state is exposed in /health (dialEmaMs, hedgeNextMs,
//    xhttpPostWindow, per-slot paceKB) so behavior is observable live.
//
// Revision 8 - XHTTP (packet-up) origin leg + speed fixes:
//  - Streams now arrive with a transport kind in the OPEN frame (1 = WS,
//    2 = XHTTP). WS streams dial ORIGIN_URL exactly as before. XHTTP streams
//    dial ORIGIN_XHTTP_URL (default: ORIGIN_URL) with a packet-up client
//    (XhttpOrigin below): a long download GET {path}/{session} plus upload
//    POSTs {path}/{session}/{seq}. That origin leg needs HTTP/2 (ALPN h2) -
//    Workers fetch negotiates h2 to origins that offer it - and the default
//    Xray layout (session/seq in the path, upload data in the POST body,
//    Referer x_padding). Knobs: XHTTP_MAX_POST_BYTES (default 1000000, the
//    Xray default the origin enforces), XHTTP_POST_CONCURRENCY (8),
//    XHTTP_PADDING_MIN/MAX (100/1000 - mirror a custom origin range here),
//    XHTTP_COALESCE_MS (3; brief POST coalescing window for bulk uploads).
//    The Go relay terminates the same packet-up shape from the phone on its
//    own PUBLIC_XHTTP_PATH, so WS and XHTTP client links coexist; move
//    either path in either config independently.
//  - Upload credit tail flush: bytes owed below UP_GRANT_MIN are now granted
//    after a short timer instead of waiting for more upload data that may
//    never come (a small last fragment could stall a big upload).
//  - UP_GRANT_MIN 64 KB -> 16 KB; scheduler PACE_MS 4 -> 2.
//
// Revision 7 - your Instagram benchmark (comment GIFs / images):
//  - DO_LOCATION_HINT / DO_NAME: choose where the Durable Object runs. Every
//    round trip of every new connection crosses the Go <-> Worker link, so the
//    distance of the object from your Go server multiplies everything. Set
//    DO_LOCATION_HINT=me (or eeur, weur, ...) together with a NEW DO_NAME
//    (e.g. main2): the hint only applies when an object is first created.
//    /health shows where it actually runs (location.colo) and the Go relay's
//    /health shows the round trip to it (rttMinMs).
//  - The origin pool is ON by default (2 sockets, 2.5 s lifetime, only while
//    connections are being opened) and switches itself off for 10 minutes if
//    the origin keeps killing idle sockets or pooled sockets keep failing
//    right after use. ORIGIN_POOL=0 turns it off.
//  - 4 tunnels by default (more parallel paths across the border).
//  - Priority scheduler for everything sent to Go. READY, PONG, credit frames
//    and the first 512 KB of every stream (a new connection: handshake, a
//    comment GIF) go before bulk data (a reel video), and the tunnel socket's
//    own buffer is kept shallow (bufferedAmount) so those frames really are
//    next on the wire. Before, one fast video could bury every new connection:
//    measured ping round trips of 9-45 seconds under a saturating download.
//
// Revision 6 notes:
//
// Revision 6 - what the logs of revision 5 showed:
//  - Upload flow control. The Worker now returns upload credit (WINDOW frames
//    to Go) as it passes data on to the origin, and holds it back while the
//    origin socket is congested (bufferedAmount is a real signal on Workers).
//    A big upload can no longer flood the tunnel, delay every new connection
//    behind it, or pile up in this Durable Object's memory.
//  - Tunnels come back faster: 6 s connect timeout (was 10 s, and a connect
//    that takes longer is dead anyway), reconnect backoff capped at 20 s (was
//    60 s), tunnel heartbeat 15 s / dead after 45 s.
//  - Optional warm pool (ORIGIN_POOL=1..4, default 0 = off). Every new
//    connection normally pays the TLS + WebSocket handshake to the origin
//    (250-500 ms on your path). With a pool, a few origin sockets are opened
//    ahead of time, only while connections are being opened, and live for just
//    ORIGIN_POOL_TTL_MS (default 2500 ms, below typical server handshake
//    timeouts). Sockets that die while idle are noticed by their close event
//    and never handed out. /health shows poolHits / poolMisses / poolDiedIdle.
//  - /health keeps a history of tunnel connects, drops and their reasons
//    (recentEvents), including the close code, so a problem that is over can
//    still be diagnosed.
//
// Revision 5 notes:
//
// Revision 5 - large downloads ("unexpected end of stream"):
//  - A stream is never closed just because its backlog got big. Past the
//    backlog caps the data is simply sent on (like the original relay did),
//    and the Go relay now buffers it on disk instead of killing the stream.
//  - Origin mode "socket"/"auto" (opt-in, see ORIGIN_MODE): the Worker talks
//    to the origin over a raw TCP/TLS socket and speaks the WebSocket protocol
//    itself. Unlike a fetch() WebSocket, a socket can be *paused*, so the
//    Worker stops reading from the origin when the user cannot keep up. That is
//    real end-to-end backpressure: the origin slows down, nothing piles up.
//    Workers' connect() cannot reach Cloudflare-proxied hosts; in "auto" mode
//    it quietly falls back to fetch() when that (or anything else) fails.
//  - The old "slow tunnel" checks that dropped the whole tunnel when
//    bufferedAmount was large are gone (they could kill every stream during a
//    big download); bufferedAmount is only recorded for /health.
//
// Variables (all optional):
//   TUNNELS              parallel tunnels, 1-6 (default 3)
//   ORIGIN_MODE          fetch (default) | auto | socket
//   ORIGIN_CONNECT_HOST  TCP address to connect to in socket mode (default: the
//                        host of ORIGIN_URL); TLS still uses ORIGIN_URL's host
//
// Needs the revision 5 Go relay (handshake v4).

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
const MAX_PENDING_BYTES = 256 * 1024;
const MAX_STREAMS = 192; // across all tunnels (was 128; keep Go in sync)
const RECONNECT_MAX_MS = 20000;

// Per-stream flow control (download direction, origin -> user).
// A stream may have INITIAL_WINDOW bytes (more once Go has granted extra) in
// flight toward Go; the rest waits in the stream's own queue here. Go returns
// credit with WINDOW frames, so one big download cannot fill the shared tunnel
// and delay small requests. Past the backlog caps below the data is sent on
// anyway instead of closing the stream.
const INITIAL_WINDOW = 2 * 1024 * 1024;

// Upload flow control (user -> origin). Credit goes back to Go in blocks of at
// least UP_GRANT_MIN; while the origin socket holds more than UP_LOW_WATER
// unsent bytes the credit is held back and re-checked every UP_POLL_MS.
// 0: grant upload credit on every ack. The previous 16 KB minimum (plus the
// 25 ms tail timer) quantized credit returns and added up to ~25 ms of
// jitter to upload-paced flows. WINDOW frames are small and cheap; Go
// coalesces its wakeups. (The tail timer below is kept as a safety net.)
const UP_GRANT_MIN = 0;
const UP_LOW_WATER = 4 * 1024 * 1024;
const UP_POLL_MS = 25;
const MAX_STREAM_BACKLOG = 32 * 1024 * 1024;
const MAX_TOTAL_BACKLOG = 40 * 1024 * 1024;

// Outbound priority scheduler (Worker -> Go).
const PACE_BYTES = 512 * 1024; // initial socket-buffer target; drainSlot adapts it to the tunnel BDP (floor 512KB)
const PACE_MS = 1; // how often to look again while the socket is full
const YOUNG_DOWN_BYTES = 512 * 1024; // the first bytes of a stream are high priority
const SCHED_CAP = 24 * 1024 * 1024; // scheduler memory soft cap; beyond it drainSlot runs (hiQ unpached, bulk paced)
const SCHED_HARD_CAP_BYTES = 48 * 1024 * 1024; // force-flush everything only beyond this

// Tunnels. Override with the TUNNELS variable (1-6).
const TUNNEL_VERSION = "6";
const DEFAULT_TUNNELS = 6;
const MAX_TUNNELS = 6;

// Reconnect (per tunnel)
const RECONNECT_MIN_MS = 1000;
const STABLE_MS = 30000; // backoff only resets after this much uptime
const TUNNEL_DIAL_TIMEOUT_MS = 6000;

// Origin dialing: one 10 s budget, extra parallel attempts at these times.
const ORIGIN_DIAL_TIMEOUT_MS = 10000;
// Hedge timers are adaptive (hedgeTimes() from dialEmaMs); these were the
// fixed r7 values and remain the initial EMA's neighbourhood.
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

    const end = () => {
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
// {base} is the ORIGIN_XHTTP_URL path normalised to a trailing slash
// (exactly Xray's GetNormalizedPath for path placement); the URL query of
// ORIGIN_XHTTP_URL is kept on every request. Every request carries the
// x_padding camouflage Xray clients send - as a Referer header (the normal
// place) and, with the same value, as a fallback URL query parameter in
// case a middlebox strips Referer (Xray's hub accepts either). Its length
// is random in [padMin, padMax] (default 100-1000, the Xray default range
// the origin validates against; mirror a custom origin range with
// XHTTP_PADDING_MIN/MAX).
//
// Uploads are queued and POSTed with limited concurrency. Packets get seq
// numbers in launch order; POSTs may complete out of order and the origin
// resequences them (its reorder buffer holds 30 packets by default, well
// above POST_CONCURRENCY). Consecutive queued packets are coalesced into
// one POST of up to maxPostBytes (default 1,000,000 = Xray's default
// scMaxEachPostBytes; the origin rejects larger packets with HTTP 413).
//
// Upload credit back to Go is returned only when a POST completes with
// HTTP 200 - the moment the origin has accepted those bytes - via
// onUploadAck. That is the backpressure signal: Go's upload window then
// bounds how much can pile up here. buffered() likewise reports queued +
// in-flight POST bytes, which the credit deferral logic polls.
//
// pause()/resume() stop/start reading the download response, applying
// HTTP/2 flow-control backpressure to the origin, so this transport claims
// supportsBackpressure. Pre-opened download GETs can be pooled (see
// TunnelDO warm pool): the GET binds the session at the origin and waits
// for the first POSTs, exactly like a pooled WS socket waits for its first
// frame - same TTL/guard discipline applies.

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
    this.inflightPosts = 0;
    this.inflightBytes = 0;
    this.seq = 0;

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

    for (let off = 0; off < bytes.byteLength; off += max) {
      const slice = bytes.subarray(off, Math.min(off + max, bytes.byteLength));

      this.queue.push(slice);
      this.queuedBytes += slice.byteLength;
    }

    this.maybePumpPosts();
  }

  // Launch POSTs now, unless uploads just started arriving: wait a few ms
  // to coalesce the burst into large POSTs instead of one fetch() per
  // tunnel chunk. Queued bytes at/above the coalesce target (256 KB,
  // capped by maxPostBytes) skip the wait, so bulk pipelines never stall
  // on the timer; a lone small request waits only coalesceMs (default 3).
  maybePumpPosts() {
    if (this.closed || this.queue.length === 0) return;

    const target = Math.min(this.maxPostBytes, 256 * 1024);

    if (this.coalesceMs <= 0 || this.queuedBytes >= target) {
      this.pumpPosts();
      return;
    }

    if (this.postTimer) return;

    this.postTimer = setTimeout(() => {
      this.postTimer = null;
      this.pumpPosts();
    }, this.coalesceMs);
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
      }

      for (let i = 0; i < parts.length; i++) this.queue.shift();

      this.queuedBytes -= total;

      const body = parts.length === 1 ? parts[0] : concatBytes(parts, total);
      const seq = this.seq++;

      this.inflightPosts++;
      this.inflightBytes += total;

      this.launchPost(body, total, seq);
    }
  }

  async launchPost(body, total, seq) {
    let failed = null;

    try {
      const { url, referer } = this.requestTarget(`/${seq}`);

      const response = await fetch(url, {
        method: "POST",
        body,
        headers: { Referer: referer },
        redirect: "manual",
        signal: this.controller.signal,
      });

      const status = response.status;

      await discard(response);

      if (status !== 200) throw new Error(`Origin XHTTP upload returned HTTP ${status}`);
    } catch (error) {
      failed = error;
    }

    this.inflightPosts--;
    this.inflightBytes -= total;

    if (this.closed) return;

    if (failed) {
      this.lastError = String(failed?.message || failed);

      if (this.onPostResult) this.onPostResult(false, total);

      this.terminate(true);
      return;
    }

    if (this.onPostResult) this.onPostResult(true, total);

    // The origin has accepted these bytes: hand the credit back to Go.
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

// Opens the download side of a packet-up session and resolves once the
// origin has answered HTTP 200 (the XHTTP equivalent of a WS 101). The
// returned origin is not started yet; start() begins delivering download
// chunks, and send() may be called from then on.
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
      hiQ: new FrameQueue(), // frames waiting to be written: urgent ...
      loQ: new FrameQueue(), // ... and bulk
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
    this.poolSize = Number.isInteger(poolSize) && poolSize >= 0 && poolSize <= 4 ? poolSize : 4;
    this.poolDisabledUntil = 0; // the guard switches the pool off for a while
    this.poolOutcomes = []; // last 20 pooled hand-outs: 1 = failed right away, 0 = worked
    this.poolTtlMs = Number.isInteger(poolTtl) && poolTtl >= 200 ? poolTtl : 2500;
    this.poolDemandMs = Number.isInteger(poolDemand) && poolDemand >= 500 ? poolDemand : 15000;
    this.pool = []; // { origin, born, transport }, idle sockets waiting for a stream
    this.poolWarming = 0; // WS warm dials in flight
    this.poolWarmingXhttp = 0; // XHTTP warm GETs in flight
    this.poolGoodStreak = 0; // consecutive good pooled hand-outs (TTL learning)
    this.poolTimer = null;
    this.lastOpenAt = 0;
    this.socketDisabledUntil = 0; // auto mode: pause socket dials after repeated failures
    this.socketFailStreak = 0;
    this.dialEmaMs = 700; // learned origin-dial latency (drives hedge timers)

    // Packet-up XHTTP origin client tunables (see XhttpOrigin).
    this.xhttpMaxPostBytes = clampIntEnv(env.XHTTP_MAX_POST_BYTES, 4096, 4 * 1024 * 1024, 65536);
    this.xhttpPostConcurrency = clampIntEnv(env.XHTTP_POST_CONCURRENCY, 1, 16, 8);
    this.xhttpPostWindow = this.xhttpPostConcurrency; // AIMD-adapted live
    this.xhttpPoolSize = clampIntEnv(env.XHTTP_POOL, 0, 4, 2); // pre-opened XHTTP GETs
    this.xhttpPadMin = clampIntEnv(env.XHTTP_PADDING_MIN, 1, 8000, 100);
    this.xhttpPadMax = clampIntEnv(env.XHTTP_PADDING_MAX, this.xhttpPadMin, 8000, 1000);
    // Brief coalescing window before launching an upload POST from idle, so
    // a burst of small tunnel chunks becomes few large POSTs (0 = instant).
    this.xhttpCoalesceMs = clampIntEnv(env.XHTTP_COALESCE_MS, 0, 50, 0);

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
      upWindowFramesOut: 0,
      upDeferrals: 0,
      upBufferedPeak: 0,
      tunnelDrops: 0,
      schedPaced: 0, // times the socket was full and frames had to wait
      schedCapFlushes: 0, // times the bulk queue hit its cap and was sent at once
      schedPeakBytes: 0,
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
          version: "2r10",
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
            dialEmaMs: Math.round(this.dialEmaMs),
            hedgeNextMs: this.hedgeTimes(),
            note: "xhttp streams need HTTP/2 (ALPN h2) to the origin; padding range must fit the origin's xPaddingBytes",
          },
          pending: [...this.streams.values()].filter((s) => !s.ws).length,
          dialsInFlight: this.inflight,
          uploadCreditHeldBack: this.upDeferred.size,
          scheduler: {
            queuedKB: Math.round(this.schedBytes / 1024),
            urgentFrames: this.slots.reduce((a, sl) => a + sl.hiQ.length, 0),
            bulkFrames: this.slots.reduce((a, sl) => a + sl.loQ.length, 0),
            capKB: SCHED_CAP / 1024,
            paceKB: PACE_BYTES / 1024,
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
        this.sendOn(slot, PING, 0);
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
  sendOn(slot, type, id, payload, stream) {
    const ws = slot.ws;

    if (!ws || ws.readyState !== 1) return false;

    const frame = encodeFrame(type, id, payload);
    const info = stream || (id ? this.streams.get(id) : null);

    let high = true;

    if (type === DATA && info) {
      info.downSent += payload.byteLength;
      high = info.downSent <= YOUNG_DOWN_BYTES;
      info.lastDownHigh = high;
    } else if (type === CLOSE && info) {
      // A CLOSE must not overtake the stream's own bulk data.
      high = info.lastDownHigh !== false;
    }

    if (high) {
      slot.hiQ.push(frame);
    } else {
      // Bounded memory: past the cap the whole bulk queue is sent at once
      // (order kept), which is how big downloads were always handled.
      if (this.schedBytes + frame.byteLength > SCHED_HARD_CAP_BYTES) {
        this.stats.schedCapFlushes++;
        this.drainSlot(slot, true);
      } else if (this.schedBytes + frame.byteLength > SCHED_CAP) {
        // Soft cap: drain urgent frames now, keep bulk paced. Force-flushing
        // the whole bulk queue (24 MB) into the socket buffer is what froze
        // interactive traffic during big downloads.
        this.drainSlot(slot, false);
      }

      slot.loQ.push(frame);
    }

    this.schedBytes += frame.byteLength;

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

    // Adapt this tunnel's socket-buffer target to the bandwidth-delay
    // product: keep roughly (1.5 x RTT + 50 ms) worth of measured rate in
    // flight (clamped 512 KB - 4 MB). The r9 version targeted 20 ms of the
    // measured rate with a 32 KB floor; measured while itself throttled,
    // that locked every tunnel at 32 KB (paceKB=32 in live /health) - a
    // hard per-tunnel ceiling on ~100 ms paths.
    {
      const now = Date.now();

      if (!slot.paceAt) {
        slot.paceAt = now;
        slot.paceSent = 0;
      } else if (now - slot.paceAt >= 200 && slot.paceSent > 0) {
        const rate = slot.paceSent / ((now - slot.paceAt) / 1000);
        const rttSec = (slot.rttMinMs || 150) / 1000;

        slot.paceBytes = Math.min(4 * 1024 * 1024, Math.max(512 * 1024, Math.round(rate * (rttSec * 1.5 + 0.05))));
        slot.paceAt = now;
        slot.paceSent = 0;
      }
    }

    while (slot.hiQ.length > 0 || slot.loQ.length > 0) {
      const fromHi = slot.hiQ.length > 0;

      // Urgent frames (READY/WINDOW/PONG and young-stream data at the head
      // of hiQ) always go out immediately; pacing applies only to bulk loQ
      // frames. r9's pump blocked hiQ behind the same buffer limit, so one
      // bulk download froze credit returns and interactive traffic.
      if (!fromHi && !force) {
        const buffered = ws.bufferedAmount;

        if (typeof buffered === "number" && buffered >= slot.paceBytes) {
          this.stats.schedPaced++;
          this.schedulePump(slot);
          return;
        }
      }

      const frame = fromHi ? slot.hiQ.shift() : slot.loQ.shift();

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
    for (const queue of [slot.hiQ, slot.loQ]) {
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
        this.sendOn(slot, PONG, 0);
        break;

      case PONG:
        if (slot.pingAt) {
          const rtt = Date.now() - slot.pingAt;

          slot.pingAt = 0;

          if (!slot.rttMinMs || rtt < slot.rttMinMs) {
            slot.rttMinMs = rtt;
          } else {
            slot.rttMinMs = Math.round(slot.rttMinMs + (rtt - slot.rttMinMs) * 0.02);
          }
        }

        break;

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
          // AIMD increase: probe for more POST parallelism, gently.
          this.xhttpPostWindow = Math.min(16, this.xhttpPostWindow + 1 / this.xhttpPostWindow);
        } else {
          this.stats.xhttpPostFailures++;
          // AIMD decrease: the path/origin is struggling; back off fast.
          this.xhttpPostWindow = Math.max(1, this.xhttpPostWindow * 0.5);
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

  // ---- warm pool (opt-in) ----

  poolSizeFor(transport) {
    return transport === "xhttp" ? this.xhttpPoolSize : this.poolSize;
  }

  poolWarmingFor(transport) {
    return transport === "xhttp" ? this.poolWarmingXhttp : this.poolWarming;
  }

  poolActive(transport = "ws") {
    return this.poolSizeFor(transport) > 0 && Date.now() >= this.poolDisabledUntil;
  }

  // Self-protection: the pool must never make things worse. If the origin keeps
  // closing idle sockets, or pooled sockets keep failing right after they were
  // handed out, switch it off for 10 minutes (and say so in /health).
  poolOutcome(bad) {
    this.poolOutcomes.push(bad ? 1 : 0);

    if (this.poolOutcomes.length > 20) this.poolOutcomes.shift();

    if (bad) this.stats.poolBad = (this.stats.poolBad || 0) + 1;

    // Adaptive TTL: pooled hand-outs that keep working earn a longer idle
    // tolerance (up to 6 s, fewer re-dials); failures halve it toward 1 s.
    if (bad) {
      this.poolGoodStreak = 0;
      this.poolTtlMs = Math.max(1000, Math.round(this.poolTtlMs * 0.5));
    } else if (++this.poolGoodStreak >= 5) {
      this.poolGoodStreak = 0;
      this.poolTtlMs = Math.min(6000, Math.round(this.poolTtlMs * 1.5));
    }

    const failures = this.poolOutcomes.reduce((a, b) => a + b, 0);

    if (failures >= 3) this.disablePool(`${failures} of the last ${this.poolOutcomes.length} pooled sockets failed right after use`);
  }

  disablePool(reason) {
    if (Date.now() < this.poolDisabledUntil) return; // already off

    this.poolDisabledUntil = Date.now() + 10 * 60 * 1000;
    this.poolOutcomes = [];
    this.stats.poolDisabled = (this.stats.poolDisabled || 0) + 1;
    this.event(`origin pool switched off for 10 minutes: ${reason}`);

    for (const entry of [...this.pool]) entry.origin.close();
    this.pool = [];
  }

  // A fresh idle socket of this transport, or null. Newest first; dead or
  // old ones of that transport are dropped (the other transport's entries
  // are left for the pool timer).
  takePooled(transport = "ws") {
    const now = Date.now();

    if (!this.poolActive(transport)) return null;

    for (let i = this.pool.length - 1; i >= 0; i--) {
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
      entry.origin.close();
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
    if (Date.now() - this.lastOpenAt > this.poolDemandMs) return;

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
        this.stats.poolDiedIdle++;
        this.poolRemove(entry);

        // Most idle sockets dying before use: this origin does not tolerate them.
        if (this.stats.poolDials >= 10 && this.stats.poolDiedIdle / this.stats.poolDials > 0.4) {
          this.disablePool(`${this.stats.poolDiedIdle} of ${this.stats.poolDials} idle sockets were closed by the origin`);
        }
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

    this.poolTimer = setInterval(() => {
      const now = Date.now();

      for (const entry of [...this.pool]) {
        if (entry.origin.readyState !== 1 || now - entry.born >= this.poolTtlMs) {
          this.poolRemove(entry);
          this.stats.poolExpired++;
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

      this.refillPool("ws");
      this.refillPool("xhttp");
    }, 1000);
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

  // Adaptive hedge timers from the learned dial latency: first hedge at
  // ~0.75x EMA (clamped 200-700 ms), second ~0.9x EMA after that (400-1400).
  hedgeTimes() {
    const h1 = Math.min(700, Math.max(200, Math.round(this.dialEmaMs * 0.75)));
    const h2 = h1 + Math.min(1400, Math.max(400, Math.round(this.dialEmaMs * 0.9)));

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
    };

    this.streams.set(id, stream);
    this.stats.opens++;
    this.lastOpenAt = Date.now();
    this.startPoolTimer();
    this.refillPool(transport);

    this.state.waitUntil(this.bindOrigin(id, stream));
  }

  async bindOrigin(id, stream) {
    const { slot, tunnel } = stream;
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
      this.closeStream(id, true);
      return;
    }

    this.observeDial(Date.now() - stream.opened);

    stream.ws = origin;
    stream.pooledAt = origin.pooled ? Date.now() : 0;
    stream.gotDown = false;

    if (origin.kind === "xhttp") {
      stream.creditOnAck = true;
      origin.onUploadAck = (n) => {
        if (this.streams.get(id) === stream) this.noteUploaded(id, stream, n);
      };
    }

    origin.onMessage = (data) => {
      if (this.streams.get(id) !== stream || slot.ws !== tunnel) return;

      this.stats.originMessagesIn++;

      if (!stream.gotDown) {
        stream.gotDown = true;
        if (stream.pooledAt) this.poolOutcome(false);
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
      if (this.streams.get(id) === stream) {
        // The origin closed a pooled socket right after we used it, before it
        // sent anything: the pool handed out a dead socket.
        if (stream.pooledAt && !stream.gotDown && Date.now() - stream.pooledAt < 1500) {
          stream.pooledAt = 0;
          this.poolOutcome(true);
        }

        this.closeStream(id, true);
      }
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

    stream.pending = [];
    stream.pendingBytes = 0;

    if (flushed > 0 && !stream.creditOnAck) this.noteUploaded(id, stream, flushed);
  }

  // ---- upload credit (user -> origin) ----

  // Data of this stream has been handed to the origin socket: give Go credit
  // for it, unless the origin socket is congested.
  noteUploaded(id, stream, bytes) {
    stream.upOwed += bytes;
    this.grantUp(id, stream, false);

    // Tail flush: a final fragment below UP_GRANT_MIN would otherwise wait
    // for more upload data that may never arrive, leaving Go's upload
    // window permanently short by that amount for this stream.
    if (stream.upOwed > 0 && !stream.upFlushTimer) {
      stream.upFlushTimer = setTimeout(() => {
        stream.upFlushTimer = null;

        if (this.streams.get(id) === stream) this.grantUp(id, stream, true);
      }, 25);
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
