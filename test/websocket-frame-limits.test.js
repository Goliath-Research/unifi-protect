/**
 * Spec for websocket frame ceilings in the realtime events and livestream clients.
 *
 * These tests fail while an oversized frame is copied or parsed, or while a frame
 * whose declared length is over the ceiling is left open. They pass once those
 * frames are rejected before the copy, the parse, or the allocation.
 *
 * Ceilings the product must enforce:
 * - Events messages: at most 1 MiB (1_048_576 bytes). A message of that size is a
 *   realtime event packet and must still be delivered. One byte over must be rejected.
 * - Livestream messages and the buffer accumulated across messages: at most one
 *   fragment header plus a 24-bit length, 4 + 0xffffff bytes. A fragment larger
 *   than 1 MiB and within that ceiling must still be delivered.
 *
 * The controller socket is closed when the declared size is over the ceiling, before
 * the rest of the frame is read. Rejection must not copy the payload first
 * (Blob.arrayBuffer, Buffer.from, or Buffer.concat of a buffer over the ceiling).
 *
 * Run:
 *   npm ci
 *   npm run build
 *   node --test --test-concurrency=1 test/websocket-frame-limits.test.js
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import { once } from "node:events";
import https from "node:https";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, before, describe, test } from "node:test";
import { ProtectApi } from "../dist/index.js";

const EVENTS_CEILING = 1024 * 1024;
const LIVESTREAM_CEILING = 4 + 0xffffff;
const DECLARED_OVERSIZE = 32 * 1024 * 1024;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const silentLog = {
  debug() {},
  error() {},
  info() {},
  warn() {}
};

describe("uncapped websocket frames", { concurrency: 1 }, () => {

  /** @type {https.Server} */
  let server;
  let port;
  /** @type {{ events: import("node:net").Socket[], livestream: import("node:net").Socket[] }} */
  const sockets = { events: [], livestream: [] };
  /** @type {import("node:net").Socket[]} */
  const allSockets = [];
  /** @type {{ events: Array<(socket: import("node:net").Socket) => void>, livestream: Array<(socket: import("node:net").Socket) => void> }} */
  const waiters = { events: [], livestream: [] };

  before(async () => {

    const dir = mkdtempSync(join(tmpdir(), "ufp-ws-"));
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");

    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048",
      "-keyout", keyPath, "-out", certPath,
      "-days", "1", "-nodes", "-subj", "/CN=localhost"
    ], { stdio: "ignore" });

    server = https.createServer({
      ALPNProtocols: [ "http/1.1" ],
      cert: readFileSync(certPath),
      key: readFileSync(keyPath)
    }, (req, res) => {

      void handleHttp(req, res);
    });

    server.on("upgrade", (req, socket) => {

      const url = new URL(req.url ?? "/", "https://127.0.0.1");
      const kind = url.pathname.startsWith("/proxy/protect/ws/updates") ? "events" : "livestream";
      const key = req.headers["sec-websocket-key"];
      const accept = crypto.createHash("sha1").update(String(key) + WS_GUID).digest("base64");

      socket.write([
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        ""
      ].join("\r\n"));

      socket.on("error", () => {});
      sockets[kind].push(socket);
      allSockets.push(socket);

      const pending = waiters[kind].splice(0);

      for(const resolve of pending) {

        resolve(socket);
      }
    });

    await new Promise((resolve) => {

      server.listen(0, "127.0.0.1", () => resolve(undefined));
    });

    port = server.address().port;
  });

  afterEach(() => {

    destroySockets();
  });

  after(async () => {

    destroySockets();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(() => resolve(undefined)));
  });

  test("events delivers a 1 MiB packet and rejects one byte over before copying", async () => {

    const protect = new ProtectApi(silentLog);
    const messages = [];

    protect.on("message", (packet) => messages.push(packet));

    try {

      assert.equal(await connectEvents(protect), true);

      const socket = await nextSocket("events");
      const acceptedWatcher = watchClientClose(socket);

      socket.write(encodeFrame(0x2, eventPacketOfSize(EVENTS_CEILING)));
      const accepted = await raceMessage(protect, socket, acceptedWatcher, 5000);

      assert.equal(accepted, "message", "a 1 MiB realtime event packet must still be delivered");
      assert.equal(messages.length, 1);
      assert.equal(messages[0].header.action, "update");
      assert.equal(messages[0].header.modelKey, "camera");
      assert.equal(typeof messages[0].payload.pad, "string");

      const oversized = encodeFrame(0x2, eventPacketOfSize(EVENTS_CEILING + 1));
      const spy = installCopySpy(EVENTS_CEILING);
      const closeWatcher = watchClientClose(socket);

      try {

        socket.write(oversized);
        const outcome = await raceMessage(protect, socket, closeWatcher, 5000);

        await delay(100);
        assert.deepEqual(spy.hits, [], "the oversized events frame was copied before it was rejected");
        assert.equal(messages.length, 1, "the oversized events frame was decoded and emitted");
        assert.equal(outcome, "close", "an events frame one byte over 1 MiB must close the socket");
      } finally {

        spy.restore();
      }
    } finally {

      protect.reset();
    }
  });

  test("events rejects an oversized text frame before Buffer.from", async () => {

    const protect = new ProtectApi(silentLog);
    const messages = [];

    protect.on("message", (packet) => messages.push(packet));

    try {

      assert.equal(await connectEvents(protect), true);

      const socket = await nextSocket("events");
      const text = encodeFrame(0x1, Buffer.alloc(EVENTS_CEILING + 1, 0x78));
      const spy = installCopySpy(EVENTS_CEILING);
      const closeWatcher = watchClientClose(socket);

      try {

        socket.write(text);
        const outcome = await raceMessage(protect, socket, closeWatcher, 5000);

        await delay(100);
        assert.deepEqual(spy.hits, [], "the oversized text frame was copied before it was rejected");
        assert.equal(messages.length, 0, "the oversized text frame was emitted");
        assert.equal(outcome, "close", "an oversized events text frame must close the socket");
      } finally {

        spy.restore();
      }
    } finally {

      protect.reset();
    }
  });

  test("events closes when the declared frame length exceeds 1 MiB before the body arrives", async () => {

    const protect = new ProtectApi(silentLog);

    try {

      assert.equal(await connectEvents(protect), true);

      const socket = await nextSocket("events");
      const closeWatcher = watchClientClose(socket);
      const before = process.memoryUsage();

      socket.write(declaredBinaryHeader(DECLARED_OVERSIZE));
      socket.write(Buffer.from([ 0x00 ]));

      const outcome = await raceClose(socket, closeWatcher, 1500);
      const after = process.memoryUsage();

      assert.equal(outcome, "close", "the events socket stayed open after a frame declaring 32 MiB");
      assert.ok(after.heapUsed - before.heapUsed < 8 * 1024 * 1024, "heap grew by the declared events frame size");
      assert.ok(after.arrayBuffers - before.arrayBuffers < 8 * 1024 * 1024, "array buffers grew by the declared events frame size");
    } finally {

      protect.reset();
    }
  });

  test("livestream delivers a fragment over 1 MiB and within the 24-bit ceiling", async () => {

    const protect = new ProtectApi(silentLog);

    try {

      assert.equal(await connectEvents(protect), true);

      const livestream = protect.createLivestream();
      const segments = [];

      livestream.on("initsegment", (segment) => segments.push(segment));

      try {

        assert.equal(await livestream.start("camera-1", 0), true);

        const socket = await nextSocket("livestream");

        await delay(100);

        const payload = Buffer.alloc(2 * 1024 * 1024, 0x61);
        const fragment = liveFragment(250, payload);

        assert.ok(fragment.length > EVENTS_CEILING);
        assert.ok(fragment.length <= LIVESTREAM_CEILING);

        socket.write(encodeFrame(0x2, fragment));

        const outcome = await Promise.race([
          once(livestream, "initsegment").then(() => "initsegment"),
          once(socket, "close").then(() => "close"),
          delay(10000).then(() => "timeout")
        ]);

        assert.equal(outcome, "initsegment", "a livestream fragment within the 24-bit ceiling must be delivered");
        assert.equal(segments.length, 1);
        assert.equal(segments[0].length, payload.length);
      } finally {

        livestream.stop();
      }
    } finally {

      protect.reset();
    }
  });

  test("livestream rejects accumulated fragments that grow past the 24-bit ceiling before concatenating", async () => {

    const protect = new ProtectApi(silentLog);

    try {

      assert.equal(await connectEvents(protect), true);

      const livestream = protect.createLivestream();
      const emitted = [];

      livestream.on("initsegment", (segment) => emitted.push(segment));
      livestream.on("segment", (segment) => emitted.push(segment));
      livestream.on("message", (segment) => emitted.push(segment));

      try {

        assert.equal(await livestream.start("camera-1", 0), true);

        const socket = await nextSocket("livestream");

        await delay(100);

        const part = Math.floor(LIVESTREAM_CEILING / 2) + 4096;
        const first = encodeFrame(0x2, incompleteLiveFragment(part));
        const second = encodeFrame(0x2, incompleteLiveFragment(part));
        const spy = installCopySpy(LIVESTREAM_CEILING);
        const closeWatcher = watchClientClose(socket);

        try {

          socket.write(first);
          await delay(500);
          assert.equal(emitted.length, 0);
          assert.deepEqual(spy.hits, [], "the first fragment, still under the ceiling, was rejected");

          socket.write(second);
          const outcome = await raceClose(socket, closeWatcher, 2000);

          await delay(200);
          assert.deepEqual(spy.hits, [], "fragments were concatenated past the ceiling before rejection");
          assert.equal(emitted.length, 0, "an over-ceiling livestream buffer was emitted");
          assert.equal(outcome, "close", "the livestream socket stayed open after the accumulated buffer passed the ceiling");
        } finally {

          spy.restore();
        }
      } finally {

        livestream.stop();
      }
    } finally {

      protect.reset();
    }
  });

  test("livestream closes when the declared frame length exceeds the 24-bit ceiling before the body arrives", async () => {

    const protect = new ProtectApi(silentLog);

    try {

      assert.equal(await connectEvents(protect), true);

      const livestream = protect.createLivestream();

      try {

        assert.equal(await livestream.start("camera-1", 0), true);

        const socket = await nextSocket("livestream");

        await delay(100);

        const closeWatcher = watchClientClose(socket);
        const before = process.memoryUsage();

        socket.write(declaredBinaryHeader(LIVESTREAM_CEILING + 1));
        socket.write(Buffer.from([ 0x00 ]));

        const outcome = await raceClose(socket, closeWatcher, 1500);
        const after = process.memoryUsage();

        assert.equal(outcome, "close", "the livestream socket stayed open after a frame declaring more than a 24-bit fragment");
        assert.ok(after.heapUsed - before.heapUsed < 8 * 1024 * 1024, "heap grew by the declared livestream frame size");
        assert.ok(after.arrayBuffers - before.arrayBuffers < 8 * 1024 * 1024, "array buffers grew by the declared livestream frame size");
      } finally {

        livestream.stop();
      }
    } finally {

      protect.reset();
    }
  });

  test("livestream rejects an oversized text frame before Buffer.from", async () => {

    const protect = new ProtectApi(silentLog);

    try {

      assert.equal(await connectEvents(protect), true);

      const livestream = protect.createLivestream();
      const emitted = [];

      livestream.on("message", (segment) => emitted.push(segment));

      try {

        assert.equal(await livestream.start("camera-1", 0), true);

        const socket = await nextSocket("livestream");

        await delay(100);

        const text = encodeFrame(0x1, Buffer.alloc(LIVESTREAM_CEILING + 1, 0x78));
        const spy = installCopySpy(LIVESTREAM_CEILING);
        const closeWatcher = watchClientClose(socket);

        try {

          socket.write(text);
          const outcome = await raceClose(socket, closeWatcher, 5000);

          await delay(200);
          assert.deepEqual(spy.hits, [], "the oversized livestream text frame was copied before it was rejected");
          assert.equal(emitted.length, 0, "the oversized livestream text frame was emitted");
          assert.equal(outcome, "close", "an oversized livestream text frame must close the socket");
        } finally {

          spy.restore();
        }
      } finally {

        livestream.stop();
      }
    } finally {

      protect.reset();
    }
  });

  async function connectEvents(protect) {

    const loggedIn = await protect.login(`127.0.0.1:${port}`, "placeholder-user", "placeholder-password");

    if(!loggedIn) {

      return false;
    }

    return protect.getBootstrap();
  }

  function destroySockets() {

    for(const socket of allSockets) {

      socket.destroy();
    }

    allSockets.length = 0;
    sockets.events = [];
    sockets.livestream = [];
  }

  function nextSocket(kind) {

    const existing = sockets[kind].find((socket) => !socket.destroyed);

    if(existing) {

      sockets[kind] = sockets[kind].filter((socket) => socket !== existing);

      return Promise.resolve(existing);
    }

    return new Promise((resolve) => {

      waiters[kind].push((socket) => {

        sockets[kind] = sockets[kind].filter((candidate) => candidate !== socket);
        resolve(socket);
      });
    });
  }

  function handleHttp(req, res) {

    const url = new URL(req.url ?? "/", "https://127.0.0.1");

    req.on("error", () => {});
    res.on("error", () => {});

    const finish = () => {

      if(url.pathname === "/api/auth/login") {

        const body = "{}";

        res.writeHead(200, {
          "content-length": Buffer.byteLength(body),
          "content-type": "application/json",
          "set-cookie": "TOKEN=placeholder-session",
          "x-csrf-token": "placeholder-csrf",
          "x-updated-csrf-token": "placeholder-csrf"
        });
        res.end(body);

        return;
      }

      if(url.pathname === "/proxy/protect/api/bootstrap") {

        sendJson(res, { lastUpdateId: "0", nvr: { marketName: "UNVR", name: "Test NVR" } });

        return;
      }

      if(url.pathname === "/proxy/protect/api/ws/livestream") {

        sendJson(res, { url: `wss://127.0.0.1:${port}/proxy/protect/ws/livestream` });

        return;
      }

      res.writeHead(404, { "content-length": 0 });
      res.end();
    };

    if((req.method === "GET") || (req.method === "HEAD")) {

      finish();

      return;
    }

    req.resume();
    req.on("end", finish);
  }
});

/**
 * @param {number} ceiling
 */
function installCopySpy(ceiling) {

  const originalFrom = Buffer.from;
  const originalConcat = Buffer.concat;
  const originalArrayBuffer = Blob.prototype.arrayBuffer;
  const hits = [];

  const note = (kind, size) => {

    if(size > ceiling) {

      hits.push({ kind, size });
    }
  };

  const byteSize = (value) => {

    if(typeof value === "string") {

      return Buffer.byteLength(value);
    }

    if(value instanceof ArrayBuffer) {

      return value.byteLength;
    }

    if(ArrayBuffer.isView(value)) {

      return value.byteLength;
    }

    if(typeof Blob !== "undefined" && value instanceof Blob) {

      return value.size;
    }

    return 0;
  };

  Buffer.from = function(value, ...rest) {

    note("Buffer.from", byteSize(value));

    return originalFrom(value, ...rest);
  };

  Buffer.concat = function(list, totalLength) {

    const size = typeof totalLength === "number" ? totalLength : list.reduce((sum, item) => sum + item.length, 0);

    note("Buffer.concat", size);

    return originalConcat(list, totalLength);
  };

  Blob.prototype.arrayBuffer = function() {

    note("Blob.arrayBuffer", this.size);

    return originalArrayBuffer.call(this);
  };

  return {
    hits,
    restore() {

      Buffer.from = originalFrom;
      Buffer.concat = originalConcat;
      Blob.prototype.arrayBuffer = originalArrayBuffer;
    }
  };
}

/**
 * @param {number} opcode
 * @param {Buffer} payload
 */
function encodeFrame(opcode, payload) {

  let header;

  if(payload.length < 126) {

    header = Buffer.alloc(2);
    header[1] = payload.length;
  } else if(payload.length <= 0xffff) {

    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
  } else {

    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeUInt32BE(0, 2);
    header.writeUInt32BE(payload.length, 6);
  }

  header[0] = 0x80 | opcode;

  return Buffer.concat([ header, payload ]);
}

/**
 * A binary frame header that declares payloadLength and does not include the body.
 *
 * @param {number} payloadLength
 */
function declaredBinaryHeader(payloadLength) {

  const header = Buffer.alloc(10);

  header[0] = 0x82;
  header[1] = 127;
  header.writeUInt32BE(0, 2);
  header.writeUInt32BE(payloadLength, 6);

  return header;
}

/**
 * @param {number} total
 */
function eventPacketOfSize(total) {

  const action = Buffer.from(JSON.stringify({
    action: "update",
    id: "camera-1",
    modelKey: "camera",
    newUpdateId: "update-1"
  }));
  const prefix = Buffer.from("{\"lastMotion\":1,\"pad\":\"");
  const suffix = Buffer.from("\"}");
  const padLength = total - (8 + action.length + 8 + prefix.length + suffix.length);

  if(padLength < 1) {

    throw new Error("event packet size is smaller than its header");
  }

  const data = Buffer.concat([ prefix, Buffer.alloc(padLength, 0x61), suffix ]);
  const packet = Buffer.concat([
    eventHeader(1, action.length),
    action,
    eventHeader(2, data.length),
    data
  ]);

  if(packet.length !== total) {

    throw new Error(`event packet length ${packet.length} !== ${total}`);
  }

  return packet;
}

/**
 * @param {number} type
 * @param {number} length
 */
function eventHeader(type, length) {

  const header = Buffer.alloc(8);

  header[0] = type;
  header[1] = 1;
  header[2] = 0;
  header.writeUInt32BE(length, 4);

  return header;
}

/**
 * @param {number} type
 * @param {Buffer} payload
 */
function liveFragment(type, payload) {

  if(payload.length > 0xffffff) {

    throw new Error("livestream fragment length does not fit in 24 bits");
  }

  const header = Buffer.alloc(4);

  header[0] = type;
  header.writeUIntBE(payload.length, 1, 3);

  return Buffer.concat([ header, payload ]);
}

/**
 * A livestream message smaller than the declared 24-bit fragment, so the client keeps it buffered.
 *
 * @param {number} messageLength
 */
function incompleteLiveFragment(messageLength) {

  const message = Buffer.alloc(messageLength);

  message[0] = 250;
  message.writeUIntBE(0xffffff, 1, 3);
  message.fill(0x61, 4);

  return message;
}

/**
 * @param {http.ServerResponse} res
 * @param {unknown} body
 */
function sendJson(res, body) {

  const payload = Buffer.from(JSON.stringify(body));

  res.writeHead(200, {
    "content-length": payload.length,
    "content-type": "application/json"
  });
  res.end(payload);
}

/**
 * Observe a client close frame. The client masks frames and waits for a close reply
 * before the TCP socket ends, so the TCP close event alone misses a rejected frame.
 *
 * @param {import("node:net").Socket} socket
 */
function watchClientClose(socket) {

  let pending = Buffer.alloc(0);
  let sawClose = socket.destroyed;
  /** @type {Array<() => void>} */
  const waiters = [];

  const finish = () => {

    if(sawClose) {

      return;
    }

    sawClose = true;

    if(!socket.destroyed) {

      socket.write(Buffer.from([ 0x88, 0x00 ]));
    }

    for(const resolve of waiters.splice(0)) {

      resolve();
    }
  };

  socket.on("close", finish);
  socket.on("data", (chunk) => {

    pending = Buffer.concat([ pending, chunk ]);

    while(pending.length >= 2) {

      const opcode = pending[0] & 0x0f;
      let length = pending[1] & 0x7f;
      const masked = (pending[1] & 0x80) !== 0;
      let offset = 2;

      if(length === 126) {

        if(pending.length < 4) {

          return;
        }

        length = pending.readUInt16BE(2);
        offset = 4;
      } else if(length === 127) {

        if(pending.length < 10) {

          return;
        }

        const declared = pending.readBigUInt64BE(2);

        if(declared > BigInt(Number.MAX_SAFE_INTEGER)) {

          finish();

          return;
        }

        length = Number(declared);
        offset = 10;
      }

      const maskLength = masked ? 4 : 0;

      if(pending.length < offset + maskLength + length) {

        return;
      }

      if(opcode === 0x8) {

        finish();
      }

      pending = pending.subarray(offset + maskLength + length);
    }
  });

  return {
    once() {

      if(sawClose) {

        return Promise.resolve();
      }

      return new Promise((resolve) => {

        waiters.push(resolve);
      });
    }
  };
}

/**
 * @param {import("node:events").EventEmitter} protect
 * @param {import("node:net").Socket} socket
 * @param {{ once: () => Promise<void> }} closeWatcher
 * @param {number} timeoutMs
 */
function raceMessage(protect, socket, closeWatcher, timeoutMs) {

  return Promise.race([
    once(protect, "message").then(() => "message"),
    closeWatcher.once().then(() => "close"),
    once(socket, "close").then(() => "close"),
    delay(timeoutMs).then(() => "timeout")
  ]);
}

/**
 * @param {import("node:net").Socket} socket
 * @param {{ once: () => Promise<void> }} closeWatcher
 * @param {number} timeoutMs
 */
function raceClose(socket, closeWatcher, timeoutMs) {

  if(socket.destroyed) {

    return Promise.resolve("close");
  }

  return Promise.race([
    closeWatcher.once().then(() => "close"),
    once(socket, "close").then(() => "close"),
    delay(timeoutMs).then(() => "timeout")
  ]);
}

/**
 * @param {number} ms
 */
function delay(ms) {

  return new Promise((resolve) => setTimeout(resolve, ms));
}
