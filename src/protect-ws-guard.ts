/* Copyright(C) 2022-2026, HJD (https://github.com/hjdhjd). All rights reserved.
 *
 * protect-ws-guard.ts: Enforce a maximum websocket message size on the sockets we hand to undici.
 */
import { Agent, buildConnector } from "undici";
import type { Socket } from "node:net";
import { randomBytes } from "node:crypto";

// Upper bound on the HTTP response head we scan before the websocket handshake completes.
const MAX_HANDSHAKE_HEAD_SIZE = 64 * 1024;

// Time, in milliseconds, we give a peer to finish closing a rejected connection before we destroy the socket.
const REJECT_CLOSE_TIMEOUT = 5000;

const HEAD_TERMINATOR = Buffer.from("\r\n\r\n");

// Undici's WebSocket has no maximum message size and buffers each frame until its declared payload arrives. This watches the raw bytes a socket receives, before
// undici sees them, and destroys the socket as soon as a frame header declares a payload that would take the current message over the limit. This way, we never
// buffer an oversized message in the first place.
class WebSocketFrameGuard {

  private readonly maxMessageSize: number;
  private readonly onReject: (reason: string) => void;
  private state: "frames" | "handshake" | "inert" = "handshake";
  private head: Buffer = Buffer.alloc(0);
  private readonly frameHeader: Buffer = Buffer.alloc(14);
  private frameHeaderLength = 0;
  private payloadRemaining = 0;
  private messageSize = 0;

  constructor(maxMessageSize: number, onReject: (reason: string) => void) {

    this.maxMessageSize = maxMessageSize;
    this.onReject = onReject;
  }

  // Inspect an incoming chunk. Returns `false` if the connection must be torn down, and `"close"` once a non-websocket response means the socket can't be reused.
  public inspect(chunk: Buffer): "close" | boolean {

    if(this.state === "inert") {

      return true;
    }

    let offset = 0;

    if(this.state === "handshake") {

      const searchStart = Math.max(0, this.head.length - (HEAD_TERMINATOR.length - 1));
      const scanned = chunk.subarray(0, MAX_HANDSHAKE_HEAD_SIZE + 1 - this.head.length);

      this.head = Buffer.concat([ this.head, scanned ]);

      const end = this.head.indexOf(HEAD_TERMINATOR, searchStart);

      if(end === -1) {

        if(this.head.length > MAX_HANDSHAKE_HEAD_SIZE) {

          this.onReject("websocket handshake response is too large");

          return false;
        }

        return true;
      }

      const headLength = end + HEAD_TERMINATOR.length;
      const statusLine = this.head.subarray(0, this.head.indexOf("\r\n")).toString("latin1");

      offset = scanned.length - (this.head.length - headLength);
      this.head = Buffer.alloc(0);

      // Anything other than a websocket upgrade fails the handshake. We let undici see the response, but the socket must not be reused, since we would no longer know
      // where frames begin on it.
      if(!/^HTTP\/1\.[01] 101(?: |$)/.test(statusLine)) {

        this.state = "inert";

        return "close";
      }

      this.state = "frames";
    }

    return this.inspectFrames(chunk, offset);
  }

  private inspectFrames(chunk: Buffer, start: number): boolean {

    let offset = start;

    while(offset < chunk.length) {

      if(this.payloadRemaining > 0) {

        const skip = Math.min(this.payloadRemaining, chunk.length - offset);

        this.payloadRemaining -= skip;
        offset += skip;

        continue;
      }

      this.frameHeader[this.frameHeaderLength++] = chunk[offset++];

      if(this.frameHeaderLength < 2) {

        continue;
      }

      const lengthCode = this.frameHeader[1] & 0x7f;
      const masked = (this.frameHeader[1] & 0x80) !== 0;
      const required = 2 + ((lengthCode === 126) ? 2 : ((lengthCode === 127) ? 8 : 0)) + (masked ? 4 : 0);

      if(this.frameHeaderLength < required) {

        continue;
      }

      let payloadLength = lengthCode;

      if(lengthCode === 126) {

        payloadLength = this.frameHeader.readUInt16BE(2);
      } else if(lengthCode === 127) {

        const declared = this.frameHeader.readBigUInt64BE(2);

        if(declared > BigInt(this.maxMessageSize)) {

          this.onReject("websocket frame declares " + declared.toString() + " bytes, over the " + this.maxMessageSize.toString() + " byte limit");

          return false;
        }

        payloadLength = Number(declared);
      }

      const fin = (this.frameHeader[0] & 0x80) !== 0;
      const opcode = this.frameHeader[0] & 0x0f;

      this.frameHeaderLength = 0;
      this.payloadRemaining = payloadLength;

      // Control frames can be interleaved with the fragments of a message and don't count toward its size.
      if(opcode & 0x08) {

        continue;
      }

      // A non-continuation data frame starts a new message.
      if(opcode !== 0) {

        this.messageSize = 0;
      }

      this.messageSize += payloadLength;

      if(this.messageSize > this.maxMessageSize) {

        this.onReject("websocket message of at least " + this.messageSize.toString() + " bytes is over the " + this.maxMessageSize.toString() + " byte limit");

        return false;
      }

      if(fin) {

        this.messageSize = 0;
      }
    }

    return true;
  }
}

// Close the connection with a 1009 (message too big) close frame. Client frames must be masked.
function rejectConnection(socket: Socket): void {

  const mask = randomBytes(4);
  const frame = Buffer.from([ 0x88, 0x82, mask[0], mask[1], mask[2], mask[3], 0x03 ^ mask[0], 0xf1 ^ mask[1] ]);

  socket.end(frame);

  // Don't wait forever on a peer that never finishes the close.
  setTimeout(() => socket.destroy(), REJECT_CLOSE_TIMEOUT).unref();
}

// Watch everything the socket receives through Readable.push(), which is how incoming network data enters the stream for both plain and TLS sockets.
function guardSocket(socket: Socket, maxMessageSize: number, onReject: (reason: string) => void): void {

  const guard = new WebSocketFrameGuard(maxMessageSize, onReject);
  const push = socket.push.bind(socket);
  let rejected = false;

  socket.push = (chunk: unknown, encoding?: BufferEncoding): boolean => {

    if(!Buffer.isBuffer(chunk)) {

      return push(chunk, encoding);
    }

    // Once rejected, we discard everything else the peer sends while the connection closes.
    if(rejected) {

      return true;
    }

    const verdict = guard.inspect(chunk);

    if(!verdict) {

      rejected = true;
      rejectConnection(socket);

      return true;
    }

    const result = push(chunk, encoding);

    if(verdict === "close") {

      setImmediate(() => socket.destroy());
    }

    return result;
  };
}

/**
 * Create an HTTP/1.1 agent for websocket connections that rejects any websocket message larger than `maxMessageSize` bytes.
 *
 * @param maxMessageSize - Maximum size, in bytes, of a websocket message, including all of its fragments.
 * @param onReject       - Called with a description of the violation when a connection is torn down for exceeding the limit.
 *
 * @returns An agent to use as the dispatcher for undici WebSocket connections.
 *
 * @remarks Keepalive is enabled to allow TLS session reuse across WebSocket reconnections and to detect dead connections via TCP keepalive probes. Pipelining is
 *   disabled because WebSocket upgrades cannot be pipelined.
 *
 * @internal
 */
export function createWebSocketAgent(maxMessageSize: number, onReject: (reason: string) => void): Agent {

  const connector = buildConnector({ allowH2: false, keepAlive: true, rejectUnauthorized: false });

  return new Agent({

    allowH2: false,
    connect: (options, callback): void => {

      connector(options, (error, socket) => {

        if(socket) {

          guardSocket(socket, maxMessageSize, onReject);
        }

        if(error) {

          callback(error, null);

          return;
        }

        callback(null, socket as Socket);
      });
    },
    pipelining: 0
  });
}
