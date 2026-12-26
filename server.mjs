/**
 * «Над морем яда» (Canopy) — Zero-Dependency WebSocket Room-Key Relay Server for Render.com
 *
 * Runs on Node.js 18+ with ZERO external npm packages (pure node:http + node:crypto RFC 6455).
 * Supports up to 4 players per room, unambiguous 6-character room keys (e.g. K7M4P9),
 * binary pass-through framing for Godot 4 SceneMultiplayer/var_to_bytes packets,
 * automatic ping/pong keepalive, and GET /health for Render health checks & pre-warming.
 *
 * Frame protocol:
 *  - Text frames (JSON):
 *      C->S: {"op":"create","name":"Линь"}  (optional "key":"CUSTOM")
 *      S->C: {"op":"created","key":"K7M4P9","peer_id":1}
 *      C->S: {"op":"join","key":"K7M4P9","name":"Алекс"}
 *      S->C: {"op":"joined","key":"K7M4P9","peer_id":2}
 *      S->H: {"op":"peer_joined","peer_id":2}
 *      S->H: {"op":"peer_left","peer_id":2}
 *      S->C: {"op":"host_left"}
 *      S->C: {"op":"error","code":"not_found"|"room_full"|"bad_request","message":"..."}
 *  - Binary frames:
 *      [0..3] uint32 LE target_peer (0 = broadcast to all others in room)
 *      [4..7] uint32 LE sender_peer (overwritten authoritatively by relay!)
 *      [8..]  opaque Godot var_to_bytes() payload
 */

import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 10000);
const MAX_PLAYERS = 4;
const MAX_FRAME_BYTES = 2 * 1024 * 1024; // 2 MiB max per packet
const PING_INTERVAL_MS = 20_000;
const IDLE_TIMEOUT_MS = 90_000;
const KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // No 0/O/1/I confusion
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/** @type {Map<string, {key: string, hostId: number, nextPeerId: number, clients: Map<number, WsClient>, createdAt: number}>} */
const rooms = new Map();
/** @type {Set<WsClient>} */
const allClients = new Set();

function makeRoomKey() {
  for (let attempt = 0; attempt < 32; attempt++) {
    let key = "";
    const bytes = crypto.randomBytes(6);
    for (let i = 0; i < 6; i++) {
      key += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
    }
    if (!rooms.has(key)) return key;
  }
  return crypto.randomBytes(4).toString("hex").toUpperCase();
}

function normalizeKey(raw) {
  return String(raw || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
    .slice(0, 12);
}

function encodeWsFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

class WsClient {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.fragOpcode = 0;
    this.fragChunks = [];
    this.fragSize = 0;
    this.closed = false;
    this.roomKey = null;
    this.peerId = 0;
    this.lastSeen = Date.now();
    this.socket.setNoDelay(true);
    allClients.add(this);

    socket.on("data", (chunk) => this._onData(chunk));
    socket.on("close", () => this._cleanup());
    socket.on("error", () => this._cleanup());
  }

  sendText(obj) {
    if (this.closed || this.socket.destroyed) return;
    const data = Buffer.from(JSON.stringify(obj), "utf8");
    this.socket.write(encodeWsFrame(0x01, data));
  }

  sendBinary(buf) {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeWsFrame(0x02, buf));
  }

  sendPing() {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeWsFrame(0x09, Buffer.alloc(0)));
  }

  close(code = 1000) {
    if (this.closed) return;
    try {
      const b = Buffer.allocUnsafe(2);
      b.writeUInt16BE(code, 0);
      if (!this.socket.destroyed) {
        this.socket.write(encodeWsFrame(0x08, b));
      }
    } catch {
      // ignore
    }
    this._cleanup();
    try {
      this.socket.destroy();
    } catch {
      // ignore
    }
  }

  _onData(chunk) {
    this.lastSeen = Date.now();
    if (this.buffer.length + chunk.length > MAX_FRAME_BYTES * 2) {
      this.close(1009);
      return;
    }
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const big = this.buffer.readBigUInt64BE(2);
        if (big > BigInt(MAX_FRAME_BYTES)) {
          this.close(1009);
          return;
        }
        payloadLen = Number(big);
        offset = 10;
      }

      if (payloadLen > MAX_FRAME_BYTES) {
        this.close(1009);
        return;
      }

      const maskBytes = masked ? 4 : 0;
      if (this.buffer.length < offset + maskBytes + payloadLen) return;

      let payload = Buffer.allocUnsafe(payloadLen);
      if (masked) {
        const mask = this.buffer.subarray(offset, offset + 4);
        const start = offset + 4;
        for (let i = 0; i < payloadLen; i++) {
          payload[i] = this.buffer[start + i] ^ mask[i & 3];
        }
      } else {
        this.buffer.copy(payload, 0, offset, offset + payloadLen);
      }

      this.buffer = this.buffer.subarray(offset + maskBytes + payloadLen);
      this._handleFrame(fin, opcode, payload);
      if (this.closed) return;
    }
  }

  _handleFrame(fin, opcode, payload) {
    if (opcode === 0x08) {
      this.close(1000);
      return;
    }
    if (opcode === 0x09) {
      if (!this.socket.destroyed) this.socket.write(encodeWsFrame(0x0a, payload));
      return;
    }
    if (opcode === 0x0a) {
      return; // pong
    }

    if (opcode !== 0x00) {
      this.fragOpcode = opcode;
      this.fragChunks = [payload];
      this.fragSize = payload.length;
    } else {
      if (this.fragOpcode === 0) return;
      this.fragSize += payload.length;
      if (this.fragSize > MAX_FRAME_BYTES) {
        this.close(1009);
        return;
      }
      this.fragChunks.push(payload);
    }

    if (!fin) return;
    const full = this.fragChunks.length === 1 ? this.fragChunks[0] : Buffer.concat(this.fragChunks);
    const msgOpcode = this.fragOpcode;
    this.fragOpcode = 0;
    this.fragChunks = [];
    this.fragSize = 0;

    if (msgOpcode === 0x01) {
      this._onText(full.toString("utf8"));
    } else if (msgOpcode === 0x02) {
      this._onBinary(full);
    }
  }

  _onText(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      this.sendText({ op: "error", code: "bad_request", message: "Некорректный запрос" });
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.op === "create") {
      this._leaveRoom();
      const requested = normalizeKey(msg.key);
      let key = requested.length >= 4 ? requested : makeRoomKey();
      if (rooms.has(key)) {
        key = makeRoomKey();
      }
      const room = {
        key,
        hostId: 1,
        nextPeerId: 2,
        clients: new Map([[1, this]]),
        createdAt: Date.now(),
      };
      rooms.set(key, room);
      this.roomKey = key;
      this.peerId = 1;
      this.sendText({ op: "created", key, peer_id: 1 });
      return;
    }

    if (msg.op === "join") {
      this._leaveRoom();
      const key = normalizeKey(msg.key);
      const room = rooms.get(key);
      if (!room) {
        this.sendText({ op: "error", code: "not_found", message: `Комната «${key}» не найдена` });
        return;
      }
      if (room.clients.size >= MAX_PLAYERS) {
        this.sendText({ op: "error", code: "room_full", message: "Комната уже заполнена (4/4)" });
        return;
      }
      const peerId = room.nextPeerId++;
      room.clients.set(peerId, this);
      this.roomKey = key;
      this.peerId = peerId;
      this.sendText({ op: "joined", key, peer_id: peerId });
      const host = room.clients.get(room.hostId);
      if (host) {
        host.sendText({ op: "peer_joined", peer_id: peerId });
      }
      return;
    }

    if (msg.op === "ping") {
      this.sendText({ op: "pong" });
      return;
    }

    if (msg.op === "leave") {
      this._leaveRoom();
    }
  }

  _onBinary(buf) {
    if (!this.roomKey || this.peerId === 0 || buf.length < 8) return;
    const room = rooms.get(this.roomKey);
    if (!room) return;
    const targetPeer = buf.readUInt32LE(0);
    // Stamp authoritative sender_peer into header bytes 4..7 so clients cannot spoof IDs.
    const out = Buffer.from(buf);
    out.writeUInt32LE(this.peerId >>> 0, 4);

    if (targetPeer === 0) {
      for (const [id, peer] of room.clients.entries()) {
        if (id !== this.peerId) peer.sendBinary(out);
      }
    } else {
      const dest = room.clients.get(targetPeer);
      if (dest && dest !== this) {
        dest.sendBinary(out);
      }
    }
  }

  _leaveRoom() {
    if (!this.roomKey) return;
    const key = this.roomKey;
    const pid = this.peerId;
    this.roomKey = null;
    this.peerId = 0;
    const room = rooms.get(key);
    if (!room) return;
    room.clients.delete(pid);
    if (pid === room.hostId) {
      for (const peer of room.clients.values()) {
        peer.roomKey = null;
        peer.peerId = 0;
        peer.sendText({ op: "host_left" });
      }
      rooms.delete(key);
    } else {
      const host = room.clients.get(room.hostId);
      if (host) host.sendText({ op: "peer_left", peer_id: pid });
      if (room.clients.size === 0) rooms.delete(key);
    }
  }

  _cleanup() {
    if (this.closed) return;
    this.closed = true;
    this._leaveRoom();
    allClients.delete(this);
  }
}

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  const url = String(req.url || "/");
  if (url === "/" || url === "/health" || url.startsWith("/health?")) {
    if (req.method === "HEAD") {
      res.writeHead(200);
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(
      JSON.stringify({
        ok: true,
        service: "canopy-coop-relay",
        rooms: rooms.size,
        players: allClients.size,
      })
    );
    return;
  }
  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("Not found");
});

server.on("upgrade", (req, socket, head) => {
  const key = req.headers["sec-websocket-key"];
  const upgrade = String(req.headers["upgrade"] || "").toLowerCase();
  if (!key || upgrade !== "websocket") {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash("sha1")
    .update(key + WS_GUID)
    .digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  const client = new WsClient(socket);
  if (head && head.length > 0) {
    client._onData(head);
  }
});

setInterval(() => {
  const now = Date.now();
  for (const client of allClients) {
    if (now - client.lastSeen > IDLE_TIMEOUT_MS) {
      client.close(1001);
    } else {
      client.sendPing();
    }
  }
}, PING_INTERVAL_MS).unref();

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[canopy-coop-relay] Listening on 0.0.0.0:${PORT}`);
});
