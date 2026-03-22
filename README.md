// ws-server.js — hand-rolled WebSocket server (RFC 6455) using Node built-ins
const crypto = require('crypto');
const { EventEmitter } = require('events');

class WSClient extends EventEmitter {
  constructor(socket) {
    super();
    this.socket = socket;
    this.username = null;
    this._buf = Buffer.alloc(0);
    socket.on('data', chunk => this._onData(chunk));
    socket.on('close', () => this.emit('close'));
    socket.on('error', () => socket.destroy());
  }

  _onData(chunk) {
    this._buf = Buffer.concat([this._buf, chunk]);
    while (this._buf.length >= 2) {
      const b0 = this._buf[0], b1 = this._buf[1];
      const opcode = b0 & 0x0f;
      const masked  = !!(b1 & 0x80);
      let payLen = b1 & 0x7f;
      let offset = 2;
      if (payLen === 126) { if (this._buf.length < 4) break; payLen = this._buf.readUInt16BE(2); offset = 4; }
      else if (payLen === 127) { if (this._buf.length < 10) break; payLen = Number(this._buf.readBigUInt64BE(2)); offset = 10; }
      const maskLen = masked ? 4 : 0;
      if (this._buf.length < offset + maskLen + payLen) break;
      let payload = this._buf.slice(offset + maskLen, offset + maskLen + payLen);
      if (masked) {
        const mask = this._buf.slice(offset, offset + 4);
        payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
      }
      this._buf = this._buf.slice(offset + maskLen + payLen);
      if (opcode === 0x8) { this.socket.destroy(); break; }
      if (opcode === 0x9) { this._send(0xa, payload); continue; } // ping → pong
      if (opcode === 0x1 || opcode === 0x2) {
        try { this.emit('message', JSON.parse(payload.toString())); } catch {}
      }
    }
  }

  _send(opcode, data) {
    const payload = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const len = payload.length;
    let header;
    if (len < 126)      header = Buffer.from([0x80 | opcode, len]);
    else if (len < 65536) { header = Buffer.alloc(4); header[0]=0x80|opcode; header[1]=126; header.writeUInt16BE(len,2); }
    else { header = Buffer.alloc(10); header[0]=0x80|opcode; header[1]=127; header.writeBigUInt64BE(BigInt(len),2); }
    try { this.socket.write(Buffer.concat([header, payload])); } catch {}
  }

  send(obj) { this._send(0x1, JSON.stringify(obj)); }
  close()   { this._send(0x8, Buffer.alloc(0)); this.socket.destroy(); }
}

class WSServer extends EventEmitter {
  constructor() { super(); this.clients = new Map(); /* username -> WSClient */ }

  handleUpgrade(req, socket, head) {
    const key = req.headers['sec-websocket-key'];
    if (!key) { socket.destroy(); return; }
    const accept = crypto.createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    const client = new WSClient(socket);
    this.emit('connection', client);
  }

  broadcast(obj, skipUsername) {
    for (const [uname, client] of this.clients) {
      if (uname !== skipUsername) client.send(obj);
    }
  }

  sendTo(username, obj) {
    const c = this.clients.get(username);
    if (c) c.send(obj);
  }
}

module.exports = { WSServer };
