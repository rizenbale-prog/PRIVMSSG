// server.js — Priv messaging server
const http   = require('http');
const fs     = require('fs');
const path   = require('path');
const url    = require('url');
const crypto = require('crypto');

const db  = require('./db');
const { WSServer } = require('./ws-server');

const PORT = process.env.PORT || 3000;

// ── Session store (in-memory, keyed by token) ────────────────────
const sessions = new Map(); // token -> username

function createSession(username) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, username);
  return token;
}
function getSession(token) { return sessions.get(token) || null; }

// ── Static file helper ────────────────────────────────────────────
const MIME = {
  '.html': 'text/html', '.js': 'application/javascript',
  '.css': 'text/css',   '.ico': 'image/x-icon'
};

function serveStatic(res, filePath) {
  try {
    const data = fs.readFileSync(filePath);
    const ext  = path.extname(filePath);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'text/plain' });
    res.end(data);
  } catch {
    res.writeHead(404); res.end('Not found');
  }
}

// ── JSON helpers ──────────────────────────────────────────────────
function json(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => { try { resolve(JSON.parse(body)); } catch { resolve({}); } });
    req.on('error', reject);
  });
}

function authMiddleware(req) {
  const auth = req.headers['authorization'] || '';
  const token = auth.replace('Bearer ', '').trim();
  return getSession(token);
}

// ── WebSocket server ──────────────────────────────────────────────
const wss = new WSServer();

wss.on('connection', client => {
  client.on('message', msg => {
    if (msg.type === 'auth') {
      const username = getSession(msg.token);
      if (!username) { client.close(); return; }
      client.username = username;
      // Remove old socket for same user if reconnecting
      const old = wss.clients.get(username);
      if (old && old !== client) old.close();
      wss.clients.set(username, client);
      client.send({ type: 'auth_ok', username });
    }
  });
  client.on('close', () => {
    if (client.username) wss.clients.delete(client.username);
  });
});

// ── HTTP server ───────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const parsed  = url.parse(req.url, true);
  const pathname = parsed.pathname;
  const method   = req.method;

  // CORS preflight
  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Authorization'
    });
    return res.end();
  }

  // ── API routes ───────────────────────────────────────────────
  if (pathname.startsWith('/api/')) {

    // POST /api/login  { username }
    if (pathname === '/api/login' && method === 'POST') {
      const { username } = await readBody(req);
      if (!username || !/^[a-z0-9_\-]{3,24}$/.test(username))
        return json(res, 400, { error: 'Invalid username' });
      db.registerUser(username);
      const token = createSession(username);
      return json(res, 200, { token, username });
    }

    // Require auth for everything below
    const username = authMiddleware(req);
    if (!username) return json(res, 401, { error: 'Unauthorized' });

    // GET /api/me
    if (pathname === '/api/me' && method === 'GET') {
      const friends  = db.getFriends(username);
      const requests = db.getRequests(username);
      const accepted = db.popAccepted(username);
      // Auto-add anyone in accepted list as friend
      for (const u of accepted) db.addFriend(username, u);
      return json(res, 200, {
        username,
        friends: db.getFriends(username),
        requests,
        newFriends: accepted
      });
    }

    // POST /api/request  { to }
    if (pathname === '/api/request' && method === 'POST') {
      const { to } = await readBody(req);
      if (!to || !db.userExists(to)) return json(res, 404, { error: 'User not found' });
      if (to === username)            return json(res, 400, { error: "That's you!" });
      if (db.getFriends(username).includes(to)) return json(res, 400, { error: 'Already friends' });

      // If target already sent us a request → auto-accept both sides
      if (db.hasRequest(username, to)) {
        db.addFriend(username, to);
        db.addFriend(to, username);
        db.removeRequest(username, to);
        // Notify the other user via WS
        wss.sendTo(to, { type: 'friend_accepted', by: username });
        return json(res, 200, { status: 'auto_accepted', friend: to });
      }

      const sent = db.sendRequest(username, to);
      // Notify target via WS if online
      wss.sendTo(to, { type: 'friend_request', from: username });
      return json(res, 200, { status: sent ? 'sent' : 'already_sent' });
    }

    // POST /api/accept  { from }
    if (pathname === '/api/accept' && method === 'POST') {
      const { from } = await readBody(req);
      if (!db.userExists(from)) return json(res, 404, { error: 'User not found' });
      db.addFriend(username, from);
      db.addFriend(from, username);
      db.removeRequest(username, from);
      db.pushAccepted(from, username); // so they pick it up on next poll/reconnect
      wss.sendTo(from, { type: 'friend_accepted', by: username });
      return json(res, 200, { status: 'accepted' });
    }

    // POST /api/decline  { from }
    if (pathname === '/api/decline' && method === 'POST') {
      const { from } = await readBody(req);
      db.removeRequest(username, from);
      return json(res, 200, { status: 'declined' });
    }

    // GET /api/messages?with=username&after=ts
    if (pathname === '/api/messages' && method === 'GET') {
      const other  = parsed.query.with;
      const afterTs = parseInt(parsed.query.after || '0');
      if (!other || !db.getFriends(username).includes(other))
        return json(res, 403, { error: 'Not friends' });
      const msgs = db.getMessagesAfter(username, other, afterTs);
      return json(res, 200, { messages: msgs });
    }

    // POST /api/messages  { to, text }
    if (pathname === '/api/messages' && method === 'POST') {
      const { to, text } = await readBody(req);
      if (!text || !text.trim())          return json(res, 400, { error: 'Empty message' });
      if (!db.getFriends(username).includes(to)) return json(res, 403, { error: 'Not friends' });
      const msg = db.addMessage(username, to, text.trim());
      // Push to recipient via WS if online
      wss.sendTo(to, { type: 'message', message: msg });
      return json(res, 200, { message: msg });
    }

    return json(res, 404, { error: 'Not found' });
  }

  // ── Serve static files ────────────────────────────────────────
  if (pathname === '/' || pathname === '/index.html') {
    return serveStatic(res, path.join(__dirname, 'public', 'index.html'));
  }
  serveStatic(res, path.join(__dirname, 'public', pathname));
});

// Hook WebSocket upgrade
server.on('upgrade', (req, socket, head) => {
  if (req.url === '/ws') wss.handleUpgrade(req, socket, head);
  else socket.destroy();
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`\n  ✦ priv. is running`);
  console.log(`  → http://localhost:${PORT}\n`);
});
