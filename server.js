'use strict';

const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');
const { handleAuth } = require('./auth');

const PORT = Number(process.env.PORT) || 3000;
const MAX_ROOM_SIZE = 2;
const MAX_MESSAGE_BYTES = 64 * 1024;

// roomId -> Set<WebSocket>
const rooms = new Map();

const server = http.createServer(async (req, res) => {
  if (await handleAuth(req, res)) return;
  if (req.url === '/' || req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, service: 'signaling-server', rooms: rooms.size }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify({ ok: false, error: 'not_found' }));
});

const wss = new WebSocketServer({ server, maxPayload: MAX_MESSAGE_BYTES });

function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}

function leaveRoom(ws) {
  const roomId = ws.roomId;
  if (!roomId) return;
  const room = rooms.get(roomId);
  if (room) {
    room.delete(ws);
    for (const peer of room) send(peer, { type: 'peer-left', roomId });
    if (room.size === 0) rooms.delete(roomId);
  }
  ws.roomId = null;
}

function joinRoom(ws, roomId) {
  if (typeof roomId !== 'string' || !roomId.trim() || roomId.length > 128) {
    send(ws, { type: 'error', message: 'invalid_room' });
    return;
  }
  roomId = roomId.trim();
  if (ws.roomId === roomId) {
    send(ws, { type: 'joined', roomId, peers: (rooms.get(roomId)?.size || 1) - 1 });
    return;
  }
  leaveRoom(ws);

  let room = rooms.get(roomId);
  if (!room) {
    room = new Set();
    rooms.set(roomId, room);
  }
  if (room.size >= MAX_ROOM_SIZE) {
    send(ws, { type: 'room-full', roomId });
    return;
  }

  const peersBefore = room.size;
  room.add(ws);
  ws.roomId = roomId;
  send(ws, { type: 'joined', roomId, peers: peersBefore });
  for (const peer of room) {
    if (peer !== ws) send(peer, { type: 'peer-joined', roomId });
  }
}

wss.on('connection', (ws) => {
  ws.roomId = null;
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  send(ws, { type: 'welcome', message: 'signaling-server ready' });

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      send(ws, { type: 'error', message: 'invalid_json' });
      return;
    }

    if (!msg || typeof msg.type !== 'string') {
      send(ws, { type: 'error', message: 'invalid_message' });
      return;
    }

    if (msg.type === 'join') {
      joinRoom(ws, msg.roomId);
      return;
    }
    if (msg.type === 'leave') {
      leaveRoom(ws);
      send(ws, { type: 'left' });
      return;
    }
    if (msg.type === 'ping') {
      send(ws, { type: 'pong' });
      return;
    }

    // Relay WebRTC signaling messages to the other phone in the room.
    if (['offer', 'answer', 'ice-candidate', 'call', 'accept', 'reject', 'hangup'].includes(msg.type)) {
      if (!ws.roomId) {
        send(ws, { type: 'error', message: 'join_room_first' });
        return;
      }
      const room = rooms.get(ws.roomId);
      let delivered = 0;
      if (room) {
        for (const peer of room) {
          if (peer !== ws && peer.readyState === WebSocket.OPEN) {
            peer.send(JSON.stringify({ ...msg, roomId: ws.roomId }));
            delivered++;
          }
        }
      }
      if (delivered === 0) send(ws, { type: 'no-peer', roomId: ws.roomId });
      return;
    }

    send(ws, { type: 'error', message: 'unknown_type', receivedType: msg.type });
  });

  ws.on('close', () => leaveRoom(ws));
  ws.on('error', () => leaveRoom(ws));
});

// Drop dead connections so a room does not stay "full" forever.
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 30000);
heartbeat.unref();

server.listen(PORT, () => {
  console.log(`signaling-server listening on port ${PORT}`);
});
