import express from 'express';
import type { Request, Response } from 'express';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { WebSocketServer, WebSocket } from 'ws';
import dotenv from 'dotenv';
import type { PairingEngineOptions } from './src/server/pairingEngine.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);

const PORT = Number(process.env.PORT) || 3000;
const ID_REGEX = /^[a-zA-Z0-9_\-]{1,128}$/;

interface PrivacySettings {
  privacyLastSeen: 'everyone' | 'contacts' | 'nobody';
  privacyPhoto: 'everyone' | 'contacts' | 'nobody';
  privacyAbout: 'everyone' | 'contacts' | 'nobody';
  privacyCalls: 'everyone' | 'contacts' | 'silence_unknown';
  readReceipts: boolean;
}

interface UserSessionRecord {
  uid: string;
  paksapCode: string;
  displayName: string;
  keyFingerprint: string;
  identityKeyPub: string;
  ecdhKeyPub: string;
  privacy: PrivacySettings;
  contacts: Set<string>;
  blocked: Set<string>;
  lastSeenAt: number;
  sockets: Set<WebSocket>;
}

interface RoomPeer {
  peerId: string;
  displayName: string;
  ecdhKeyPub: string;
  identityKeyPub: string;
  keyFingerprint: string;
  ws: WebSocket;
}

const users = new Map<string, UserSessionRecord>();
const rooms = new Map<string, Map<string, RoomPeer>>();
const socketToUid = new Map<WebSocket, string>();
const socketToDeviceId = new Map<WebSocket, string>();
const socketToPcToken = new Map<WebSocket, string>();
const socketToPcValidatedAt = new Map<WebSocket, number>();
const pairingSockets = new Map<string, Set<WebSocket>>();
const socketToRoom = new Map<WebSocket, { roomId: string; peerId: string }>();

function safeSend(ws: WebSocket, payload: unknown) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function sendToUser(uid: string, payload: unknown) {
  const user = users.get(uid);
  if (!user) return false;
  let delivered = false;
  for (const sock of user.sockets) {
    if (sock.readyState === WebSocket.OPEN) {
      sock.send(JSON.stringify(payload));
      delivered = true;
    }
  }
  return delivered;
}

function isBlockedEitherWay(uidA: string, uidB: string): boolean {
  const userA = users.get(uidA);
  const userB = users.get(uidB);
  if (userA && userA.blocked.has(uidB)) return true;
  if (userB && userB.blocked.has(uidA)) return true;
  return false;
}

function canViewPresence(viewerUid: string, target: UserSessionRecord): boolean {
  if (isBlockedEitherWay(viewerUid, target.uid)) return false;
  if (target.privacy.privacyLastSeen === 'nobody') return false;
  if (target.privacy.privacyLastSeen === 'contacts') {
    return target.contacts.has(viewerUid);
  }
  return true;
}

function broadcastPresenceToContacts(targetUid: string) {
  const target = users.get(targetUid);
  if (!target) return;
  const isOnline = target.sockets.size > 0;

  for (const [viewerUid] of users.entries()) {
    if (viewerUid === targetUid) continue;
    const allowed = canViewPresence(viewerUid, target);
    sendToUser(viewerUid, {
      type: 'presence:update',
      uid: targetUid,
      online: allowed ? isOnline : false,
      lastSeenAt: allowed ? target.lastSeenAt : null,
      hidden: !allowed,
    });
  }
}

export async function createPaksapApp(pairingOptions: Partial<PairingEngineOptions> = {}) {
  // Load .env before importing Firebase Admin modules: those modules resolve
  // credentials/project configuration during initialization.
  dotenv.config();
  const { PairingEngine } = await import('./src/server/pairingEngine.ts');
  const app = express();
  // Railway terminates TLS at its proxy. Trust the single platform proxy so
  // Express rate limits use the originating client IP rather than one shared proxy IP.
  if (process.env.NODE_ENV === 'production') app.set('trust proxy', 1);
  app.use(express.json({ limit: '128kb' }));

  const pairingEngine = new PairingEngine({
    ...pairingOptions,
    onPairingStatusPush: (pairingId, payload) => {
      const sockets = pairingSockets.get(pairingId);
      if (!sockets) return;
      for (const s of sockets) {
        safeSend(s, payload);
      }
    },
    onDeviceRevokedPush: (uid, deviceId) => {
      const user = users.get(uid);
      if (!user) return;
      for (const sock of Array.from(user.sockets)) {
        if (socketToDeviceId.get(sock) === deviceId) {
          safeSend(sock, { type: 'session:revoked', deviceId });
          sock.close(4001, 'Device session revoked');
          user.sockets.delete(sock);
          socketToUid.delete(sock);
          socketToDeviceId.delete(sock);
        }
      }
      // Notify remaining active devices (e.g. mobile/other PCs) to refresh device list
      sendToUser(uid, { type: 'devices:updated' });
    },
    onSnapshotUpdatedPush: (uid, targetDeviceId, encryptedSnapshot) => {
      const user = users.get(uid);
      if (!user) return;
      for (const sock of user.sockets) {
        if (socketToDeviceId.get(sock) === targetDeviceId) {
          safeSend(sock, { type: 'linked:snapshot', encryptedSnapshot });
        }
      }
    },
  });

  app.use('/api', pairingEngine.router());

  app.get('/api/health', (_req, res) => {
    const turnConfigured = Boolean(
      process.env.TURN_URLS?.trim() &&
      process.env.TURN_USERNAME?.trim() &&
      process.env.TURN_CREDENTIAL?.trim()
    );
    const production = process.env.NODE_ENV === 'production';
    const firebaseAdminConfigured = Boolean(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64 ||
      process.env.GOOGLE_APPLICATION_CREDENTIALS
    );
    res.json({
      ok: true,
      service: 'paksap-signaling',
      capabilities: {
        websocketSignaling: true,
        qrPairing: !production || firebaseAdminConfigured,
        turnRelay: turnConfigured,
      },
      warnings: [
        ...(production && !firebaseAdminConfigured ? ['Firebase Admin credentials are not configured; Firestore-backed QR pairing will not be available.'] : []),
        ...(production && !process.env.PAKSAP_SESSION_SECRET ? ['PAKSAP_SESSION_SECRET is missing; the service cannot start safely.'] : []),
        ...(!turnConfigured ? ['TURN is not configured; calls may fail on restrictive networks.'] : []),
      ],
    });
  });

  app.get('/api/ice-servers', (_req, res) => {
    const iceServers: Array<Record<string, unknown>> = [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' },
      { urls: 'stun:stun2.l.google.com:19302' },
    ];
    const turnUrls = (process.env.TURN_URLS || '')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);
    const turnUsername = process.env.TURN_USERNAME || '';
    const turnCredential = process.env.TURN_CREDENTIAL || '';
    if (turnUrls.length && turnUsername && turnCredential) {
      iceServers.push({ urls: turnUrls, username: turnUsername, credential: turnCredential });
    }
    res.json({ iceServers });
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 131072 });

  wss.on('connection', (ws: WebSocket) => {
    ws.on('message', async (raw) => {
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return;
      }

      const type = typeof msg.type === 'string' ? msg.type : '';

      // Re-check persisted linked-PC authorization on every subsequent message,
      // not only at WebSocket connection time. Revocation/expiry therefore
      // blocks further signaling even if a socket was already established.
      const activePcToken = socketToPcToken.get(ws);
      if (activePcToken) {
        const lastValidatedAt = socketToPcValidatedAt.get(ws) || 0;
        if (Date.now() - lastValidatedAt >= 15_000) {
          const activeSession = await pairingEngine.verifyPcSessionToken(activePcToken);
          if (!activeSession) {
            socketToPcToken.delete(ws);
            socketToPcValidatedAt.delete(ws);
            safeSend(ws, { type: 'session:revoked', reason: 'Linked PC session expired or revoked' });
            ws.close(4001, 'Session invalid');
            return;
          }
          socketToPcValidatedAt.set(ws, Date.now());
        }
      }

      if (type === 'pairing:subscribe') {
        const pid = typeof msg.pairingId === 'string' ? msg.pairingId : '';
        const bind = typeof msg.browserBindToken === 'string' ? msg.browserBindToken : '';
        if (!pid || !await pairingEngine.validatePairingSocketBind(pid, bind)) {
          return;
        }
        let set = pairingSockets.get(pid);
        if (!set) {
          set = new Set();
          pairingSockets.set(pid, set);
        }
        set.add(ws);
        return;
      }

      if (type === 'auth:register') {
        // If registering as a linked PC session, strictly validate the HMAC session token
        const pcToken = typeof msg.pcSessionToken === 'string' ? msg.pcSessionToken : '';
        const idToken = typeof msg.idToken === 'string' ? msg.idToken : '';
        let uid = typeof msg.uid === 'string' && ID_REGEX.test(msg.uid) ? msg.uid : '';
        let deviceId = typeof msg.deviceId === 'string' && ID_REGEX.test(msg.deviceId) ? msg.deviceId : '';

        if (pcToken) {
          const verifiedSession = await pairingEngine.verifyPcSessionToken(pcToken);
          if (!verifiedSession) {
            safeSend(ws, { type: 'session:revoked', reason: 'Invalid or expired PC session' });
            ws.close(4001, 'Session invalid');
            return;
          }
          uid = verifiedSession.uid;
          deviceId = verifiedSession.deviceId;
          socketToPcToken.set(ws, pcToken);
          socketToPcValidatedAt.set(ws, Date.now());
        } else {
          socketToPcToken.delete(ws);
          socketToPcValidatedAt.delete(ws);
          try {
            const verifiedUser = await pairingEngine.verifyFirebaseIdToken(idToken);
            if (!verifiedUser.emailVerified || (uid && uid !== verifiedUser.uid)) {
              throw new Error('Firebase account is unverified or UID does not match.');
            }
            uid = verifiedUser.uid;
          } catch {
            safeSend(ws, { type: 'auth:error', reason: 'A valid, verified Firebase sign-in is required.' });
            ws.close(4003, 'Authentication required');
            return;
          }
        }

        const previousUid = socketToUid.get(ws);
        if (previousUid && previousUid !== uid) {
          const previousUser = users.get(previousUid);
          if (previousUser) {
            previousUser.sockets.delete(ws);
            if (previousUser.sockets.size === 0) {
              previousUser.lastSeenAt = Date.now();
              broadcastPresenceToContacts(previousUid);
            }
          }
          socketToUid.delete(ws);
          socketToDeviceId.delete(ws);
        }

        const existing = users.get(uid);
        const privacyInput = (msg.privacy && typeof msg.privacy === 'object' ? msg.privacy : {}) as Partial<PrivacySettings>;
        const privacy: PrivacySettings = {
          privacyLastSeen:
            privacyInput.privacyLastSeen === 'contacts' || privacyInput.privacyLastSeen === 'nobody'
              ? privacyInput.privacyLastSeen
              : 'everyone',
          privacyPhoto:
            privacyInput.privacyPhoto === 'contacts' || privacyInput.privacyPhoto === 'nobody'
              ? privacyInput.privacyPhoto
              : 'everyone',
          privacyAbout:
            privacyInput.privacyAbout === 'contacts' || privacyInput.privacyAbout === 'nobody'
              ? privacyInput.privacyAbout
              : 'everyone',
          privacyCalls:
            privacyInput.privacyCalls === 'contacts' || privacyInput.privacyCalls === 'silence_unknown'
              ? privacyInput.privacyCalls
              : 'everyone',
          readReceipts: typeof privacyInput.readReceipts === 'boolean' ? privacyInput.readReceipts : true,
        };

        const contactsArr = Array.isArray(msg.contacts)
          ? msg.contacts.filter((c): c is string => typeof c === 'string' && ID_REGEX.test(c))
          : [];
        const blockedArr = Array.isArray(msg.blocked)
          ? msg.blocked.filter((b): b is string => typeof b === 'string' && ID_REGEX.test(b))
          : [];

        const record: UserSessionRecord = existing ?? {
          uid,
          paksapCode: typeof msg.paksapCode === 'string' ? msg.paksapCode.slice(0, 24) : '',
          displayName: typeof msg.displayName === 'string' ? msg.displayName.slice(0, 64) : 'Paksap User',
          keyFingerprint: typeof msg.keyFingerprint === 'string' ? msg.keyFingerprint.slice(0, 128) : '',
          identityKeyPub: typeof msg.identityKeyPub === 'string' ? msg.identityKeyPub.slice(0, 512) : '',
          ecdhKeyPub: typeof msg.ecdhKeyPub === 'string' ? msg.ecdhKeyPub.slice(0, 512) : '',
          privacy,
          contacts: new Set(contactsArr),
          blocked: new Set(blockedArr),
          lastSeenAt: Date.now(),
          sockets: new Set(),
        };

        record.paksapCode = typeof msg.paksapCode === 'string' ? msg.paksapCode.slice(0, 24) : record.paksapCode;
        record.displayName = typeof msg.displayName === 'string' ? msg.displayName.slice(0, 64) : record.displayName;
        record.keyFingerprint = typeof msg.keyFingerprint === 'string' ? msg.keyFingerprint.slice(0, 128) : record.keyFingerprint;
        record.identityKeyPub = typeof msg.identityKeyPub === 'string' ? msg.identityKeyPub.slice(0, 512) : record.identityKeyPub;
        record.ecdhKeyPub = typeof msg.ecdhKeyPub === 'string' ? msg.ecdhKeyPub.slice(0, 512) : record.ecdhKeyPub;
        record.privacy = privacy;
        record.contacts = new Set(contactsArr);
        record.blocked = new Set(blockedArr);
        record.lastSeenAt = Date.now();
        record.sockets.add(ws);

        users.set(uid, record);
        socketToUid.set(ws, uid);
        if (deviceId) {
          socketToDeviceId.set(ws, deviceId);
        }

        safeSend(ws, { type: 'auth:ready', uid, deviceId });
        broadcastPresenceToContacts(uid);
        return;
      }

      // E2EE Room Link Mode (works for direct 2-tab / cross-device encrypted call rooms)
      if (type === 'room:join') {
        const roomId = typeof msg.roomId === 'string' && ID_REGEX.test(msg.roomId) ? msg.roomId : '';
        const peerId = typeof msg.peerId === 'string' && ID_REGEX.test(msg.peerId) ? msg.peerId : '';
        if (!roomId || !peerId) return;

        // Direct rooms intentionally support guests, so room IDs act as invite
        // secrets. Bound room creation and membership to prevent unbounded memory
        // growth and peer-ID takeover within an active room.
        const MAX_ACTIVE_ROOMS = 1000;
        const MAX_ROOM_PEERS = 2;
        let room = rooms.get(roomId);
        if (!room) {
          if (rooms.size >= MAX_ACTIVE_ROOMS) {
            safeSend(ws, { type: 'room:error', reason: 'Server is at room capacity.' });
            return;
          }
          room = new Map();
          rooms.set(roomId, room);
        }
        const existingPeer = room.get(peerId);
        if (existingPeer && existingPeer.ws !== ws) {
          safeSend(ws, { type: 'room:error', reason: 'This peer is already connected to the room.' });
          return;
        }
        if (!existingPeer && room.size >= MAX_ROOM_PEERS) {
          safeSend(ws, { type: 'room:error', reason: 'This room already has two participants.' });
          return;
        }
        const previousRoom = socketToRoom.get(ws);
        if (previousRoom && (previousRoom.roomId !== roomId || previousRoom.peerId !== peerId)) {
          const oldRoom = rooms.get(previousRoom.roomId);
          if (oldRoom) {
            oldRoom.delete(previousRoom.peerId);
            for (const other of oldRoom.values()) {
              safeSend(other.ws, { type: 'room:peer_left', roomId: previousRoom.roomId, peerId: previousRoom.peerId });
            }
            if (oldRoom.size === 0) rooms.delete(previousRoom.roomId);
          }
          socketToRoom.delete(ws);
        }

        const peer: RoomPeer = {
          peerId,
          displayName: typeof msg.displayName === 'string' ? msg.displayName.slice(0, 64) : 'Guest Peer',
          ecdhKeyPub: typeof msg.ecdhKeyPub === 'string' ? msg.ecdhKeyPub.slice(0, 512) : '',
          identityKeyPub: typeof msg.identityKeyPub === 'string' ? msg.identityKeyPub.slice(0, 512) : '',
          keyFingerprint: typeof msg.keyFingerprint === 'string' ? msg.keyFingerprint.slice(0, 128) : '',
          ws,
        };

        const existingPeers = Array.from(room.values()).map((p) => ({
          peerId: p.peerId,
          displayName: p.displayName,
          ecdhKeyPub: p.ecdhKeyPub,
          identityKeyPub: p.identityKeyPub,
          keyFingerprint: p.keyFingerprint,
        }));

        room.set(peerId, peer);
        socketToRoom.set(ws, { roomId, peerId });

        safeSend(ws, { type: 'room:peers', roomId, peers: existingPeers });
        for (const other of room.values()) {
          if (other.peerId !== peerId) {
            safeSend(other.ws, {
              type: 'room:peer_joined',
              roomId,
              peer: {
                peerId: peer.peerId,
                displayName: peer.displayName,
                ecdhKeyPub: peer.ecdhKeyPub,
                identityKeyPub: peer.identityKeyPub,
                keyFingerprint: peer.keyFingerprint,
              },
            });
          }
        }
        return;
      }

      if (type === 'room:signal') {
        const ctx = socketToRoom.get(ws);
        if (!ctx) return;
        const room = rooms.get(ctx.roomId);
        if (!room) return;
        const targetPeerId = typeof msg.targetPeerId === 'string' ? msg.targetPeerId : '';
        const target = room.get(targetPeerId);
        if (!target) return;
        safeSend(target.ws, {
          type: 'room:signal',
          roomId: ctx.roomId,
          fromPeerId: ctx.peerId,
          signal: msg.signal,
        });
        return;
      }

      if (type === 'room:leave') {
        const ctx = socketToRoom.get(ws);
        if (!ctx) return;
        const room = rooms.get(ctx.roomId);
        if (room) {
          room.delete(ctx.peerId);
          for (const other of room.values()) {
            safeSend(other.ws, { type: 'room:peer_left', roomId: ctx.roomId, peerId: ctx.peerId });
          }
          if (room.size === 0) rooms.delete(ctx.roomId);
        }
        socketToRoom.delete(ws);
        return;
      }

      // Authenticated User Events
      const senderUid = socketToUid.get(ws);
      if (!senderUid) return;
      const sender = users.get(senderUid);
      if (!sender) return;

      if (type === 'block:sync') {
        const blockedArr = Array.isArray(msg.blocked)
          ? msg.blocked.filter((b): b is string => typeof b === 'string' && ID_REGEX.test(b))
          : [];
        sender.blocked = new Set(blockedArr);
        broadcastPresenceToContacts(senderUid);
        return;
      }

      if (type === 'contacts:sync') {
        const contactsArr = Array.isArray(msg.contacts)
          ? msg.contacts.filter((c): c is string => typeof c === 'string' && ID_REGEX.test(c))
          : [];
        sender.contacts = new Set(contactsArr);
        broadcastPresenceToContacts(senderUid);
        return;
      }

      if (type === 'privacy:sync') {
        const p = (msg.privacy && typeof msg.privacy === 'object' ? msg.privacy : {}) as Partial<PrivacySettings>;
        sender.privacy = {
          privacyLastSeen:
            p.privacyLastSeen === 'contacts' || p.privacyLastSeen === 'nobody' ? p.privacyLastSeen : 'everyone',
          privacyPhoto: p.privacyPhoto === 'contacts' || p.privacyPhoto === 'nobody' ? p.privacyPhoto : 'everyone',
          privacyAbout: p.privacyAbout === 'contacts' || p.privacyAbout === 'nobody' ? p.privacyAbout : 'everyone',
          privacyCalls:
            p.privacyCalls === 'contacts' || p.privacyCalls === 'silence_unknown' ? p.privacyCalls : 'everyone',
          readReceipts: typeof p.readReceipts === 'boolean' ? p.readReceipts : true,
        };
        broadcastPresenceToContacts(senderUid);
        return;
      }

      if (type === 'presence:query') {
        const targetUid = typeof msg.targetUid === 'string' && ID_REGEX.test(msg.targetUid) ? msg.targetUid : '';
        if (!targetUid) return;
        const target = users.get(targetUid);
        if (!target) {
          safeSend(ws, { type: 'presence:update', uid: targetUid, online: false, lastSeenAt: null, hidden: true });
          return;
        }
        const allowed = canViewPresence(senderUid, target);
        safeSend(ws, {
          type: 'presence:update',
          uid: targetUid,
          online: allowed ? target.sockets.size > 0 : false,
          lastSeenAt: allowed ? target.lastSeenAt : null,
          hidden: !allowed,
        });
        return;
      }

      const targetUid = typeof msg.targetUid === 'string' && ID_REGEX.test(msg.targetUid) ? msg.targetUid : '';
      if (!targetUid) return;

      // WhatsApp Blocking Gate: drop all signaling, messages, typing, receipts, calls silently if blocked
      if (isBlockedEitherWay(senderUid, targetUid)) {
        return;
      }

      if (type === 'typing:send') {
        sendToUser(targetUid, {
          type: 'typing:update',
          fromUid: senderUid,
          isTyping: Boolean(msg.isTyping),
        });
        return;
      }

      // Ephemeral WebRTC signalling only: SDP/ICE is relayed in memory to
      // currently connected sockets and is never written to Firestore or disk.
      // The recipient must be online; there is deliberately no offline queue.
      if (type === 'rtc:offer' || type === 'rtc:answer' || type === 'rtc:ice' || type === 'rtc:hangup') {
        const target = users.get(targetUid);
        const online = Boolean(target && [...target.sockets].some(sock => sock.readyState === WebSocket.OPEN));
        if (!online) {
          safeSend(ws, { type: 'rtc:unavailable', targetUid, reason: 'offline' });
          return;
        }

        const sessionId = typeof msg.sessionId === 'string' && /^[A-Za-z0-9_-]{12,80}$/.test(msg.sessionId)
          ? msg.sessionId : '';
        if (!sessionId) {
          safeSend(ws, { type: 'rtc:error', targetUid, reason: 'invalid-session' });
          return;
        }

        if (type === 'rtc:offer' || type === 'rtc:answer') {
          const sdp = typeof msg.sdp === 'string' ? msg.sdp : '';
          if (!sdp || sdp.length > 48_000) {
            safeSend(ws, { type: 'rtc:error', targetUid, sessionId, reason: 'invalid-sdp' });
            return;
          }
          const delivered = sendToUser(targetUid, {
            type,
            fromUid: senderUid,
            sessionId,
            sdp,
          });
          if (!delivered) safeSend(ws, { type: 'rtc:unavailable', targetUid, sessionId, reason: 'offline' });
          return;
        }

        if (type === 'rtc:ice') {
          const candidate = msg.candidate;
          if (!candidate || typeof candidate !== 'object' ||
              JSON.stringify(candidate).length > 4_000) {
            safeSend(ws, { type: 'rtc:error', targetUid, sessionId, reason: 'invalid-candidate' });
            return;
          }
          const delivered = sendToUser(targetUid, {
            type: 'rtc:ice',
            fromUid: senderUid,
            sessionId,
            candidate,
          });
          if (!delivered) safeSend(ws, { type: 'rtc:unavailable', targetUid, sessionId, reason: 'offline' });
          return;
        }

        sendToUser(targetUid, { type: 'rtc:hangup', fromUid: senderUid, sessionId });
        return;
      }

      if (type === 'chat:envelope') {
        const delivered = sendToUser(targetUid, {
          type: 'chat:envelope',
          fromUid: senderUid,
          envelope: msg.envelope,
        });
        if (delivered) {
          sendToUser(senderUid, {
            type: 'receipt:update',
            fromUid: targetUid,
            msgId: msg.msgId,
            status: 'delivered',
          });
        }
        return;
      }

      if (type === 'receipt:update') {
        const status = msg.status === 'read' ? 'read' : 'delivered';
        const target = users.get(targetUid);
        if (status === 'read' && (!sender.privacy.readReceipts || (target && !target.privacy.readReceipts))) {
          return;
        }
        sendToUser(targetUid, {
          type: 'receipt:update',
          fromUid: senderUid,
          msgId: msg.msgId,
          status,
        });
        return;
      }

      if (type === 'call:offer') {
        const target = users.get(targetUid);
        if (target && target.privacy.privacyCalls === 'silence_unknown' && !target.contacts.has(senderUid)) {
          sendToUser(targetUid, {
            type: 'call:silenced_unknown',
            fromUid: senderUid,
            fromName: sender.displayName,
            mediaType: msg.mediaType === 'video' ? 'video' : 'audio',
          });
          return;
        }
        if (target && target.privacy.privacyCalls === 'contacts' && !target.contacts.has(senderUid)) {
          return;
        }
        sendToUser(targetUid, {
          type: 'call:incoming',
          callId: msg.callId,
          fromUid: senderUid,
          fromName: sender.displayName,
          fromCode: sender.paksapCode,
          mediaType: msg.mediaType === 'video' ? 'video' : 'audio',
          sdp: msg.sdp,
          ephemeralCallPub: msg.ephemeralCallPub,
          signature: msg.signature,
          identityKeyPub: sender.identityKeyPub,
        });
        return;
      }

      if (
        type === 'call:answer' ||
        type === 'call:ice' ||
        type === 'call:hangup' ||
        type === 'call:decline' ||
        type === 'call:busy' ||
        type === 'call:media_state' ||
        type === 'call:upgrade_video'
      ) {
        sendToUser(targetUid, {
          ...msg,
          fromUid: senderUid,
        });
      }
    });

    ws.on('close', () => {
      const uid = socketToUid.get(ws);
      if (uid) {
        socketToUid.delete(ws);
        socketToDeviceId.delete(ws);
        socketToPcToken.delete(ws);
        socketToPcValidatedAt.delete(ws);
        const rec = users.get(uid);
        if (rec) {
          rec.sockets.delete(ws);
          rec.lastSeenAt = Date.now();
          broadcastPresenceToContacts(uid);
        }
      }
      for (const [pid, set] of pairingSockets.entries()) {
        if (set.has(ws)) {
          set.delete(ws);
          if (set.size === 0) pairingSockets.delete(pid);
        }
      }
      const roomCtx = socketToRoom.get(ws);
      if (roomCtx) {
        socketToRoom.delete(ws);
        const room = rooms.get(roomCtx.roomId);
        if (room) {
          room.delete(roomCtx.peerId);
          for (const other of room.values()) {
            safeSend(other.ws, { type: 'room:peer_left', roomId: roomCtx.roomId, peerId: roomCtx.peerId });
          }
          if (room.size === 0) rooms.delete(roomCtx.roomId);
        }
      }
    });
  });

  return { app, server, wss, pairingEngine };
}

async function startServer() {
  const { app, server } = await createPaksapApp();

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Paksap E2EE server running on http://0.0.0.0:${PORT}`);
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  startServer().catch((err) => {
    console.error('Failed to start Paksap server:', err);
    process.exit(1);
  });
}
