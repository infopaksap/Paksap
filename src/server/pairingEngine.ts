import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { Request, Response, Router } from 'express';
import express from 'express';
import { applicationDefault, cert, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import type { PairingStorage, StorageResult } from './pairingStorage.ts';
import { InMemoryPairingStorage } from './inMemoryPairingStorage.ts';
import { FirestorePairingStorage } from './firestorePairingStorage.ts';

const ID_REGEX = /^[a-zA-Z0-9_\-]{1,128}$/;

export interface PairingCreateInput {
  pcDeviceId: string;
  deviceName: string;
  deviceType: 'desktop' | 'tablet' | 'web';
  browser: string;
  pcEcdhPub: string;
  pcSignPub: string;
  pcFingerprint: string;
  approxLocation?: string;
}

export interface PairingRequestRecord {
  pairingId: string;
  challenge: string;
  browserBindToken: string;
  pcDeviceId: string;
  deviceName: string;
  deviceType: 'desktop' | 'tablet' | 'web';
  browser: string;
  approxLocation: string;
  pcEcdhPub: string;
  pcSignPub: string;
  pcFingerprint: string;
  status: 'pending' | 'scanned' | 'approved' | 'rejected' | 'expired';
  scannedByUid: string | null;
  approvedByUid: string | null;
  consumed: boolean;
  sessionClaimed: boolean;
  processing: boolean;
  createdAt: number;
  expiresAt: number;
  // Single-use encrypted key material relayed from Mobile -> PC (zero-knowledge to server)
  wrappedKeyBundle?: string;
  encryptedSnapshot?: string;
  mobileEcdhPub?: string;
  mobileSignPub?: string;
  mobileProfile?: Record<string, unknown>;
  issuedPcToken?: string;
  issuedSessionExpiresAt?: number;
}

export interface LinkedDeviceRecord {
  deviceId: string;
  ownerId: string;
  deviceName: string;
  deviceType: 'mobile' | 'desktop' | 'tablet' | 'web';
  browser: string;
  approxLocation: string;
  deviceEcdhPub: string;
  deviceSignPub: string;
  deviceFingerprint: string;
  status: 'active' | 'revoked' | 'expired';
  isPrimary: boolean;
  linkedAt: number;
  lastActiveAt: number;
}

export interface LinkedSessionRecord {
  sessionId: string;
  uid: string;
  deviceId: string;
  issuedAt: number;
  expiresAt: number;
  lastActiveAt: number;
  revoked: boolean;
}

export interface PairingEngineOptions {
  pairingTtlMs?: number;
  sessionTtlMs?: number;
  sessionSecret?: string;
  verifyFirebaseIdToken?: (idToken: string) => Promise<{ uid: string; email?: string; emailVerified?: boolean }>;
  onPairingStatusPush?: (pairingId: string, payload: Record<string, unknown>) => void;
  onDeviceRevokedPush?: (uid: string, deviceId: string) => void;
  onSnapshotUpdatedPush?: (uid: string, targetDeviceId: string, encryptedSnapshot: string) => void;
  storage?: PairingStorage;
}

function safeCompare(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function loadFirebaseProjectId(): string | null {
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return null;
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8')) as { projectId?: string };
    if (!raw.projectId || raw.projectId === 'remixed-project-id') return null;
    return raw.projectId;
  } catch {
    return null;
  }
}

function defaultVerifyFirebaseIdToken() {
  const projectId = process.env.FIREBASE_PROJECT_ID || loadFirebaseProjectId();
  if (projectId) {
    const serviceAccountRaw =
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
      (process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64
        ? Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64, 'base64').toString('utf8')
        : '');
    let credential;
    if (serviceAccountRaw) {
      const serviceAccount = JSON.parse(serviceAccountRaw) as {
        project_id?: string;
        client_email?: string;
        private_key?: string;
      };
      if (!serviceAccount.client_email || !serviceAccount.private_key) {
        throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON is missing client_email or private_key.');
      }
      credential = cert({
        projectId: serviceAccount.project_id || projectId,
        clientEmail: serviceAccount.client_email,
        privateKey: serviceAccount.private_key.replace(/\\n/g, '\n'),
      });
    } else {
      credential = applicationDefault();
    }
    const app =
      getApps().find((existing) => existing.name === 'paksap-admin') ||
      initializeApp({ credential, projectId }, 'paksap-admin');
    const adminAuth = getAuth(app);
    return async (idToken: string) => {
      const decoded = await adminAuth.verifyIdToken(idToken);
      return {
        uid: decoded.uid,
        email: decoded.email,
        emailVerified: decoded.email_verified,
      };
    };
  }
  return async () => {
    throw new Error('Firebase projectId not configured');
  };
}

export class PairingEngine {
  readonly pairingTtlMs: number;
  readonly sessionTtlMs: number;
  private readonly sessionSecret: string;
  private readonly verifyFirebaseToken: (idToken: string) => Promise<{ uid: string; email?: string; emailVerified?: boolean }>;
  private readonly options: PairingEngineOptions;
  private readonly storage: PairingStorage;

  constructor(options: PairingEngineOptions = {}) {
    this.pairingTtlMs = options.pairingTtlMs ?? 90_000;
    this.sessionTtlMs = options.sessionTtlMs ?? (Number(process.env.PAKSAP_LINKED_SESSION_TTL_MS) > 0 ? Number(process.env.PAKSAP_LINKED_SESSION_TTL_MS) : 3_600_000);
    const production = process.env.NODE_ENV === 'production';
    const configuredSecret = options.sessionSecret || process.env.PAKSAP_SESSION_SECRET;
    if (production && (!configuredSecret || configuredSecret.length < 32)) {
      throw new Error('PAKSAP_SESSION_SECRET must be configured with at least 32 characters in production.');
    }
    const firebaseCredentialConfigured = Boolean(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64 ||
      process.env.GOOGLE_APPLICATION_CREDENTIALS
    );
    if (production && !options.storage && !firebaseCredentialConfigured) {
      throw new Error('Configure Firebase Admin credentials before starting the production pairing service.');
    }
    this.sessionSecret = configuredSecret || crypto.randomBytes(32).toString('hex');
    this.verifyFirebaseToken = options.verifyFirebaseIdToken ?? defaultVerifyFirebaseIdToken();
    this.options = options;
    this.storage = options.storage ?? (production ? new FirestorePairingStorage() : new InMemoryPairingStorage());
    if (production && !(this.storage instanceof FirestorePairingStorage)) {
      throw new Error('Production pairing must use FirestorePairingStorage. In-memory/custom storage is not allowed.');
    }
  }

  async verifyFirebaseIdToken(idToken: string): Promise<{ uid: string; email?: string; emailVerified?: boolean }> {
    if (!idToken || idToken.length > 8192) throw new Error('A valid Firebase ID token is required.');
    const verified = await this.verifyFirebaseToken(idToken);
    if (!verified.uid || !ID_REGEX.test(verified.uid)) throw new Error('Firebase ID token contains an invalid user ID.');
    return verified;
  }

  private async checkRateLimit(key: string, max: number, windowMs: number): Promise<boolean> {
    return this.storage.checkRateLimit(key, max, windowMs, Date.now());
  }

  private getClientIp(req: Request): string {
    return req.ip || req.socket.remoteAddress || 'unknown';
  }

  private inferApproxLocation(req: Request, clientHint?: string): string {
    const country = req.headers['cf-ipcountry'] || req.headers['x-appengine-country'];
    const city = req.headers['x-appengine-city'];
    if (typeof city === 'string' && typeof country === 'string' && city && country) return `${city}, ${country}`.slice(0, 64);
    if (typeof country === 'string' && country && country !== 'ZZ') return `Region ${country}`.slice(0, 64);
    if (clientHint && typeof clientHint === 'string') return clientHint.replace(/[^\w\s,.\-/]/g, '').slice(0, 64) || 'Browser Session';
    return 'Browser Session';
  }

  private mintPcSessionToken(session: LinkedSessionRecord): string {
    const payload = Buffer.from(JSON.stringify({ sid: session.sessionId, uid: session.uid, did: session.deviceId, iat: session.issuedAt, exp: session.expiresAt })).toString('base64url');
    const sig = crypto.createHmac('sha256', this.sessionSecret).update(payload).digest('base64url');
    return `paksap_pc.${payload}.${sig}`;
  }

  async verifyPcSessionToken(token: string): Promise<LinkedSessionRecord | null> {
    if (!token || !token.startsWith('paksap_pc.')) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [, payloadB64, sigB64] = parts;
    if (!payloadB64 || !sigB64) return null;
    const expectedSig = crypto.createHmac('sha256', this.sessionSecret).update(payloadB64).digest('base64url');
    if (!safeCompare(sigB64, expectedSig)) return null;
    let decoded: { sid?: string; uid?: string; did?: string; iat?: number; exp?: number };
    try { decoded = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')); } catch { return null; }
    if (!decoded.sid || !decoded.uid || !decoded.did || !Number.isFinite(decoded.exp) || !Number.isFinite(decoded.iat)) return null;
    const now = Date.now();
    return this.storage.validateAndTouchSession(decoded.sid, { uid: decoded.uid, deviceId: decoded.did, expiresAt: decoded.exp as number }, now)
      .then((session) => session && session.issuedAt === decoded.iat ? session : null)
      .catch(() => null);
  }

  async authenticateBearer(authHeader: string | undefined): Promise<{ uid: string; authType: 'firebase' | 'linked_pc'; deviceId?: string; sessionId?: string } | null> {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
    const token = authHeader.slice(7).trim();
    if (!token) return null;
    if (token.startsWith('paksap_pc.')) {
      const session = await this.verifyPcSessionToken(token);
      return session ? { uid: session.uid, authType: 'linked_pc', deviceId: session.deviceId, sessionId: session.sessionId } : null;
    }
    try {
      const decoded = await this.verifyFirebaseToken(token);
      if (!decoded.uid || !ID_REGEX.test(decoded.uid) || decoded.emailVerified !== true) return null;
      return { uid: decoded.uid, authType: 'firebase' };
    } catch { return null; }
  }

  async listUserDevices(uid: string, currentDeviceId?: string): Promise<Array<LinkedDeviceRecord & { isCurrent: boolean }>> {
    const devices = await this.storage.listUserDevices(uid, Date.now());
    return devices.map((dev) => ({ ...dev, isCurrent: Boolean(currentDeviceId && dev.deviceId === currentDeviceId) }))
      .sort((a, b) => Number(b.isPrimary) - Number(a.isPrimary) || b.linkedAt - a.linkedAt);
  }

  async createPairingRequest(input: PairingCreateInput, approxLocation: string): Promise<{ pairingId: string; challenge: string; browserBindToken: string; expiresAt: number; qrPayload: string }> {
    const pairingId = crypto.randomUUID();
    const challenge = crypto.randomBytes(24).toString('base64url');
    const browserBindToken = crypto.randomBytes(24).toString('base64url');
    const now = Date.now();
    const expiresAt = now + this.pairingTtlMs;
    const record: PairingRequestRecord = {
      pairingId, challenge, browserBindToken, pcDeviceId: input.pcDeviceId,
      deviceName: input.deviceName.slice(0, 64), deviceType: input.deviceType, browser: input.browser.slice(0, 64),
      approxLocation: approxLocation.slice(0, 64), pcEcdhPub: input.pcEcdhPub.slice(0, 512),
      pcSignPub: input.pcSignPub.slice(0, 512), pcFingerprint: input.pcFingerprint.slice(0, 128),
      status: 'pending', scannedByUid: null, approvedByUid: null, consumed: false, sessionClaimed: false,
      processing: false, createdAt: now, expiresAt,
    };
    await this.storage.createPairing(record);
    const qrPayload = JSON.stringify({ v: 1, app: 'paksap-link', pid: pairingId, ch: challenge, pub: record.pcEcdhPub, fp: record.pcFingerprint });
    return { pairingId, challenge, browserBindToken, expiresAt, qrPayload };
  }

  async revokeDevice(uid: string, deviceId: string): Promise<boolean> {
    const ok = await this.storage.revokeDevice(uid, deviceId, Date.now());
    if (ok) this.options.onDeviceRevokedPush?.(uid, deviceId);
    return ok;
  }

  async validatePairingSocketBind(pairingId: string, bindToken: string): Promise<boolean> {
    try {
      const record = await this.storage.getPairing(pairingId);
      return Boolean(record && record.expiresAt > Date.now() && safeCompare(record.browserBindToken, bindToken));
    } catch {
      return false;
    }
  }

  private sendStorageError(res: Response, result: StorageResult<unknown>, fallback: string): void {
    const map: Record<string, [number, string]> = {
      not_found: [404, 'Pairing request not found.'], expired: [410, 'Pairing request expired.'],
      consumed: [409, 'Pairing request has already been finalized.'], already_claimed: [409, 'Pairing session already claimed.'],
      invalid_challenge: [403, 'Invalid pairing challenge.'], wrong_user: [403, 'This account did not scan the QR code.'],
      already_scanned: [409, 'Another account is already reviewing this pairing request.'],
      revoked: [403, 'This device was previously revoked. Generate a new device identity.'],
      invalid_bind: [403, 'Originating browser session verification failed.'], conflict: [409, 'Pairing state conflict.'],
      inactive: [401, 'Device is inactive.'], primary_device: [400, 'Primary device cannot be removed here.'],
    };
    const [status, message] = map[result.status] || [500, fallback];
    res.status(status).json({ error: message });
  }

  router(): Router {
    const router = express.Router();

    router.post('/pairing/create', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`create:${this.getClientIp(req)}`, 25, 300_000)) { res.status(429).json({ error: 'Too many pairing requests. Wait before refreshing.' }); return; }
        const body = (req.body || {}) as Partial<PairingCreateInput>;
        if (!body.pcDeviceId || !ID_REGEX.test(body.pcDeviceId) || typeof body.pcEcdhPub !== 'string' || body.pcEcdhPub.length < 32 || body.pcEcdhPub.length > 512 || typeof body.pcSignPub !== 'string' || body.pcSignPub.length < 32 || body.pcSignPub.length > 512 || typeof body.pcFingerprint !== 'string' || body.pcFingerprint.length < 16 || body.pcFingerprint.length > 128) {
          res.status(400).json({ error: 'Invalid PC cryptographic device metadata.' }); return;
        }
        const created = await this.createPairingRequest({
          pcDeviceId: body.pcDeviceId, deviceName: typeof body.deviceName === 'string' && body.deviceName.trim() ? body.deviceName.trim() : 'Desktop PC',
          deviceType: body.deviceType === 'tablet' || body.deviceType === 'web' ? body.deviceType : 'desktop',
          browser: typeof body.browser === 'string' && body.browser.trim() ? body.browser.trim() : 'Web Browser',
          pcEcdhPub: body.pcEcdhPub, pcSignPub: body.pcSignPub, pcFingerprint: body.pcFingerprint,
        }, this.inferApproxLocation(req, body.approxLocation));
        res.json(created);
      } catch (error) { res.status(503).json({ error: 'Pairing storage is unavailable.', detail: process.env.NODE_ENV === 'production' ? undefined : String(error) }); }
    });

    router.get('/pairing/inspect', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`inspect:${this.getClientIp(req)}`, 20, 60_000)) { res.status(429).json({ error: 'Rate limit exceeded.' }); return; }
        const auth = req.headers.authorization;
        if (!auth?.startsWith('Bearer ')) { res.status(401).json({ error: 'Authentication required.' }); return; }
        let user: { uid: string; email?: string; emailVerified?: boolean };
        try {
          user = await this.verifyFirebaseToken(auth.slice(7).trim());
          if (!user.uid || !ID_REGEX.test(user.uid) || user.emailVerified !== true) throw new Error('Verified Firebase account required.');
        } catch { res.status(401).json({ error: 'A valid, verified mobile authentication session is required.' }); return; }
        const pid = typeof req.query.pid === 'string' ? req.query.pid : '';
        const ch = typeof req.query.ch === 'string' ? req.query.ch : '';
        const result = await this.storage.markPairingScanned(pid, ch, user.uid, Date.now());
        if (result.status !== 'success') { this.sendStorageError(res, result, 'Unable to inspect pairing request.'); return; }
        const p = result.data;
        this.options.onPairingStatusPush?.(pid, { type: 'pairing:scanned', pairingId: pid });
        res.json({ pairingId: p.pairingId, deviceName: p.deviceName, deviceType: p.deviceType, browser: p.browser,
          approxLocation: p.approxLocation, pcFingerprint: p.pcFingerprint, pcEcdhPub: p.pcEcdhPub,
          pcSignPub: p.pcSignPub, pcDeviceId: p.pcDeviceId, expiresAt: p.expiresAt });
      } catch { res.status(503).json({ error: 'Pairing storage is unavailable.' }); }
    });

    router.post('/pairing/approve', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`approve:${this.getClientIp(req)}`, 15, 60_000)) { res.status(429).json({ error: 'Too many approval attempts.' }); return; }
        const auth = req.headers.authorization;
        if (!auth?.startsWith('Bearer ')) { res.status(401).json({ error: 'Authenticated mobile session required.' }); return; }
        let user: { uid: string; email?: string; emailVerified?: boolean };
        try {
          user = await this.verifyFirebaseToken(auth.slice(7).trim());
          if (!user.uid || !ID_REGEX.test(user.uid) || user.emailVerified !== true) throw new Error('Verified Firebase account required.');
        } catch { res.status(401).json({ error: 'A valid, verified mobile Firebase ID token is required.' }); return; }
        const body = (req.body || {}) as { pairingId?: string; challenge?: string; wrappedKeyBundle?: string; encryptedSnapshot?: string; mobileEcdhPub?: string; mobileSignPub?: string; mobileProfile?: Record<string, unknown> };
        const pid = typeof body.pairingId === 'string' ? body.pairingId : '';
        const p = await this.storage.getPairing(pid);
        if (!p) { res.status(404).json({ error: 'Pairing request not found.' }); return; }
        if (typeof body.wrappedKeyBundle !== 'string' || body.wrappedKeyBundle.length < 16 || body.wrappedKeyBundle.length > 32768 || typeof body.mobileEcdhPub !== 'string' || body.mobileEcdhPub.length < 32 || body.mobileEcdhPub.length > 512 || typeof body.mobileSignPub !== 'string' || body.mobileSignPub.length < 32 || body.mobileSignPub.length > 512 || (body.encryptedSnapshot !== undefined && (typeof body.encryptedSnapshot !== 'string' || body.encryptedSnapshot.length > 65536))) {
          res.status(400).json({ error: 'Invalid encrypted key or device metadata.' }); return;
        }
        const now = Date.now();
        const session: LinkedSessionRecord = { sessionId: crypto.randomUUID(), uid: user.uid, deviceId: p.pcDeviceId, issuedAt: now, expiresAt: now + this.sessionTtlMs, lastActiveAt: now, revoked: false };
        const device: LinkedDeviceRecord = { deviceId: p.pcDeviceId, ownerId: user.uid, deviceName: p.deviceName, deviceType: p.deviceType, browser: p.browser, approxLocation: p.approxLocation, deviceEcdhPub: p.pcEcdhPub, deviceSignPub: p.pcSignPub, deviceFingerprint: p.pcFingerprint, status: 'active', isPrimary: false, linkedAt: now, lastActiveAt: now };
        const result = await this.storage.approvePairing({ pairingId: pid, challenge: typeof body.challenge === 'string' ? body.challenge : '', uid: user.uid, now, session, device, pcSessionToken: this.mintPcSessionToken(session), wrappedKeyBundle: body.wrappedKeyBundle, encryptedSnapshot: body.encryptedSnapshot || '', mobileEcdhPub: body.mobileEcdhPub, mobileSignPub: body.mobileSignPub, mobileProfile: body.mobileProfile });
        if (result.status !== 'success') { this.sendStorageError(res, result, 'Unable to approve pairing.'); return; }
        this.options.onPairingStatusPush?.(pid, { type: 'pairing:approved', pairingId: pid });
        res.json({ ok: true, device: result.data });
      } catch { res.status(503).json({ error: 'Pairing storage is unavailable.' }); }
    });

    router.post('/pairing/reject', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`reject:${this.getClientIp(req)}`, 10, 60_000)) { res.status(429).json({ error: 'Too many rejection attempts.' }); return; }
        const auth = req.headers.authorization;
        if (!auth?.startsWith('Bearer ')) { res.status(401).json({ error: 'Authentication required.' }); return; }
        let user: { uid: string; email?: string; emailVerified?: boolean };
        try {
          user = await this.verifyFirebaseToken(auth.slice(7).trim());
          if (!user.uid || !ID_REGEX.test(user.uid) || user.emailVerified !== true) throw new Error('Verified Firebase account required.');
        } catch { res.status(401).json({ error: 'A valid, verified mobile session is required.' }); return; }
        const body = (req.body || {}) as { pairingId?: string; challenge?: string };
        const result = await this.storage.rejectPairing(typeof body.pairingId === 'string' ? body.pairingId : '', typeof body.challenge === 'string' ? body.challenge : '', user.uid, Date.now());
        if (result.status !== 'success') { this.sendStorageError(res, result, 'Unable to reject pairing.'); return; }
        this.options.onPairingStatusPush?.(body.pairingId || '', { type: 'pairing:rejected', pairingId: body.pairingId });
        res.json({ ok: true });
      } catch { res.status(503).json({ error: 'Pairing storage is unavailable.' }); }
    });

    router.get('/pairing/poll', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`poll:${this.getClientIp(req)}`, 90, 60_000)) { res.status(429).json({ error: 'Too many poll requests.' }); return; }
        const pid = typeof req.query.pid === 'string' ? req.query.pid : '';
        const bind = typeof req.headers['x-paksap-bind'] === 'string' ? req.headers['x-paksap-bind'] : '';
        const p = await this.storage.getPairing(pid);
        if (!p) { res.status(404).json({ error: 'Pairing request not found.' }); return; }
        if (!safeCompare(p.browserBindToken, bind)) { res.status(403).json({ error: 'Originating browser session verification failed.' }); return; }
        if (p.status === 'rejected') { res.json({ status: 'rejected' }); return; }
        if (Date.now() > p.expiresAt && p.status !== 'approved') { res.json({ status: 'expired' }); return; }
        if (p.status !== 'approved') { res.json({ status: p.status, expiresAt: p.expiresAt }); return; }
        const result = await this.storage.claimPairing(pid, bind, Date.now());
        if (result.status === 'success') { res.json({ status: 'approved', ...result.data }); return; }
        this.sendStorageError(res, result, 'Unable to claim pairing session.');
      } catch { res.status(503).json({ error: 'Pairing storage is unavailable.' }); }
    });

    router.post('/devices/register-primary', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`register-device:${this.getClientIp(req)}`, 12, 60_000)) { res.status(429).json({ error: 'Too many device registration attempts.' }); return; }
        const auth = await this.authenticateBearer(req.headers.authorization);
        if (!auth || auth.authType !== 'firebase') { res.status(401).json({ error: 'Firebase authentication required.' }); return; }
        const body = (req.body || {}) as { deviceId?: string; deviceName?: string; deviceType?: 'mobile' | 'desktop' | 'tablet' | 'web'; browser?: string; deviceEcdhPub?: string; deviceSignPub?: string; deviceFingerprint?: string };
        if (!body.deviceId || !ID_REGEX.test(body.deviceId)) { res.status(400).json({ error: 'Invalid deviceId.' }); return; }
        const now = Date.now();
        const existing = await this.storage.getDevice(auth.uid, body.deviceId);
        const device: LinkedDeviceRecord = { deviceId: body.deviceId, ownerId: auth.uid, deviceName: (body.deviceName || 'Primary Device').slice(0, 64),
          deviceType: body.deviceType === 'desktop' || body.deviceType === 'tablet' || body.deviceType === 'web' ? body.deviceType : 'mobile',
          browser: (body.browser || 'Browser').slice(0, 64), approxLocation: this.inferApproxLocation(req),
          deviceEcdhPub: (body.deviceEcdhPub || '').slice(0, 512), deviceSignPub: (body.deviceSignPub || '').slice(0, 512),
          deviceFingerprint: (body.deviceFingerprint || '').slice(0, 128), status: 'active', isPrimary: true, linkedAt: existing?.linkedAt ?? now, lastActiveAt: now };
        await this.storage.registerPrimaryDevice(device);
        res.json({ ok: true, device });
      } catch (error) {
        if (error instanceof Error && error.message === 'PAKSAP_DEVICE_ID_CONFLICT') {
          res.status(409).json({ error: 'This device identity is already registered or revoked and cannot be registered as a primary device.' });
          return;
        }
        res.status(503).json({ error: 'Device storage is unavailable.' });
      }
    });

    router.get('/devices', async (req: Request, res: Response) => {
      try {
        const auth = await this.authenticateBearer(req.headers.authorization);
        if (!auth) { res.status(401).json({ error: 'Authentication required to view linked devices.' }); return; }
        const current = auth.deviceId || (typeof req.headers['x-paksap-device-id'] === 'string' ? req.headers['x-paksap-device-id'] : undefined);
        res.json({ devices: await this.listUserDevices(auth.uid, current) });
      } catch { res.status(503).json({ error: 'Device storage is unavailable.' }); }
    });

    router.post('/devices/revoke', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`revoke-device:${this.getClientIp(req)}`, 12, 60_000)) { res.status(429).json({ error: 'Too many device revocation attempts.' }); return; }
        const auth = await this.authenticateBearer(req.headers.authorization);
        if (!auth) { res.status(401).json({ error: 'Authentication required to revoke a device.' }); return; }
        const body = (req.body || {}) as { deviceId?: string };
        const target = typeof body.deviceId === 'string' ? body.deviceId : '';
        if (!target || !ID_REGEX.test(target)) { res.status(400).json({ error: 'Invalid target deviceId.' }); return; }
        const device = await this.storage.getDevice(auth.uid, target);
        if (device?.isPrimary) { res.status(400).json({ error: 'Primary mobile device cannot be removed here; sign out instead.' }); return; }
        const ok = await this.revokeDevice(auth.uid, target);
        res.json({ ok, revokedDeviceId: target });
      } catch { res.status(503).json({ error: 'Device storage is unavailable.' }); }
    });

    router.post('/devices/logout', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`device-logout:${this.getClientIp(req)}`, 20, 60_000)) { res.status(429).json({ error: 'Too many logout requests.' }); return; }
        const auth = await this.authenticateBearer(req.headers.authorization);
        if (!auth) { res.status(401).json({ error: 'Not authenticated.' }); return; }
        if (auth.authType === 'linked_pc' && auth.sessionId) {
          const ok = await this.storage.revokeSession(auth.uid, auth.sessionId, Date.now());
          if (ok && auth.deviceId) this.options.onDeviceRevokedPush?.(auth.uid, auth.deviceId);
        }
        res.json({ ok: true });
      } catch { res.status(503).json({ error: 'Session storage is unavailable.' }); }
    });

    router.get('/linked/session', async (req: Request, res: Response) => {
      try {
        const auth = await this.authenticateBearer(req.headers.authorization);
        if (!auth || auth.authType !== 'linked_pc' || !auth.sessionId) { res.status(401).json({ error: 'PC session expired or revoked.' }); return; }
        const session = await this.storage.getSession(auth.sessionId);
        if (!session || session.revoked || session.expiresAt <= Date.now() || !await this.storage.isActiveDevice(auth.uid, session.deviceId)) { res.status(401).json({ error: 'PC session revoked.' }); return; }
        res.json({ valid: true, uid: session.uid, deviceId: session.deviceId, expiresAt: session.expiresAt });
      } catch { res.status(503).json({ error: 'Session storage is unavailable.' }); }
    });

    router.post('/linked/sync-snapshot', async (req: Request, res: Response) => {
      try {
        if (!await this.checkRateLimit(`snapshot-sync:${this.getClientIp(req)}`, 30, 60_000)) { res.status(429).json({ error: 'Too many snapshot sync requests.' }); return; }
        const auth = await this.authenticateBearer(req.headers.authorization);
        if (!auth || auth.authType !== 'firebase') { res.status(401).json({ error: 'Primary mobile authentication required.' }); return; }
        const body = (req.body || {}) as { targetDeviceId?: string; encryptedSnapshot?: string };
        if (!body.targetDeviceId || !ID_REGEX.test(body.targetDeviceId) || typeof body.encryptedSnapshot !== 'string' || body.encryptedSnapshot.length > 65536) { res.status(400).json({ error: 'Invalid sync payload.' }); return; }
        if (!await this.storage.isActiveDevice(auth.uid, body.targetDeviceId)) { res.status(404).json({ error: 'Target linked device is not active.' }); return; }
        this.options.onSnapshotUpdatedPush?.(auth.uid, body.targetDeviceId, body.encryptedSnapshot);
        res.json({ ok: true });
      } catch { res.status(503).json({ error: 'Device storage is unavailable.' }); }
    });
    return router;
  }
}
