import crypto from 'node:crypto';
import { FieldValue } from 'firebase-admin/firestore';
import { pairingDb } from './firestore.ts';
import type {
  PairingRequestRecord,
  LinkedDeviceRecord,
  LinkedSessionRecord,
} from './pairingEngine.ts';
import type {
  PairingStorage,
  PairingApprovalInput,
  StorageResult,
} from './pairingStorage.ts';

const pairings = pairingDb.collection('paksapPairings');
const rateLimits = pairingDb.collection('paksapRateLimits');
const users = pairingDb.collection('users');

function constantTimeEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function deviceRef(uid: string, deviceId: string) {
  return users.doc(uid).collection('devices').doc(deviceId);
}
function sessionRef(uid: string, sessionId: string) {
  return users.doc(uid).collection('linkedSessions').doc(sessionId);
}

export class FirestorePairingStorage implements PairingStorage {
  async checkRateLimit(bucketKey: string, maxHits: number, windowMs: number, now: number): Promise<boolean> {
    const ref = rateLimits.doc(crypto.createHash('sha256').update(bucketKey).digest('hex'));
    return pairingDb.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const recent = ((snap.data()?.hits as number[] | undefined) || []).filter((t) => now - t < windowMs);
      if (recent.length >= maxHits) {
        tx.set(ref, { hits: recent, updatedAt: now });
        return false;
      }
      recent.push(now);
      tx.set(ref, { hits: recent, updatedAt: now });
      return true;
    });
  }

  async createPairing(record: PairingRequestRecord): Promise<void> {
    await pairings.doc(record.pairingId).create(record);
  }

  async getPairing(pairingId: string): Promise<PairingRequestRecord | null> {
    const snap = await pairings.doc(pairingId).get();
    return snap.exists ? snap.data() as PairingRequestRecord : null;
  }

  async markPairingScanned(pairingId: string, challenge: string, uid: string, now: number): Promise<StorageResult<PairingRequestRecord>> {
    const ref = pairings.doc(pairingId);
    return pairingDb.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return { status: 'not_found' };
      const record = snap.data() as PairingRequestRecord;
      if (now >= record.expiresAt) return { status: 'expired' };
      if (record.consumed || ['approved', 'rejected'].includes(record.status)) return { status: 'consumed' };
      if (!constantTimeEqual(record.challenge, challenge)) return { status: 'invalid_challenge' };
      if (record.status === 'scanned' && record.scannedByUid && record.scannedByUid !== uid) return { status: 'already_scanned' };
      const updated = { ...record, status: 'scanned' as const, scannedByUid: uid };
      tx.set(ref, updated);
      return { status: 'success', data: updated };
    });
  }

  async approvePairing(input: PairingApprovalInput): Promise<StorageResult<LinkedDeviceRecord>> {
    const pRef = pairings.doc(input.pairingId);
    const dRef = deviceRef(input.uid, input.device.deviceId);
    const sRef = sessionRef(input.uid, input.session.sessionId);
    const sessionsRef = users.doc(input.uid).collection('linkedSessions');
    return pairingDb.runTransaction(async (tx) => {
      const snap = await tx.get(pRef);
      if (!snap.exists) return { status: 'not_found' };
      const p = snap.data() as PairingRequestRecord;
      if (input.now >= p.expiresAt) return { status: 'expired' };
      if (p.consumed || ['approved', 'rejected'].includes(p.status)) return { status: 'consumed' };
      if (!constantTimeEqual(p.challenge, input.challenge)) return { status: 'invalid_challenge' };
      if (p.status !== 'scanned' || p.scannedByUid !== input.uid) return { status: 'wrong_user' };
      if (p.pcDeviceId !== input.device.deviceId || input.device.ownerId !== input.uid ||
          input.session.uid !== input.uid || input.session.deviceId !== p.pcDeviceId) return { status: 'conflict' };
      // A device identity may be re-linked after a browser reinstall or a fresh
      // QR flow. Revoke any previous sessions for this same device atomically,
      // otherwise an old token could remain valid after the new session is issued.
      const [existing, previousSessions] = await Promise.all([
        tx.get(dRef),
        tx.get(sessionsRef.where('deviceId', '==', input.device.deviceId)),
      ]);
      if (existing.exists && existing.data()?.status === 'revoked') return { status: 'revoked' };
      if (existing.exists && existing.data()?.isPrimary === true) return { status: 'conflict' };
      for (const previous of previousSessions.docs) {
        if (previous.id !== input.session.sessionId && previous.data()?.revoked !== true) {
          tx.update(previous.ref, { revoked: true, lastActiveAt: input.now });
        }
      }
      tx.set(dRef, input.device);
      tx.set(sRef, input.session);
      tx.set(pRef, {
        ...p,
        status: 'approved',
        approvedByUid: input.uid,
        wrappedKeyBundle: input.wrappedKeyBundle,
        encryptedSnapshot: input.encryptedSnapshot,
        mobileEcdhPub: input.mobileEcdhPub,
        mobileSignPub: input.mobileSignPub,
        mobileProfile: input.mobileProfile || null,
        issuedPcToken: input.pcSessionToken,
        issuedSessionExpiresAt: input.session.expiresAt,
        consumed: false,
        processing: false,
      });
      return { status: 'success', data: input.device };
    });
  }

  async rejectPairing(pairingId: string, challenge: string, uid: string, now: number): Promise<StorageResult<null>> {
    const ref = pairings.doc(pairingId);
    return pairingDb.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return { status: 'not_found' };
      const p = snap.data() as PairingRequestRecord;
      if (now >= p.expiresAt) return { status: 'expired' };
      if (p.consumed || ['approved', 'rejected'].includes(p.status)) return { status: 'consumed' };
      if (!constantTimeEqual(p.challenge, challenge)) return { status: 'invalid_challenge' };
      if (p.status !== 'scanned' || p.scannedByUid !== uid) return { status: 'wrong_user' };
      tx.update(ref, { status: 'rejected', consumed: true, wrappedKeyBundle: FieldValue.delete(), encryptedSnapshot: FieldValue.delete() });
      return { status: 'success', data: null };
    });
  }

  async claimPairing(pairingId: string, browserBindToken: string, now: number): Promise<StorageResult<Record<string, unknown>>> {
    const ref = pairings.doc(pairingId);
    return pairingDb.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return { status: 'not_found' };
      const p = snap.data() as PairingRequestRecord;
      if (!constantTimeEqual(p.browserBindToken, browserBindToken)) return { status: 'invalid_bind' };
      if (now > p.expiresAt && p.status !== 'approved') return { status: 'expired' };
      if (p.status !== 'approved') return { status: p.status === 'rejected' ? 'consumed' : 'conflict' };
      if (p.sessionClaimed || p.consumed) return { status: 'already_claimed' };
      if (!p.issuedSessionExpiresAt || now >= p.issuedSessionExpiresAt) {
        tx.update(ref, {
          consumed: true,
          wrappedKeyBundle: FieldValue.delete(),
          encryptedSnapshot: FieldValue.delete(),
          mobileEcdhPub: FieldValue.delete(),
          mobileSignPub: FieldValue.delete(),
          mobileProfile: FieldValue.delete(),
          issuedPcToken: FieldValue.delete(),
        });
        return { status: 'expired' };
      }
      const payload = {
        wrappedKeyBundle: p.wrappedKeyBundle || '',
        encryptedSnapshot: p.encryptedSnapshot || '',
        mobileEcdhPub: p.mobileEcdhPub || '',
        mobileSignPub: p.mobileSignPub || '',
        mobileProfile: p.mobileProfile || null,
        pcSessionToken: p.issuedPcToken || '',
        sessionExpiresAt: p.issuedSessionExpiresAt || 0,
        uid: p.approvedByUid || '',
        deviceId: p.pcDeviceId,
      };
      tx.update(ref, {
        sessionClaimed: true,
        consumed: true,
        wrappedKeyBundle: FieldValue.delete(),
        encryptedSnapshot: FieldValue.delete(),
        mobileEcdhPub: FieldValue.delete(),
        mobileSignPub: FieldValue.delete(),
        mobileProfile: FieldValue.delete(),
        issuedPcToken: FieldValue.delete(),
      });
      return { status: 'success', data: payload };
    });
  }

  async validateAndTouchSession(sessionId: string, expected: { uid: string; deviceId: string; expiresAt: number }, now: number): Promise<LinkedSessionRecord | null> {
    const ref = sessionRef(expected.uid, sessionId);
    const dRef = deviceRef(expected.uid, expected.deviceId);
    return pairingDb.runTransaction(async (tx) => {
      const [snap, deviceSnap] = await Promise.all([tx.get(ref), tx.get(dRef)]);
      if (!snap.exists || !deviceSnap.exists) return null;
      const session = snap.data() as LinkedSessionRecord;
      if (session.sessionId !== sessionId || session.uid !== expected.uid || session.revoked || deviceSnap.data()?.status !== 'active' || deviceSnap.data()?.ownerId !== expected.uid || deviceSnap.data()?.deviceId !== expected.deviceId || session.deviceId !== expected.deviceId || session.expiresAt !== expected.expiresAt || now >= session.expiresAt) return null;
      const updated = { ...session, lastActiveAt: now };
      tx.update(ref, { lastActiveAt: now });
      tx.update(dRef, { lastActiveAt: now });
      return updated;
    });
  }

  async getSession(sessionId: string): Promise<LinkedSessionRecord | null> {
    const snap = await pairingDb.collectionGroup('linkedSessions').where('sessionId', '==', sessionId).limit(1).get();
    return snap.empty ? null : snap.docs[0].data() as LinkedSessionRecord;
  }

  async listUserDevices(uid: string, now: number): Promise<LinkedDeviceRecord[]> {
    const [devices, sessions] = await Promise.all([
      users.doc(uid).collection('devices').get(),
      users.doc(uid).collection('linkedSessions').get(),
    ]);
    const live = new Set(sessions.docs.map((d) => d.data() as LinkedSessionRecord)
      .filter((s) => !s.revoked && s.expiresAt > now).map((s) => s.deviceId));
    return devices.docs.map((d) => d.data() as LinkedDeviceRecord).map((d) =>
      !d.isPrimary && d.status === 'active' && !live.has(d.deviceId) ? { ...d, status: 'expired' as const } : d
    );
  }

  async getDevice(uid: string, deviceId: string): Promise<LinkedDeviceRecord | null> {
    const snap = await deviceRef(uid, deviceId).get();
    return snap.exists ? snap.data() as LinkedDeviceRecord : null;
  }

  async registerPrimaryDevice(device: LinkedDeviceRecord): Promise<void> {
    const ref = deviceRef(device.ownerId, device.deviceId);
    await pairingDb.runTransaction(async (tx) => {
      const existing = await tx.get(ref);
      if (existing.exists) {
        const current = existing.data() as LinkedDeviceRecord;
        // A client must not be able to re-label an already-linked PC or a
        // revoked identity as the account's primary mobile device.
        if (current.ownerId !== device.ownerId || current.deviceId !== device.deviceId || !current.isPrimary || current.status !== 'active') {
          throw new Error('PAKSAP_DEVICE_ID_CONFLICT');
        }
        tx.set(ref, { ...device, linkedAt: current.linkedAt }, { merge: false });
        return;
      }
      tx.create(ref, device);
    });
  }

  async revokeDevice(uid: string, deviceId: string, now: number): Promise<boolean> {
    const dRef = deviceRef(uid, deviceId);
    const sessionsRef = users.doc(uid).collection('linkedSessions');
    return pairingDb.runTransaction(async (tx) => {
      const [device, sessions] = await Promise.all([
        tx.get(dRef),
        tx.get(sessionsRef.where('deviceId', '==', deviceId)),
      ]);
      if (!device.exists && sessions.empty) return false;
      if (device.exists) tx.update(dRef, { status: 'revoked' });
      for (const doc of sessions.docs) tx.update(doc.ref, { revoked: true, lastActiveAt: now });
      return true;
    });
  }

  async revokeSession(uid: string, sessionId: string, now: number): Promise<boolean> {
    const ref = sessionRef(uid, sessionId);
    return pairingDb.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return false;
      tx.update(ref, { revoked: true, lastActiveAt: now });
      return true;
    });
  }

  async isDeviceRevoked(uid: string, deviceId: string): Promise<boolean> {
    const snap = await deviceRef(uid, deviceId).get();
    return snap.exists && snap.data()?.status === 'revoked';
  }

  async isActiveDevice(uid: string, deviceId: string): Promise<boolean> {
    const snap = await deviceRef(uid, deviceId).get();
    return snap.exists && snap.data()?.status === 'active';
  }
}
