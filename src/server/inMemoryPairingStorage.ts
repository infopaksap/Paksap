import type { PairingRequestRecord, LinkedDeviceRecord, LinkedSessionRecord } from './pairingEngine.ts';
import type { PairingStorage, PairingApprovalInput, StorageResult } from './pairingStorage.ts';

/** Test/development-only storage. Production always uses FirestorePairingStorage. */
export class InMemoryPairingStorage implements PairingStorage {
  private pairings = new Map<string, PairingRequestRecord>();
  private devices = new Map<string, LinkedDeviceRecord>();
  private sessions = new Map<string, LinkedSessionRecord>();
  private limits = new Map<string, number[]>();

  async checkRateLimit(key: string, max: number, window: number, now: number): Promise<boolean> {
    const recent = (this.limits.get(key) || []).filter((t) => now - t < window);
    if (recent.length >= max) { this.limits.set(key, recent); return false; }
    recent.push(now); this.limits.set(key, recent); return true;
  }
  async createPairing(record: PairingRequestRecord): Promise<void> {
    if (this.pairings.has(record.pairingId)) throw new Error('Pairing ID collision');
    this.pairings.set(record.pairingId, structuredClone(record));
  }
  async getPairing(id: string): Promise<PairingRequestRecord | null> {
    const value = this.pairings.get(id); return value ? structuredClone(value) : null;
  }
  async markPairingScanned(id: string, challenge: string, uid: string, now: number): Promise<StorageResult<PairingRequestRecord>> {
    const p = this.pairings.get(id);
    if (!p) return { status: 'not_found' };
    if (now >= p.expiresAt) return { status: 'expired' };
    if (p.consumed || p.status === 'approved' || p.status === 'rejected') return { status: 'consumed' };
    if (p.challenge !== challenge) return { status: 'invalid_challenge' };
    if (p.status === 'scanned' && p.scannedByUid && p.scannedByUid !== uid) return { status: 'already_scanned' };
    p.status = 'scanned'; p.scannedByUid = uid;
    return { status: 'success', data: structuredClone(p) };
  }
  async approvePairing(input: PairingApprovalInput): Promise<StorageResult<LinkedDeviceRecord>> {
    const p = this.pairings.get(input.pairingId);
    if (!p) return { status: 'not_found' };
    if (input.now >= p.expiresAt) return { status: 'expired' };
    if (p.consumed || p.status === 'approved' || p.status === 'rejected') return { status: 'consumed' };
    if (p.challenge !== input.challenge) return { status: 'invalid_challenge' };
    if (p.status !== 'scanned' || p.scannedByUid !== input.uid) return { status: 'wrong_user' };
    if (p.pcDeviceId !== input.device.deviceId || input.device.ownerId !== input.uid || input.session.uid !== input.uid || input.session.deviceId !== p.pcDeviceId) return { status: 'conflict' };
    const existing = this.devices.get(`${input.uid}:${input.device.deviceId}`);
    if (existing?.status === 'revoked') return { status: 'revoked' };
    if (existing?.isPrimary) return { status: 'conflict' };
    // Invalidate older sessions for this same device identity before issuing
    // the replacement session. This mirrors the Firestore transaction.
    for (const previous of this.sessions.values()) {
      if (previous.uid === input.uid && previous.deviceId === input.device.deviceId && previous.sessionId !== input.session.sessionId) {
        previous.revoked = true;
        previous.lastActiveAt = input.now;
      }
    }
    this.devices.set(`${input.uid}:${input.device.deviceId}`, structuredClone(input.device));
    this.sessions.set(`${input.uid}:${input.session.sessionId}`, structuredClone(input.session));
    Object.assign(p, { status: 'approved', approvedByUid: input.uid, wrappedKeyBundle: input.wrappedKeyBundle,
      encryptedSnapshot: input.encryptedSnapshot, mobileEcdhPub: input.mobileEcdhPub, mobileSignPub: input.mobileSignPub,
      mobileProfile: input.mobileProfile, issuedPcToken: input.pcSessionToken, issuedSessionExpiresAt: input.session.expiresAt,
      consumed: false, processing: false });
    return { status: 'success', data: structuredClone(input.device) };
  }
  async rejectPairing(id: string, challenge: string, uid: string, now: number): Promise<StorageResult<null>> {
    const p = this.pairings.get(id);
    if (!p) return { status: 'not_found' };
    if (now >= p.expiresAt) return { status: 'expired' };
    if (p.consumed || p.status === 'approved' || p.status === 'rejected') return { status: 'consumed' };
    if (p.challenge !== challenge) return { status: 'invalid_challenge' };
    if (p.status !== 'scanned' || p.scannedByUid !== uid) return { status: 'wrong_user' };
    p.status = 'rejected'; p.consumed = true;
    delete p.wrappedKeyBundle; delete p.encryptedSnapshot; delete p.issuedPcToken;
    return { status: 'success', data: null };
  }
  async claimPairing(id: string, bind: string, now: number): Promise<StorageResult<Record<string, unknown>>> {
    const p = this.pairings.get(id);
    if (!p) return { status: 'not_found' };
    if (p.browserBindToken !== bind) return { status: 'invalid_bind' };
    if (now > p.expiresAt && p.status !== 'approved') return { status: 'expired' };
    if (p.status !== 'approved') return { status: p.status === 'rejected' ? 'consumed' : 'conflict' };
    if (p.sessionClaimed || p.consumed) return { status: 'already_claimed' };
    if (!p.issuedSessionExpiresAt || now >= p.issuedSessionExpiresAt) {
      p.consumed = true;
      delete p.wrappedKeyBundle; delete p.encryptedSnapshot; delete p.mobileEcdhPub;
      delete p.mobileSignPub; delete p.mobileProfile; delete p.issuedPcToken;
      return { status: 'expired' };
    }
    const payload = { wrappedKeyBundle: p.wrappedKeyBundle || '', encryptedSnapshot: p.encryptedSnapshot || '',
      mobileEcdhPub: p.mobileEcdhPub || '', mobileSignPub: p.mobileSignPub || '', mobileProfile: p.mobileProfile || null,
      pcSessionToken: p.issuedPcToken || '', sessionExpiresAt: p.issuedSessionExpiresAt || 0,
      uid: p.approvedByUid || '', deviceId: p.pcDeviceId };
    p.sessionClaimed = true; p.consumed = true;
    delete p.wrappedKeyBundle; delete p.encryptedSnapshot; delete p.mobileEcdhPub; delete p.mobileSignPub;
    delete p.mobileProfile; delete p.issuedPcToken;
    return { status: 'success', data: payload };
  }
  async validateAndTouchSession(id: string, expected: { uid: string; deviceId: string; expiresAt: number }, now: number): Promise<LinkedSessionRecord | null> {
    const s = this.sessions.get(`${expected.uid}:${id}`);
    const d = this.devices.get(`${expected.uid}:${expected.deviceId}`);
    if (!s || !d || s.sessionId !== id || s.uid !== expected.uid || d.ownerId !== expected.uid || d.deviceId !== expected.deviceId || s.revoked || d.status !== 'active' || s.deviceId !== expected.deviceId || s.expiresAt !== expected.expiresAt || now >= s.expiresAt) return null;
    s.lastActiveAt = now; d.lastActiveAt = now; return structuredClone(s);
  }
  async getSession(id: string): Promise<LinkedSessionRecord | null> {
    const s = [...this.sessions.values()].find((v) => v.sessionId === id); return s ? structuredClone(s) : null;
  }
  async listUserDevices(uid: string, now: number): Promise<LinkedDeviceRecord[]> {
    const list = [...this.devices.values()].filter((d) => d.ownerId === uid);
    const live = new Set([...this.sessions.values()].filter((s) => s.uid === uid && !s.revoked && s.expiresAt > now).map((s) => s.deviceId));
    return list.map((d) => !d.isPrimary && d.status === 'active' && !live.has(d.deviceId) ? { ...d, status: 'expired' as const } : structuredClone(d));
  }
  async getDevice(uid: string, id: string): Promise<LinkedDeviceRecord | null> { const d = this.devices.get(`${uid}:${id}`); return d ? structuredClone(d) : null; }
  async registerPrimaryDevice(device: LinkedDeviceRecord): Promise<void> {
    const key = `${device.ownerId}:${device.deviceId}`;
    const existing = this.devices.get(key);
    if (existing && (!existing.isPrimary || existing.status !== 'active' || existing.ownerId !== device.ownerId || existing.deviceId !== device.deviceId)) {
      throw new Error('PAKSAP_DEVICE_ID_CONFLICT');
    }
    this.devices.set(key, structuredClone({ ...device, linkedAt: existing?.linkedAt ?? device.linkedAt }));
  }
  async revokeDevice(uid: string, id: string, now: number): Promise<boolean> {
    const d = this.devices.get(`${uid}:${id}`); let found = Boolean(d);
    if (d) d.status = 'revoked';
    for (const s of this.sessions.values()) if (s.uid === uid && s.deviceId === id && !s.revoked) { s.revoked = true; s.lastActiveAt = now; found = true; }
    return found;
  }
  async revokeSession(uid: string, id: string, now: number): Promise<boolean> { const s = this.sessions.get(`${uid}:${id}`); if (!s) return false; s.revoked = true; s.lastActiveAt = now; return true; }
  async isDeviceRevoked(uid: string, id: string): Promise<boolean> { return this.devices.get(`${uid}:${id}`)?.status === 'revoked'; }
  async isActiveDevice(uid: string, id: string): Promise<boolean> { return this.devices.get(`${uid}:${id}`)?.status === 'active'; }
}
