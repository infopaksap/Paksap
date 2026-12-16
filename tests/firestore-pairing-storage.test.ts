import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { PairingRequestRecord, LinkedDeviceRecord, LinkedSessionRecord } from '../src/server/pairingEngine.ts';

const emulatorConfigured = Boolean(process.env.FIRESTORE_EMULATOR_HOST);

test('Firestore pairing storage survives adapter instances and enforces one-time claims', { skip: !emulatorConfigured }, async () => {
  process.env.FIREBASE_PROJECT_ID ||= process.env.GCLOUD_PROJECT || 'demo-paksap';
  if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON && !process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64 && !process.env.GOOGLE_APPLICATION_CREDENTIALS) {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON = JSON.stringify({
      project_id: process.env.FIREBASE_PROJECT_ID,
      client_email: `firestore-emulator-test@${process.env.FIREBASE_PROJECT_ID}.iam.gserviceaccount.com`,
      private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
  }
  const [{ FirestorePairingStorage }, { pairingDb }] = await Promise.all([
    import('../src/server/firestorePairingStorage.ts'),
    import('../src/server/firestore.ts'),
  ]);
  const storageA = new FirestorePairingStorage();
  const storageB = new FirestorePairingStorage();
  const now = Date.now();
  const uid = `storage_test_${crypto.randomUUID().replace(/-/g, '')}`;
  const pairingId = crypto.randomUUID();
  const deviceId = `pc_${crypto.randomUUID().replace(/-/g, '')}`;
  const sessionId = crypto.randomUUID();

  const pairing: PairingRequestRecord = {
    pairingId, challenge: crypto.randomBytes(24).toString('base64url'),
    browserBindToken: crypto.randomBytes(24).toString('base64url'), pcDeviceId: deviceId,
    deviceName: 'Firestore Test PC', deviceType: 'desktop', browser: 'Test Browser',
    approxLocation: 'Test', pcEcdhPub: 'E'.repeat(64), pcSignPub: 'S'.repeat(64),
    pcFingerprint: 'F'.repeat(32), status: 'pending', scannedByUid: null, approvedByUid: null,
    consumed: false, sessionClaimed: false, processing: false, createdAt: now, expiresAt: now + 120_000,
  };
  const session: LinkedSessionRecord = {
    sessionId, uid, deviceId, issuedAt: now, expiresAt: now + 60_000, lastActiveAt: now, revoked: false,
  };
  const device: LinkedDeviceRecord = {
    deviceId, ownerId: uid, deviceName: pairing.deviceName, deviceType: 'desktop', browser: 'Test Browser',
    approxLocation: 'Test', deviceEcdhPub: pairing.pcEcdhPub, deviceSignPub: pairing.pcSignPub,
    deviceFingerprint: pairing.pcFingerprint, status: 'active', isPrimary: false, linkedAt: now, lastActiveAt: now,
  };

  try {
    await storageA.createPairing(pairing);
    assert.equal((await storageB.markPairingScanned(pairingId, pairing.challenge, uid, now)).status, 'success');
    assert.equal((await storageB.approvePairing({
      pairingId, challenge: pairing.challenge, uid, now, session, device, pcSessionToken: 'signed-test-token',
      wrappedKeyBundle: 'wrapped-key-material', encryptedSnapshot: '',
      mobileEcdhPub: 'M'.repeat(64), mobileSignPub: 'N'.repeat(64),
    })).status, 'success');

    const claims = await Promise.all([
      storageA.claimPairing(pairingId, pairing.browserBindToken, now + 1),
      storageB.claimPairing(pairingId, pairing.browserBindToken, now + 1),
    ]);
    assert.equal(claims.filter((claim) => claim.status === 'success').length, 1);
    assert.equal(claims.filter((claim) => claim.status === 'already_claimed').length, 1);

    assert.ok(await storageA.validateAndTouchSession(sessionId, { uid, deviceId, expiresAt: session.expiresAt }, now + 2));
    assert.equal(await storageB.revokeDevice(uid, deviceId, now + 3), true);
    assert.equal(await storageA.validateAndTouchSession(sessionId, { uid, deviceId, expiresAt: session.expiresAt }, now + 4), null);
  } finally {
    await pairingDb.collection('paksapPairings').doc(pairingId).delete().catch(() => undefined);
    await pairingDb.recursiveDelete(pairingDb.collection('users').doc(uid)).catch(() => undefined);
  }
});
