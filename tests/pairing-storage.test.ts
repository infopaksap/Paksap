import test from 'node:test';
import assert from 'node:assert/strict';
import { InMemoryPairingStorage } from '../src/server/inMemoryPairingStorage.ts';
import type { PairingRequestRecord, LinkedDeviceRecord, LinkedSessionRecord } from '../src/server/pairingEngine.ts';

function fixture(now: number) {
  const pairing: PairingRequestRecord = {
    pairingId: 'pairing-test-1', challenge: 'challenge-test', browserBindToken: 'bind-test',
    pcDeviceId: 'pc-test-1', deviceName: 'Test PC', deviceType: 'desktop', browser: 'Chrome',
    approxLocation: 'Test', pcEcdhPub: 'pc-ecdh-public-key', pcSignPub: 'pc-sign-public-key', pcFingerprint: 'fingerprint-test',
    status: 'pending', scannedByUid: null, approvedByUid: null, consumed: false, sessionClaimed: false,
    processing: false, createdAt: now, expiresAt: now + 60_000,
  };
  const session: LinkedSessionRecord = {
    sessionId: 'session-test-1', uid: 'user-test-1', deviceId: pairing.pcDeviceId,
    issuedAt: now, expiresAt: now + 60_000, lastActiveAt: now, revoked: false,
  };
  const device: LinkedDeviceRecord = {
    deviceId: pairing.pcDeviceId, ownerId: session.uid, deviceName: pairing.deviceName,
    deviceType: 'desktop', browser: 'Chrome', approxLocation: 'Test', deviceEcdhPub: pairing.pcEcdhPub,
    deviceSignPub: pairing.pcSignPub, deviceFingerprint: pairing.pcFingerprint, status: 'active',
    isPrimary: false, linkedAt: now, lastActiveAt: now,
  };
  return { pairing, session, device };
}

test('pairing storage enforces account-bound scan and atomic one-time claim', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  const { pairing, session, device } = fixture(now);
  await storage.createPairing(pairing);

  const scan = await storage.markPairingScanned(pairing.pairingId, pairing.challenge, 'user-test-1', now);
  assert.equal(scan.status, 'success');
  const wrongUser = await storage.markPairingScanned(pairing.pairingId, pairing.challenge, 'other-user', now);
  assert.equal(wrongUser.status, 'already_scanned');

  const approved = await storage.approvePairing({
    pairingId: pairing.pairingId, challenge: pairing.challenge, uid: session.uid, now,
    session, device, pcSessionToken: 'signed-pc-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: '', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });
  assert.equal(approved.status, 'success');

  const claim = await storage.claimPairing(pairing.pairingId, pairing.browserBindToken, now);
  assert.equal(claim.status, 'success');
  if (claim.status === 'success') {
    assert.equal(claim.data.pcSessionToken, 'signed-pc-token');
    assert.equal(claim.data.uid, session.uid);
    assert.equal(claim.data.deviceId, device.deviceId);
  }
  const replay = await storage.claimPairing(pairing.pairingId, pairing.browserBindToken, now);
  assert.equal(replay.status, 'already_claimed');
});

test('pairing storage rejects linked sessions after device revocation', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  const { pairing, session, device } = fixture(now);
  await storage.createPairing(pairing);
  await storage.markPairingScanned(pairing.pairingId, pairing.challenge, session.uid, now);
  const approved = await storage.approvePairing({
    pairingId: pairing.pairingId, challenge: pairing.challenge, uid: session.uid, now,
    session, device, pcSessionToken: 'signed-pc-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: '', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });
  assert.equal(approved.status, 'success');
  assert.ok(await storage.validateAndTouchSession(session.sessionId, { uid: session.uid, deviceId: device.deviceId, expiresAt: session.expiresAt }, now + 1));
  assert.equal(await storage.revokeDevice(session.uid, device.deviceId, now + 2), true);
  assert.equal(await storage.validateAndTouchSession(session.sessionId, { uid: session.uid, deviceId: device.deviceId, expiresAt: session.expiresAt }, now + 3), null);
});

test('pairing storage rate limits are shared within the adapter', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  assert.equal(await storage.checkRateLimit('ip:test', 2, 60_000, now), true);
  assert.equal(await storage.checkRateLimit('ip:test', 2, 60_000, now + 1), true);
  assert.equal(await storage.checkRateLimit('ip:test', 2, 60_000, now + 2), false);
});

test('re-linking the same PC revokes its previous session', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  const first = fixture(now);
  await storage.createPairing(first.pairing);
  await storage.markPairingScanned(first.pairing.pairingId, first.pairing.challenge, first.session.uid, now);
  const firstApproval = await storage.approvePairing({
    pairingId: first.pairing.pairingId, challenge: first.pairing.challenge, uid: first.session.uid, now,
    session: first.session, device: first.device, pcSessionToken: 'first-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: '', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });
  assert.equal(firstApproval.status, 'success');
  assert.ok(await storage.validateAndTouchSession(first.session.sessionId,
    { uid: first.session.uid, deviceId: first.device.deviceId, expiresAt: first.session.expiresAt }, now + 1));

  const second = fixture(now + 2);
  second.pairing.pairingId = 'pairing-test-2';
  second.pairing.pcDeviceId = first.device.deviceId;
  second.session.sessionId = 'session-test-2';
  second.session.issuedAt = now + 2;
  second.session.expiresAt = now + 60_002;
  second.session.lastActiveAt = now + 2;
  second.device.deviceId = first.device.deviceId;
  second.device.linkedAt = now + 2;
  second.device.lastActiveAt = now + 2;
  await storage.createPairing(second.pairing);
  await storage.markPairingScanned(second.pairing.pairingId, second.pairing.challenge, second.session.uid, now + 2);
  const secondApproval = await storage.approvePairing({
    pairingId: second.pairing.pairingId, challenge: second.pairing.challenge, uid: second.session.uid, now: now + 2,
    session: second.session, device: second.device, pcSessionToken: 'second-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: '', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });
  assert.equal(secondApproval.status, 'success');
  assert.equal(await storage.validateAndTouchSession(first.session.sessionId,
    { uid: first.session.uid, deviceId: first.device.deviceId, expiresAt: first.session.expiresAt }, now + 3), null);
  assert.ok(await storage.validateAndTouchSession(second.session.sessionId,
    { uid: second.session.uid, deviceId: second.device.deviceId, expiresAt: second.session.expiresAt }, now + 3));
});

test('one-time claim permits only one concurrent winner', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  const { pairing, session, device } = fixture(now);
  await storage.createPairing(pairing);
  await storage.markPairingScanned(pairing.pairingId, pairing.challenge, session.uid, now);
  await storage.approvePairing({
    pairingId: pairing.pairingId, challenge: pairing.challenge, uid: session.uid, now,
    session, device, pcSessionToken: 'signed-pc-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: '', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });
  const claims = await Promise.all([
    storage.claimPairing(pairing.pairingId, pairing.browserBindToken, now),
    storage.claimPairing(pairing.pairingId, pairing.browserBindToken, now),
  ]);
  assert.equal(claims.filter((claim) => claim.status === 'success').length, 1);
  assert.equal(claims.filter((claim) => claim.status === 'already_claimed').length, 1);
});

test('expired approved pairing scrubs key material instead of issuing a dead session', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  const { pairing, session, device } = fixture(now);
  await storage.createPairing(pairing);
  await storage.markPairingScanned(pairing.pairingId, pairing.challenge, session.uid, now);
  await storage.approvePairing({
    pairingId: pairing.pairingId, challenge: pairing.challenge, uid: session.uid, now,
    session, device, pcSessionToken: 'signed-pc-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: 'encrypted-snapshot', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });
  const expired = await storage.claimPairing(pairing.pairingId, pairing.browserBindToken, session.expiresAt);
  assert.equal(expired.status, 'expired');
  const persisted = await storage.getPairing(pairing.pairingId);
  assert.equal(persisted?.consumed, true);
  assert.equal(persisted?.wrappedKeyBundle, undefined);
  assert.equal(persisted?.issuedPcToken, undefined);
});


test('primary device registration cannot overwrite linked or revoked device identities', async () => {
  const storage = new InMemoryPairingStorage();
  const now = Date.now();
  const { pairing, session, device } = fixture(now);
  await storage.createPairing(pairing);
  await storage.markPairingScanned(pairing.pairingId, pairing.challenge, session.uid, now);
  await storage.approvePairing({
    pairingId: pairing.pairingId, challenge: pairing.challenge, uid: session.uid, now,
    session, device, pcSessionToken: 'signed-pc-token', wrappedKeyBundle: 'wrapped-key-material',
    encryptedSnapshot: '', mobileEcdhPub: 'mobile-ecdh-public-key', mobileSignPub: 'mobile-sign-public-key',
  });

  await assert.rejects(
    storage.registerPrimaryDevice({ ...device, isPrimary: true, deviceType: 'mobile' }),
    /PAKSAP_DEVICE_ID_CONFLICT/
  );

  const primary: LinkedDeviceRecord = {
    ...device, deviceId: 'mobile-primary-1', deviceName: 'Primary Mobile', deviceType: 'mobile',
    isPrimary: true, linkedAt: now,
  };
  await storage.registerPrimaryDevice(primary);
  await storage.registerPrimaryDevice({ ...primary, deviceName: 'Primary Mobile Updated', linkedAt: now + 100 });
  const stored = await storage.getDevice(session.uid, primary.deviceId);
  assert.equal(stored?.deviceName, 'Primary Mobile Updated');
  assert.equal(stored?.linkedAt, now);

  await storage.revokeDevice(session.uid, primary.deviceId, now + 200);
  await assert.rejects(
    storage.registerPrimaryDevice({ ...primary, status: 'active' }),
    /PAKSAP_DEVICE_ID_CONFLICT/
  );
});
