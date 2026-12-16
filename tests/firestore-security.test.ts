import { after, before, test } from 'node:test';
import { readFileSync } from 'node:fs';
import { initializeTestEnvironment, assertFails } from '@firebase/rules-unit-testing';
import { doc, getDoc, deleteDoc, setDoc, serverTimestamp, Timestamp } from 'firebase/firestore';

const projectId = 'demo-paksap';
let env: Awaited<ReturnType<typeof initializeTestEnvironment>>;

const devicePath = 'users/alice/devices/pc_test_01';

const device = {
  ownerId: 'alice',
  deviceId: 'pc_test_01',
  deviceName: 'Test PC',
  deviceType: 'desktop',
  browser: 'Chrome',
  approxLocation: 'Test location',
  deviceEcdhPub: 'E'.repeat(64),
  deviceSignPub: 'S'.repeat(64),
  deviceFingerprint: 'F'.repeat(32),
  status: 'active',
  isPrimary: false,
  linkedAt: Timestamp.now(),
  lastActiveAt: Timestamp.now(),
  createdAt: Timestamp.now(),
  updatedAt: Timestamp.now(),
};

before(async () => {
  env = await initializeTestEnvironment({
    projectId,
    firestore: {
      host: '127.0.0.1',
      port: 8085,
      rules: readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8'),
    },
  });
});

after(async () => {
  await env.cleanup();
});

test('another user cannot read a linked device', async () => {
  await env.withSecurityRulesDisabled(async (context) => {
    await setDoc(doc(context.firestore(), devicePath), device);
  });

  const attacker = env.authenticatedContext('mallory', {
    email_verified: true,
  });

  await assertFails(getDoc(doc(attacker.firestore(), devicePath)));
});

test('verified client cannot directly create an active linked device', async () => {
  const alice = env.authenticatedContext('alice', {
    email_verified: true,
  });

  const directClientDevice = {
    ...device,
    linkedAt: serverTimestamp(),
    lastActiveAt: serverTimestamp(),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  await assertFails(
    setDoc(doc(alice.firestore(), 'users/alice/devices/pc_direct_01'), {
      ...directClientDevice,
      deviceId: 'pc_direct_01',
    }),
  );
});

test('verified client cannot delete a linked device record', async () => {
  await env.withSecurityRulesDisabled(async (context) => {
    await setDoc(doc(context.firestore(), devicePath), device);
  });

  const alice = env.authenticatedContext('alice', {
    email_verified: true,
  });

  await assertFails(deleteDoc(doc(alice.firestore(), devicePath)));
});
