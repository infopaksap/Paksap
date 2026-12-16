import { test } from 'node:test';
import assert from 'node:assert/strict';
import { P2PMessageBridge, type P2PMessageEnvelope } from '../src/services/p2pMessagingBridge';

const envelope = (senderUid = 'alice', recipientUid = 'bob'): P2PMessageEnvelope => ({
  id: 'm1', senderUid, recipientUid, ciphertext: 'cipher', iv: 'iv', ephemeralPub: 'pub',
  signature: 'sig', ratchetCounter: 1, msgType: 'text', status: 'sent', expiresAtMs: 0, createdAtMs: 1,
});

test('rejects offline send before encryption and does not queue', async () => {
  let encryptCalls = 0;
  let sendCalls = 0;
  const bridge = new P2PMessageBridge({
    transport: { isConnected: () => false, send: () => { sendCalls++; } },
    encrypt: async () => { encryptCalls++; return envelope(); },
    decrypt: async () => 'plain', getConversationId: () => 'c1', getOwnerUid: () => 'alice',
  });
  await assert.rejects(() => bridge.send('bob', 'hello'), /offline|not directly connected/i);
  assert.equal(encryptCalls, 0);
  assert.equal(sendCalls, 0);
});

test('rejects a peer disconnect that happens while encryption is running', async () => {
  let checks = 0;
  let sends = 0;
  const bridge = new P2PMessageBridge({
    transport: { isConnected: () => ++checks === 1, send: () => { sends++; } },
    encrypt: async () => envelope(), decrypt: async () => 'plain',
    getConversationId: () => 'c1', getOwnerUid: () => 'alice',
  });
  await assert.rejects(() => bridge.send('bob', 'hello'), /disconnected/i);
  assert.equal(sends, 0);
});

test('rejects malformed and misaddressed inbound envelopes', async () => {
  const bridge = new P2PMessageBridge({
    transport: { isConnected: () => true, send: () => undefined },
    encrypt: async () => envelope(), decrypt: async () => 'plain',
    getConversationId: () => 'c1', getOwnerUid: () => 'bob',
  });
  assert.equal(await bridge.receive('alice', { kind: 'wrong' }), false);
  assert.equal(await bridge.receive('mallory', { kind: 'paksap:message:v1', envelope: envelope('alice', 'bob') }), false);
});
