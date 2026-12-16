import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const transfer = readFileSync(new URL('../src/services/paksapFileTransfer.ts', import.meta.url), 'utf8');
const hook = readFileSync(new URL('../src/hooks/usePaksapEngine.ts', import.meta.url), 'utf8');
const transport = readFileSync(new URL('../src/services/p2pDataChannel.ts', import.meta.url), 'utf8');
const appConfig = JSON.parse(readFileSync(new URL('../firebase-applet-config.json', import.meta.url), 'utf8')) as Record<string, unknown>;

test('file service has no cloud storage or server network dependency', () => {
  assert.doesNotMatch(transfer, /firebase\/storage|uploadBytesResumable|getBytes\(|deleteObject\(|fetch\(/);
  assert.match(transfer, /indexedDB\.open/);
  assert.match(transfer, /AES-GCM/);
  assert.match(transfer, /SHA-256/);
  assert.equal('storageBucket' in appConfig, false);
});

test('sender transfers encrypted chunks over DataChannel and persists them locally for resume', () => {
  assert.match(hook, /kind: 'paksap:file-chunk:v1'/);
  assert.match(hook, /kind: 'paksap:file-ack:v1'/);
  assert.match(hook, /sendWithBackpressure\(peerUid, packet\)/);
  assert.match(hook, /const resumeFileTransfer = async/);
  assert.match(hook, /readEncryptedFileChunk\(conversationId, manifest\.fileId, index\)/);
});

test('file sender does not write attachment messages to Firestore or relay them through WebSocket', () => {
  const start = hook.indexOf('const sendFile = async');
  const end = hook.indexOf('const downloadFile = async', start);
  assert.ok(start >= 0 && end > start);
  const section = hook.slice(start, end);
  assert.doesNotMatch(section, /setDoc\(|chat:envelope|uploadEncryptedFile/);
  assert.match(section, /transport\.send\(peerUid/);
  assert.match(section, /transmitStoredFileChunks/);
});

test('receiver authenticates file descriptor before accepting chunks and acknowledges stored chunks', () => {
  assert.match(hook, /row\.payload\.envelope\.msgType === 'file'/);
  assert.match(hook, /isValidFileManifest\(candidate\)/);
  assert.match(hook, /await verifyEncryptedFileChunk\(manifest, index, packet\.data\)/);
  assert.ok(hook.indexOf('await verifyEncryptedFileChunk(manifest, index, packet.data)') < hook.indexOf('await storeEncryptedFileChunk({ conversationId, fileId, index, chunkCount, data: packet.data })'));
  assert.match(hook, /await storeEncryptedFileChunk/);
  assert.match(hook, /kind: 'paksap:file-ack:v1'/);
});

test('DataChannel file transfer applies bounded buffering and retries chunk acknowledgements', () => {
  assert.match(transport, /async sendWithBackpressure/);
  assert.match(transport, /bufferedAmount/);
  assert.match(transport, /FRAGMENT_KIND/);
  assert.match(transport, /pending\.received === pending\.count/);
  assert.match(hook, /attempt < 3/);
  assert.match(hook, /20_000/);
});

test('file chunks round-trip through AES-GCM with authenticated SHA-256 metadata', async () => {
  const { webcrypto } = await import('node:crypto');
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
  const { createEncryptedFileManifest, encryptFileChunk, isValidFileManifest, verifyEncryptedFileChunk, encodeEncryptedChunk } = await import('../src/services/paksapFileTransfer.ts');
  const plain = new TextEncoder().encode('PAKSAP encrypted direct transfer test');
  const file = new File([plain], 'paksap-test.txt', { type: 'text/plain' });
  const manifest = await createEncryptedFileManifest({ file, conversationId: 'conversation_123', senderUid: 'alice_uid', recipientUid: 'bob_uid' });
  const encrypted = await encryptFileChunk(file, manifest, 0);
  await verifyEncryptedFileChunk(manifest, 0, encodeEncryptedChunk(encrypted));
  const corrupted = encrypted.slice();
  corrupted[0] ^= 0xff;
  await assert.rejects(() => verifyEncryptedFileChunk(manifest, 0, encodeEncryptedChunk(corrupted)));
  const rawKey = Uint8Array.from(atob(manifest.key.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  const prefix = Uint8Array.from(atob(manifest.fileId.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0)).slice(0, 8);
  const iv = new Uint8Array(12);
  iv.set(prefix);
  new DataView(iv.buffer).setUint32(8, 0, false);
  const decrypted = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv,
    additionalData: new TextEncoder().encode(`${manifest.fileId}:0:${manifest.size}`),
  }, key, encrypted);
  assert.equal(new TextDecoder().decode(decrypted), 'PAKSAP encrypted direct transfer test');
  assert.equal(isValidFileManifest(manifest), true);
  assert.equal(manifest.chunkHashes?.length, 1);
  const changedFile = new File([new TextEncoder().encode('PAKSAP tampered direct transfer test')], 'paksap-test.txt', { type: 'text/plain' });
  await assert.rejects(() => encryptFileChunk(changedFile, manifest, 0), /source file changed/i);
});

test('DataChannel transport fragments and reassembles large application packets', async () => {
  const { webcrypto } = await import('node:crypto');
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
  class FakeChannel {
    readyState = 'open';
    bufferedAmount = 0;
    bufferedAmountLowThreshold = 0;
    onopen: (() => void) | null = null;
    onclose: (() => void) | null = null;
    onmessage: ((event: { data: string }) => void) | null = null;
    peer?: FakeChannel;
    listeners = new Map<string, Set<() => void>>();
    send(data: string) { this.peer?.onmessage?.({ data }); }
    close() { this.readyState = 'closed'; this.onclose?.(); for (const fn of this.listeners.get('close') || []) fn(); }
    addEventListener(name: string, fn: () => void) { const set = this.listeners.get(name) || new Set(); set.add(fn); this.listeners.set(name, set); }
    removeEventListener(name: string, fn: () => void) { this.listeners.get(name)?.delete(fn); }
  }
  class FakePeerConnection {
    static instances: FakePeerConnection[] = [];
    connectionState = 'new';
    signalingState = 'stable';
    localDescription: { type: string; sdp: string } | null = null;
    onicecandidate: ((event: any) => void) | null = null;
    onconnectionstatechange: (() => void) | null = null;
    ondatachannel: ((event: { channel: FakeChannel }) => void) | null = null;
    channel?: FakeChannel;
    constructor() { FakePeerConnection.instances.push(this); }
    createDataChannel() { this.channel = new FakeChannel(); return this.channel; }
    async createOffer() { return { type: 'offer', sdp: 'fake-offer' }; }
    async createAnswer() { return { type: 'answer', sdp: 'fake-answer' }; }
    async setLocalDescription(description: { type: string; sdp?: string }) { this.localDescription = { type: description.type, sdp: description.sdp || 'fake' }; this.signalingState = description.type === 'offer' ? 'have-local-offer' : 'stable'; }
    async setRemoteDescription() { this.signalingState = 'stable'; }
    async addIceCandidate() { return undefined; }
    close() { this.connectionState = 'closed'; }
  }
  Object.defineProperty(globalThis, 'RTCPeerConnection', { value: FakePeerConnection, configurable: true });
  const { P2PDataChannelTransport } = await import('../src/services/p2pDataChannel.ts');
  let offer: any;
  let received: unknown;
  const sender = new P2PDataChannelTransport({ iceServers: [], getLocalUid: () => 'alice', sendSignal: signal => { offer = signal; }, onMessage: () => undefined, maxMessageBytes: 1024 * 1024 });
  const receiver = new P2PDataChannelTransport({ iceServers: [], getLocalUid: () => 'bob', sendSignal: () => undefined, onMessage: (_peer, payload) => { received = payload; }, maxMessageBytes: 1024 * 1024 });
  await sender.connect('bob');
  await receiver.handleSignal({ type: 'rtc:offer', fromUid: 'alice', sessionId: offer.sessionId, sdp: offer.sdp });
  const senderChannel = FakePeerConnection.instances[0].channel!;
  const receiverPc = FakePeerConnection.instances[1];
  const receiverChannel = new FakeChannel();
  senderChannel.peer = receiverChannel;
  receiverChannel.peer = senderChannel;
  receiverPc.ondatachannel?.({ channel: receiverChannel });
  const payload = { kind: 'large-test', content: 'x'.repeat(120_000) };
  sender.send('bob', payload);
  assert.deepEqual(received, payload);
  const secondPayload = { kind: 'large-backpressure-test', content: 'y'.repeat(96_000) };
  await sender.sendWithBackpressure('bob', secondPayload);
  assert.deepEqual(received, secondPayload);
  sender.closeAll();
  receiver.closeAll();
});
