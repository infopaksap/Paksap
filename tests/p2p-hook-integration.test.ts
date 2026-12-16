import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const hook = readFileSync(new URL('../src/hooks/usePaksapEngine.ts', import.meta.url), 'utf8');
const transport = readFileSync(new URL('../src/services/p2pDataChannel.ts', import.meta.url), 'utf8');

test('main chat hook routes RTC signalling into the DataChannel transport', () => {
  assert.match(hook, /p2pTransportRef\.current\?\.handleSignal\(signal\)/);
  assert.match(hook, /new P2PDataChannelTransport\(/);
  assert.match(hook, /type === 'rtc:offer'.*type === 'rtc:hangup'/s);
});

test('text and voice messages use DataChannels and encrypted local history', () => {
  const start = hook.indexOf('const sendMessage = async');
  const end = hook.indexOf('const sendFile = async', start);
  assert.ok(start >= 0 && end > start, 'sendMessage section must exist');
  const sendSection = hook.slice(start, end);
  assert.match(sendSection, /transport\.send\(peerUid/);
  assert.match(sendSection, /saveLocalMessage\(/);
  assert.doesNotMatch(sendSection, /conversations['"]\s*,\s*convId\s*,\s*['"]messages/);
  assert.doesNotMatch(sendSection, /chat:envelope/);
});

test('incoming messages require a verified sender signature', () => {
  assert.match(hook, /if \(!decrypted\.verifiedSignature\) return/);
});

test('DataChannel transport resolves simultaneous offer glare deterministically', () => {
  assert.match(transport, /setLocalDescription\(\{ type: 'rollback' \}\)/);
  assert.match(transport, /localUid > signal\.fromUid/);
});

test('disappearing messages and their local file ciphertext expire while chat stays open', () => {
  assert.match(hook, /const nextExpiry = Math\.min\(\.\.\.expiries\)/);
  assert.match(hook, /window\.setTimeout\(\(\) => \{/);
  assert.match(hook, /await deleteEncryptedFile\(manifest\)/);
  assert.match(hook, /await deleteLocalMessage\(`\$\{activeUid\}:\$\{message\.id\}`\)/);
  assert.match(hook, /setMessages\(previous => previous\.filter\(message => !message\.expiresAtMs \|\| message\.expiresAtMs > now\)\)/);
});
