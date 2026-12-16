import { existsSync, readFileSync } from 'node:fs';

const blockers = [];
const packageJson = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const transferSource = readFileSync(new URL('../src/services/paksapFileTransfer.ts', import.meta.url), 'utf8');
const engineSource = readFileSync(new URL('../src/hooks/usePaksapEngine.ts', import.meta.url), 'utf8');
const transportSource = readFileSync(new URL('../src/services/p2pDataChannel.ts', import.meta.url), 'utf8');
const workflowSource = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');

if (!existsSync(new URL('../ios/', import.meta.url)) && !/npx cap add ios/.test(workflowSource)) blockers.push('iOS native project is missing and CI does not generate it.');
if (!existsSync(new URL('../windows/', import.meta.url)) &&
    !existsSync(new URL('../desktop/', import.meta.url)) &&
    !existsSync(new URL('../electron/', import.meta.url))) {
  blockers.push('Windows desktop project/wrapper is missing.');
}
if (/@capacitor\/ios/.test(JSON.stringify(packageJson.dependencies ?? {})) === false) {
  blockers.push('@capacitor/ios is not declared.');
}
if (/firebase\/storage|uploadBytesResumable|getBytes\(|deleteObject\(/.test(transferSource)) {
  blockers.push('File transfer still depends on Firebase Storage.');
}
const sendFileStart = engineSource.indexOf('const sendFile = async');
const downloadFileStart = engineSource.indexOf('const downloadFile = async', sendFileStart);
const sendFileSource = sendFileStart >= 0
  ? engineSource.slice(sendFileStart, downloadFileStart >= 0 ? downloadFileStart : undefined)
  : '';
if (/setDoc\(|chat:envelope/.test(sendFileSource)) {
  blockers.push('File-send path still persists or relays attachment envelopes through Firestore/WebSocket.');
}
if (!existsSync(new URL('../tests/p2p-file-transfer.test.ts', import.meta.url))) {
  blockers.push('Dedicated P2P file-transfer protocol tests are missing.');
}
if (!/sendWithBackpressure/.test(transportSource) || !/SHA-256/.test(transferSource) || !/resumeFileTransfer/.test(engineSource)) {
  blockers.push('P2P file-transfer backpressure, integrity verification, or resume support is missing.');
}
if (!/verifyEncryptedFileChunk/.test(transferSource) || !/await verifyEncryptedFileChunk\(manifest, index, packet\.data\)/.test(engineSource)) {
  blockers.push('Incoming file chunks are not authenticated before storage acknowledgement.');
}
if (!/const nextExpiry = Math\.min/.test(engineSource) || !/await deleteLocalMessage/.test(engineSource)) {
  blockers.push('Active-conversation disappearing-message expiry cleanup is missing.');
}

console.log('PAKSAP release-readiness audit');
if (blockers.length) {
  console.log(`NOT READY (${blockers.length} blocker${blockers.length === 1 ? '' : 's'})`);
  for (const blocker of blockers) console.log(`- ${blocker}`);
  process.exitCode = 1;
} else {
  console.log('Static source checks passed. This does not replace signed builds, two-device testing, or production smoke tests.');
}
