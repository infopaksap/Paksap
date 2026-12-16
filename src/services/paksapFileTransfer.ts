/**
 * Direct, end-to-end encrypted P2P file transfer.
 * File bytes are encrypted on the sender, sent only over the authenticated
 * WebRTC DataChannel, and retained as ciphertext in local IndexedDB on both
 * devices. This module has no Firebase, Firestore, Storage, or server access.
 */
export const FILE_CHUNK_BYTES = 128 * 1024;
const MAX_ENCRYPTED_CHUNK_BYTES = FILE_CHUNK_BYTES + 16;
const FILE_DB_NAME = 'paksap-p2p-files-v1';
const FILE_DB_VERSION = 1;
const FILE_STORE = 'chunks';

export interface PaksapFileManifest {
  version: 1;
  fileId: string;
  name: string;
  mimeType: string;
  size: number;
  chunkSize: number;
  chunkCount: number;
  chunkHashes: string[];
  key: string;
  storagePath: string;
}

export interface EncryptedFileChunk {
  fileId: string;
  index: number;
  chunkCount: number;
  data: string;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function chunkIv(fileId: string, index: number): Uint8Array<ArrayBuffer> {
  const prefix = fromBase64Url(fileId).slice(0, 8);
  const iv = new Uint8Array(new ArrayBuffer(12));
  iv.set(prefix, 0);
  new DataView(iv.buffer).setUint32(8, index, false);
  return iv;
}

async function importFileKey(encoded: string, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', fromBase64Url(encoded), 'AES-GCM', false, usages);
}

function openFileDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === 'undefined') return Promise.reject(new Error('Local file storage is unavailable on this device.'));
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(FILE_DB_NAME, FILE_DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(FILE_STORE)) db.createObjectStore(FILE_STORE, { keyPath: 'id' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('Could not open local P2P file storage.'));
  });
}

function fileChunkKey(conversationId: string, fileId: string, index: number): string {
  return `${conversationId}:${fileId}:${index}`;
}

function requestDone<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('Local file storage operation failed.'));
  });
}

function txDone(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error ?? new Error('Local file storage transaction was aborted.'));
    tx.onerror = () => reject(tx.error ?? new Error('Local file storage transaction failed.'));
  });
}

export async function createEncryptedFileManifest(args: {
  file: File; conversationId: string; senderUid: string; recipientUid: string;
}): Promise<PaksapFileManifest> {
  const { file, conversationId, senderUid, recipientUid } = args;
  if (!file || !Number.isSafeInteger(file.size) || file.size <= 0) throw new Error('The selected file is empty or too large.');
  if (![conversationId, senderUid, recipientUid].every(value => /^[A-Za-z0-9_-]{1,128}$/.test(value)) || senderUid === recipientUid) {
    throw new Error('The conversation or account identifier is invalid.');
  }
  const fileId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const key = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const chunkCount = Math.ceil(file.size / FILE_CHUNK_BYTES);
  // Keep the signed descriptor bounded so it fits comfortably inside the
  // encrypted DataChannel message even for large files.
  if (!Number.isSafeInteger(chunkCount) || chunkCount < 1 || chunkCount > 6000) throw new Error('This file exceeds the supported direct-transfer size (about 750 MiB).');
  const chunkHashes: string[] = [];
  for (let index = 0; index < chunkCount; index++) {
    const start = index * FILE_CHUNK_BYTES;
    const bytes = await file.slice(start, Math.min(file.size, start + FILE_CHUNK_BYTES)).arrayBuffer();
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    chunkHashes.push(Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join(''));
  }
  return {
    version: 1, fileId,
    name: (file.name || 'attachment').replace(/[\\/\u0000-\u001f]/g, '_').slice(0, 255) || 'attachment',
    mimeType: (file.type || 'application/octet-stream').slice(0, 127),
    size: file.size, chunkSize: FILE_CHUNK_BYTES, chunkCount, chunkHashes, key,
    // Kept as a deterministic local namespace for backwards-compatible manifests;
    // this is not a remote storage path.
    storagePath: `conversations/${conversationId}/files/${senderUid}/${recipientUid}/${fileId}`,
  };
}

export async function encryptFileChunk(file: File, manifest: PaksapFileManifest, index: number): Promise<Uint8Array<ArrayBuffer>> {
  if (!isValidFileManifest(manifest) || index < 0 || index >= manifest.chunkCount || !Number.isInteger(index)) {
    throw new Error('The file chunk address is invalid.');
  }
  const start = index * manifest.chunkSize;
  const plain = await file.slice(start, Math.min(file.size, start + manifest.chunkSize)).arrayBuffer();
  if (manifest.chunkHashes[index]) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', plain));
    const actual = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
    if (actual !== manifest.chunkHashes[index]) throw new Error('The source file changed while it was being transferred.');
  }
  const key = await importFileKey(manifest.key, ['encrypt']);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: chunkIv(manifest.fileId, index), additionalData: new TextEncoder().encode(`${manifest.fileId}:${index}:${manifest.size}`) },
    key, plain,
  );
  return new Uint8Array(encrypted);
}

export function encodeEncryptedChunk(bytes: Uint8Array): string { return toBase64Url(bytes); }

/** Authenticate an incoming encrypted chunk before it is persisted or acknowledged. */
export async function verifyEncryptedFileChunk(
  manifest: PaksapFileManifest, index: number, encoded: string,
): Promise<void> {
  if (!isValidFileManifest(manifest) || !Number.isSafeInteger(index) || index < 0 || index >= manifest.chunkCount ||
      typeof encoded !== 'string' || encoded.length > 180_000) {
    throw new Error('The incoming file chunk does not match its authenticated manifest.');
  }
  const encrypted = fromBase64Url(encoded);
  const expectedPlainSize = Math.min(manifest.chunkSize, manifest.size - index * manifest.chunkSize);
  if (encrypted.byteLength !== expectedPlainSize + 16 || encrypted.byteLength > MAX_ENCRYPTED_CHUNK_BYTES) {
    throw new Error('The incoming encrypted file chunk has an invalid size.');
  }
  const key = await importFileKey(manifest.key, ['decrypt']);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: chunkIv(manifest.fileId, index), additionalData: new TextEncoder().encode(`${manifest.fileId}:${index}:${manifest.size}`) },
    key, encrypted,
  );
  if (plain.byteLength !== expectedPlainSize) throw new Error('The incoming file chunk failed its authenticated length check.');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', plain));
  const actual = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
  if (actual !== manifest.chunkHashes[index]) throw new Error(`SHA-256 verification failed for incoming file chunk ${index + 1}.`);
}

export async function storeEncryptedFileChunk(args: {
  conversationId: string; fileId: string; index: number; chunkCount: number; data: string;
}): Promise<void> {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(args.conversationId) || !/^[A-Za-z0-9_-]{20,32}$/.test(args.fileId) ||
      !Number.isSafeInteger(args.index) || args.index < 0 || !Number.isSafeInteger(args.chunkCount) ||
      args.chunkCount < 1 || args.chunkCount > 6000 || args.index >= args.chunkCount || typeof args.data !== 'string' || args.data.length > 180_000) {
    throw new Error('The incoming file chunk is invalid.');
  }
  const bytes = fromBase64Url(args.data);
  if (bytes.byteLength < 17 || bytes.byteLength > MAX_ENCRYPTED_CHUNK_BYTES) throw new Error('The incoming encrypted file chunk has an invalid size.');
  const db = await openFileDb();
  try {
    const tx = db.transaction(FILE_STORE, 'readwrite');
    const done = txDone(tx);
    await requestDone(tx.objectStore(FILE_STORE).put({
      id: fileChunkKey(args.conversationId, args.fileId, args.index),
      conversationId: args.conversationId, fileId: args.fileId, index: args.index,
      chunkCount: args.chunkCount, ciphertext: bytes.buffer,
    }));
    await done;
  } finally { db.close(); }
}

export async function readEncryptedFileChunk(conversationId: string, fileId: string, index: number): Promise<Uint8Array<ArrayBuffer>> {
  const db = await openFileDb();
  try {
    const tx = db.transaction(FILE_STORE, 'readonly');
    const done = txDone(tx);
    const row = await requestDone(tx.objectStore(FILE_STORE).get(fileChunkKey(conversationId, fileId, index))) as { ciphertext?: ArrayBuffer } | undefined;
    await done;
    if (!row?.ciphertext) throw new Error(`File transfer is incomplete. Encrypted chunk ${index + 1} has not arrived yet.`);
    return new Uint8Array(row.ciphertext);
  } finally { db.close(); }
}

export async function clearLocalFiles(conversationId: string): Promise<void> {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(conversationId)) return;
  const db = await openFileDb();
  try {
    const readTx = db.transaction(FILE_STORE, 'readonly');
    const readDone = txDone(readTx);
    const rows = await requestDone(readTx.objectStore(FILE_STORE).getAll()) as Array<{ id: string; conversationId?: string }>;
    await readDone;
    const writeTx = db.transaction(FILE_STORE, 'readwrite');
    const writeDone = txDone(writeTx);
    const store = writeTx.objectStore(FILE_STORE);
    const deletions = rows.filter(row => row.conversationId === conversationId).map(row => requestDone(store.delete(row.id)));
    await Promise.all(deletions);
    await writeDone;
  } finally { db.close(); }
}

export async function deleteEncryptedFile(manifest: PaksapFileManifest): Promise<void> {
  if (!isValidFileManifest(manifest)) return;
  const match = /^conversations\/([^/]+)\/files\/([^/]+)\/([^/]+)\/([^/]+)$/.exec(manifest.storagePath);
  if (!match) return;
  const conversationId = match[1];
  const db = await openFileDb();
  try {
    const tx = db.transaction(FILE_STORE, 'readwrite');
    const done = txDone(tx);
    const store = tx.objectStore(FILE_STORE);
    const deletions: Promise<unknown>[] = [];
    for (let index = 0; index < manifest.chunkCount; index++) {
      deletions.push(requestDone(store.delete(fileChunkKey(conversationId, manifest.fileId, index))));
    }
    await Promise.all(deletions);
    await done;
  } finally { db.close(); }
}

export function isValidFileManifest(manifest: PaksapFileManifest): boolean {
  if (!manifest || manifest.version !== 1 || typeof manifest.fileId !== 'string' ||
      !/^[A-Za-z0-9_-]{20,32}$/.test(manifest.fileId) || typeof manifest.name !== 'string' ||
      !manifest.name.length || manifest.name.length > 255 || /[\\/\u0000-\u001f]/.test(manifest.name) ||
      typeof manifest.mimeType !== 'string' || manifest.mimeType.length > 127 ||
      !Number.isSafeInteger(manifest.size) || manifest.size <= 0 || manifest.chunkSize !== FILE_CHUNK_BYTES ||
      !Number.isSafeInteger(manifest.chunkCount) || manifest.chunkCount < 1 || manifest.chunkCount > 6000 ||
      manifest.chunkCount !== Math.ceil(manifest.size / manifest.chunkSize) ||
      (!Array.isArray(manifest.chunkHashes) || manifest.chunkHashes.length !== manifest.chunkCount || manifest.chunkHashes.some(hash => typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash))) ||
      typeof manifest.storagePath !== 'string' ||
      manifest.storagePath.length > 512 ||
      !/^conversations\/[A-Za-z0-9_-]{1,128}\/files\/[A-Za-z0-9_-]{1,128}\/[A-Za-z0-9_-]{1,128}\/[A-Za-z0-9_-]{20,32}$/.test(manifest.storagePath) ||
      !manifest.storagePath.endsWith(`/${manifest.fileId}`) || typeof manifest.key !== 'string') return false;
  try { return fromBase64Url(manifest.key).byteLength === 32; } catch { return false; }
}

export interface PaksapFileWriter { write(data: Uint8Array): Promise<void>; close(): Promise<void>; }

export async function downloadEncryptedFile(
  manifest: PaksapFileManifest,
  onProgress?: (percent: number) => void,
  writer?: PaksapFileWriter,
): Promise<Blob | null> {
  if (!isValidFileManifest(manifest)) throw new Error('This attachment has an invalid or unsupported manifest.');
  const match = /^conversations\/([^/]+)\/files\//.exec(manifest.storagePath);
  if (!match) throw new Error('This attachment has an invalid local address.');
  const conversationId = match[1];
  const key = await importFileKey(manifest.key, ['decrypt']);
  const parts: BlobPart[] = [];
  let completed = 0;
  for (let index = 0; index < manifest.chunkCount; index++) {
    const expectedPlainSize = Math.min(manifest.chunkSize, manifest.size - index * manifest.chunkSize);
    const encrypted = await readEncryptedFileChunk(conversationId, manifest.fileId, index);
    if (encrypted.byteLength > MAX_ENCRYPTED_CHUNK_BYTES || encrypted.byteLength > expectedPlainSize + 16) throw new Error('An attachment chunk exceeds the safe transfer size.');
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: chunkIv(manifest.fileId, index), additionalData: new TextEncoder().encode(`${manifest.fileId}:${index}:${manifest.size}`) },
      key, encrypted,
    );
    if (decrypted.byteLength !== expectedPlainSize) throw new Error('An attachment chunk failed its integrity check.');
    if (manifest.chunkHashes[index]) {
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', decrypted));
      const actual = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
      if (actual !== manifest.chunkHashes[index]) throw new Error(`SHA-256 verification failed for file chunk ${index + 1}.`);
    }
    if (writer) await writer.write(new Uint8Array(decrypted)); else parts.push(decrypted);
    completed += decrypted.byteLength;
    onProgress?.(Math.round((completed / manifest.size) * 100));
  }
  if (writer) { await writer.close(); return null; }
  return new Blob(parts, { type: manifest.mimeType || 'application/octet-stream' });
}
