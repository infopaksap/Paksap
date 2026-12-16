/**
 * PAKSAP encrypted local-only message history.
 *
 * Message payloads are encrypted with a non-extractable AES-GCM key stored
 * in IndexedDB on this device. No network APIs or cloud storage are used.
 * This module is a storage primitive; the chat UI must explicitly integrate it.
 */
const DB_NAME = 'paksap-local-history-v1';
const DB_VERSION = 2;
const KEY_STORE = 'keys';
const MESSAGE_STORE = 'messages';
const LEGACY_KEY_ID = 'device-history-key';
const KEY_ID_PREFIX = 'device-history-key:';

export interface LocalHistoryRecord<T = unknown> {
  id: string;
  conversationId: string;
  createdAt: number;
  payload: T;
  ownerId?: string;
}

interface CipherRecord {
  id: string;
  conversationId: string;
  createdAt: number;
  iv: ArrayBuffer;
  ciphertext: ArrayBuffer;
  ownerId?: string;
  keyId?: string;
}

function openDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === 'undefined') {
    return Promise.reject(new Error('IndexedDB is unavailable in this browser.'));
  }
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(KEY_STORE)) db.createObjectStore(KEY_STORE);
      if (!db.objectStoreNames.contains(MESSAGE_STORE)) {
        const store = db.createObjectStore(MESSAGE_STORE, { keyPath: 'id' });
        store.createIndex('conversationId', 'conversationId', { unique: false });
        store.createIndex('createdAt', 'createdAt', { unique: false });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('Could not open local history database.'));
    request.onblocked = () => reject(new Error('Local history database upgrade is blocked by another tab.'));
  });
}

function requestResult<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('IndexedDB request failed.'));
  });
}

function transactionDone(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error ?? new Error('Local history transaction was aborted.'));
    tx.onerror = () => reject(tx.error ?? new Error('Local history transaction failed.'));
  });
}

async function getOrCreateKey(db: IDBDatabase, keyId: string): Promise<CryptoKey> {
  // Read in its own transaction. Do not await crypto.subtle while an IndexedDB
  // transaction is open: browsers may auto-commit an idle transaction.
  {
    const readTx = db.transaction(KEY_STORE, 'readonly');
    const readDone = transactionDone(readTx);
    const existing = await requestResult(readTx.objectStore(KEY_STORE).get(keyId)) as CryptoKey | undefined;
    await readDone;
    if (existing) return existing;
  }

  const generated = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  // add() is atomic across tabs. If another tab won the race, use its key;
  // never overwrite it, because that would make earlier history unreadable.
  const writeTx = db.transaction(KEY_STORE, 'readwrite');
  const writeDone = transactionDone(writeTx);
  try {
    await requestResult(writeTx.objectStore(KEY_STORE).add(generated, keyId));
    await writeDone;
    return generated;
  } catch (error) {
    try { writeTx.abort(); } catch { /* transaction may already be inactive */ }
    const retryTx = db.transaction(KEY_STORE, 'readonly');
    const retryDone = transactionDone(retryTx);
    const winner = await requestResult(retryTx.objectStore(KEY_STORE).get(keyId)) as CryptoKey | undefined;
    await retryDone;
    if (winner) return winner;
    throw error;
  }
}

async function getExistingKey(db: IDBDatabase, keyId: string): Promise<CryptoKey> {
  const tx = db.transaction(KEY_STORE, 'readonly');
  const done = transactionDone(tx);
  const key = await requestResult(tx.objectStore(KEY_STORE).get(keyId)) as CryptoKey | undefined;
  await done;
  if (!key) throw new Error('The local-history encryption key is missing. These messages cannot be decrypted on this device.');
  return key;
}

function aadFor(id: string, conversationId: string, createdAt: number): Uint8Array {
  return new TextEncoder().encode(`${id}\u0000${conversationId}\u0000${createdAt}`);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}
export async function saveLocalMessage<T>(
  record: LocalHistoryRecord<T>
): Promise<void> {
  if (!record.id || !record.conversationId) throw new Error('Message and conversation IDs are required.');
  if (!globalThis.crypto?.subtle) throw new Error('WebCrypto is unavailable in this browser context.');
  const db = await openDb();
  try {
    const ownerId = record.ownerId || 'legacy';
    const keyId = ownerId === 'legacy' ? LEGACY_KEY_ID : `${KEY_ID_PREFIX}${ownerId}`;
    const key = await getOrCreateKey(db, keyId);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(record.payload));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aadFor(record.id, record.conversationId, record.createdAt)) },
      key,
      plaintext
    );
    const tx = db.transaction(MESSAGE_STORE, 'readwrite');
    const done = transactionDone(tx);
    await requestResult(tx.objectStore(MESSAGE_STORE).put({
      id: record.id,
      conversationId: record.conversationId,
      createdAt: record.createdAt,
      iv: iv.buffer,
      ciphertext,
      ownerId,
      keyId
    } satisfies CipherRecord));
    await done;
  } finally {
    db.close();
  }
}

export async function readLocalMessages<T = unknown>(
  conversationId: string,
  ownerId?: string
): Promise<Array<LocalHistoryRecord<T>>> {
  if (!globalThis.crypto?.subtle) throw new Error('WebCrypto is unavailable in this browser context.');
  const db = await openDb();
  try {
    const tx = db.transaction(MESSAGE_STORE, 'readonly');
    const done = transactionDone(tx);
    const index = tx.objectStore(MESSAGE_STORE).index('conversationId');
    const rows = await requestResult(index.getAll(IDBKeyRange.only(conversationId))) as CipherRecord[];
    await done;
    const filteredRows = ownerId ? rows.filter((row) => row.ownerId === ownerId || (!row.ownerId && ownerId === 'legacy')) : rows;
    const decoded = await Promise.all(filteredRows.map(async row => {
      const keyId = row.keyId || LEGACY_KEY_ID;
      const key = await getExistingKey(db, keyId);
      const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(new Uint8Array(row.iv)), additionalData: toArrayBuffer(aadFor(row.id, row.conversationId, row.createdAt)) },
        key,
        row.ciphertext
      );
      return {
        id: row.id,
        conversationId: row.conversationId,
        createdAt: row.createdAt,
        ownerId: row.ownerId,
        payload: JSON.parse(new TextDecoder().decode(plaintext)) as T
      };
    }));
    return decoded.sort((a, b) => a.createdAt - b.createdAt);
  } finally {
    db.close();
  }
}

export async function deleteLocalMessage(id: string): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(MESSAGE_STORE, 'readwrite');
    const done = transactionDone(tx);
    await requestResult(tx.objectStore(MESSAGE_STORE).delete(id));
    await done;
  } finally {
    db.close();
  }
}

export async function clearLocalHistory(conversationId?: string, ownerId?: string): Promise<void> {
  const db = await openDb();
  try {
    const tx = db.transaction(MESSAGE_STORE, 'readwrite');
    const done = transactionDone(tx);
    const store = tx.objectStore(MESSAGE_STORE);
    const rows = conversationId
      ? await requestResult(store.index('conversationId').getAll(IDBKeyRange.only(conversationId))) as CipherRecord[]
      : await requestResult(store.getAll()) as CipherRecord[];
    const matching = ownerId ? rows.filter((row) => row.ownerId === ownerId) : rows;
    await Promise.all(matching.map((row) => requestResult(store.delete(row.id))));
    await done;
  } finally {
    db.close();
  }
}
