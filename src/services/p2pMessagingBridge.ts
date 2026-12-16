/**
 * PAKSAP Part 06: application-level bridge between E2EE message envelopes,
 * the ephemeral WebRTC DataChannel transport, and encrypted local history.
 *
 * This bridge deliberately has no Firebase, Firestore, Storage, or server
 * dependency. The chat hook must supply its existing E2EE encrypt/decrypt
 * functions and route DataChannel payloads through receive().
 */
import { readLocalMessages, saveLocalMessage, type LocalHistoryRecord } from './localEncryptedHistory';

export interface P2PMessageEnvelope {
  id: string;
  senderUid: string;
  recipientUid: string;
  ciphertext: string;
  iv: string;
  ephemeralPub: string;
  signature: string;
  ratchetCounter: number;
  msgType: 'text' | 'voice_note' | 'file' | 'call_event' | 'key_notice';
  status: 'sent' | 'delivered' | 'read';
  expiresAtMs: number;
  createdAtMs: number;
}

export interface P2PMessageTransport {
  isConnected(peerUid: string): boolean;
  send(peerUid: string, payload: unknown): void;
}

export interface P2PMessageBridgeOptions<TPlain> {
  transport: P2PMessageTransport;
  encrypt: (peerUid: string, plaintext: string, messageType: P2PMessageEnvelope['msgType']) => Promise<P2PMessageEnvelope>;
  decrypt: (peerUid: string, envelope: P2PMessageEnvelope) => Promise<TPlain>;
  getConversationId: (ownerUid: string, peerUid: string) => string;
  getOwnerUid: () => string | null;
  onIncoming?: (peerUid: string, envelope: P2PMessageEnvelope, plaintext: TPlain) => void;
}

function isEnvelope(value: unknown): value is P2PMessageEnvelope {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  return typeof v.id === 'string' && v.id.length > 0 &&
    typeof v.senderUid === 'string' && typeof v.recipientUid === 'string' &&
    typeof v.ciphertext === 'string' && typeof v.iv === 'string' &&
    typeof v.ephemeralPub === 'string' && typeof v.signature === 'string' &&
    Number.isSafeInteger(v.ratchetCounter) && Number.isFinite(v.createdAtMs) &&
    Number.isFinite(v.expiresAtMs) &&
    ['text', 'voice_note', 'file', 'call_event', 'key_notice'].includes(String(v.msgType)) &&
    ['sent', 'delivered', 'read'].includes(String(v.status));
}

export class P2PMessageBridge<TPlain = unknown> {
  constructor(private readonly options: P2PMessageBridgeOptions<TPlain>) {}

  async send(peerUid: string, plaintext: string, messageType: P2PMessageEnvelope['msgType'] = 'text'): Promise<P2PMessageEnvelope> {
    const ownerUid = this.options.getOwnerUid();
    if (!ownerUid || !peerUid || ownerUid === peerUid) throw new Error('A valid signed-in sender and recipient are required.');
    // Fail before encryption or any local mutation. There is no offline queue.
    if (!this.options.transport.isConnected(peerUid)) {
      throw new Error('Recipient is offline or not directly connected. Message was not queued.');
    }
    const envelope = await this.options.encrypt(peerUid, plaintext, messageType);
    if (!isEnvelope(envelope) || envelope.senderUid !== ownerUid || envelope.recipientUid !== peerUid) {
      throw new Error('The encryption provider returned an invalid or misaddressed message envelope.');
    }
    // Re-check immediately before send: the peer may have disconnected during encryption.
    if (!this.options.transport.isConnected(peerUid)) {
      throw new Error('Recipient disconnected before delivery. Message was not queued.');
    }
    this.options.transport.send(peerUid, { kind: 'paksap:message:v1', envelope });
    await this.persist(ownerUid, peerUid, envelope);
    return envelope;
  }

  async receive(peerUid: string, payload: unknown): Promise<boolean> {
    if (!payload || typeof payload !== 'object') return false;
    const packet = payload as Record<string, unknown>;
    if (packet.kind !== 'paksap:message:v1' || !isEnvelope(packet.envelope)) return false;
    const envelope = packet.envelope;
    const ownerUid = this.options.getOwnerUid();
    if (!ownerUid || envelope.senderUid !== peerUid || envelope.recipientUid !== ownerUid) return false;
    if (envelope.expiresAtMs > 0 && envelope.expiresAtMs <= Date.now()) return false;
    const plaintext = await this.options.decrypt(peerUid, envelope);
    await this.persist(ownerUid, peerUid, envelope);
    this.options.onIncoming?.(peerUid, envelope, plaintext);
    return true;
  }

  async load(peerUid: string): Promise<Array<LocalHistoryRecord<P2PMessageEnvelope>>> {
    const ownerUid = this.options.getOwnerUid();
    if (!ownerUid || !peerUid) throw new Error('A signed-in owner and conversation are required.');
    return readLocalMessages<P2PMessageEnvelope>(this.options.getConversationId(ownerUid, peerUid));
  }

  private async persist(ownerUid: string, peerUid: string, envelope: P2PMessageEnvelope): Promise<void> {
    const record: LocalHistoryRecord<P2PMessageEnvelope> = {
      id: `${ownerUid}:${envelope.id}`,
      conversationId: this.options.getConversationId(ownerUid, peerUid),
      createdAt: envelope.createdAtMs,
      payload: envelope,
    };
    await saveLocalMessage(record);
  }
}
