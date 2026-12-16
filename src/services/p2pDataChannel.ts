/**
 * PAKSAP ephemeral WebRTC data-channel transport.
 * Signalling is supplied by the caller and must be an authenticated,
 * online-only WebSocket relay. This module never persists messages.
 */

export type P2PSignal =
  | { type: 'rtc:offer' | 'rtc:answer'; targetUid: string; sessionId: string; sdp: string }
  | { type: 'rtc:ice'; targetUid: string; sessionId: string; candidate: RTCIceCandidateInit }
  | { type: 'rtc:hangup'; targetUid: string; sessionId: string };

export type P2PIncomingSignal =
  | { type: 'rtc:offer' | 'rtc:answer'; fromUid: string; sessionId: string; sdp: string }
  | { type: 'rtc:ice'; fromUid: string; sessionId: string; candidate: RTCIceCandidateInit }
  | { type: 'rtc:hangup'; fromUid: string; sessionId: string };

export interface P2PDataChannelOptions {
  iceServers: RTCIceServer[];
  sendSignal: (signal: P2PSignal) => void;
  onMessage: (peerUid: string, payload: unknown) => void;
  onState?: (peerUid: string, state: RTCPeerConnectionState | 'offline' | 'closed') => void;
  maxMessageBytes?: number;
  getLocalUid?: () => string | null;
}

interface PendingFragments {
  count: number;
  parts: Array<Uint8Array | undefined>;
  received: number;
  totalBytes: number;
  timer: ReturnType<typeof setTimeout>;
}

interface PeerSession {
  sessionId: string;
  pc: RTCPeerConnection;
  channel: RTCDataChannel | null;
  pendingCandidates: RTCIceCandidateInit[];
  fragments: Map<string, PendingFragments>;
}

const SESSION_ID = /^[A-Za-z0-9_-]{12,80}$/;
const DEFAULT_MAX_MESSAGE_BYTES = 256 * 1024;
const FRAGMENT_PAYLOAD_BYTES = 18 * 1024;
const FRAGMENT_KIND = '__paksap_fragment:v1';

function newSessionId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function byteLength(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export class P2PDataChannelTransport {
  private readonly peers = new Map<string, PeerSession>();
  private readonly maxMessageBytes: number;
  private readonly options: P2PDataChannelOptions;

  constructor(options: P2PDataChannelOptions) {
    this.options = options;
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  }

  isConnected(peerUid: string): boolean {
    const channel = this.peers.get(peerUid)?.channel;
    return channel?.readyState === 'open';
  }

  async connect(peerUid: string): Promise<void> {
    if (!peerUid) throw new Error('A recipient is required.');
    const existing = this.peers.get(peerUid);
    if (existing && existing.pc.connectionState !== 'closed') {
      if (existing.channel?.readyState === 'open') return;
      throw new Error('A connection attempt is already active for this recipient.');
    }

    const sessionId = newSessionId();
    const session = this.createSession(peerUid, sessionId);
    const channel = session.pc.createDataChannel('paksap-chat-v1', { ordered: true });
    this.attachChannel(peerUid, session, channel);
    const offer = await session.pc.createOffer();
    await session.pc.setLocalDescription(offer);
    const sdp = session.pc.localDescription?.sdp;
    if (!sdp) throw new Error('WebRTC did not produce an offer.');
    this.options.sendSignal({ type: 'rtc:offer', targetUid: peerUid, sessionId, sdp });
  }

  async handleSignal(signal: P2PIncomingSignal): Promise<void> {
    if (!signal.fromUid || !SESSION_ID.test(signal.sessionId)) return;
    if (signal.type === 'rtc:hangup') {
      this.closePeer(signal.fromUid, false);
      return;
    }

    let session = this.peers.get(signal.fromUid);
    if (signal.type === 'rtc:offer') {
      if (session && session.pc.signalingState === 'have-local-offer') {
        // Perfect-negotiation glare handling: the lexicographically larger UID
        // is polite and rolls back its offer; the smaller UID ignores the glare.
        const localUid = this.options.getLocalUid?.() || '';
        const polite = Boolean(localUid) && localUid > signal.fromUid;
        if (!polite) return;
        await session.pc.setLocalDescription({ type: 'rollback' });
        session.sessionId = signal.sessionId;
      } else if (session && session.sessionId !== signal.sessionId) {
        this.closePeer(signal.fromUid, false);
        session = undefined;
      }
      if (!session) session = this.createSession(signal.fromUid, signal.sessionId);
      await session.pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
      for (const candidate of session.pendingCandidates.splice(0)) {
        await session.pc.addIceCandidate(candidate);
      }
      const answer = await session.pc.createAnswer();
      await session.pc.setLocalDescription(answer);
      const sdp = session.pc.localDescription?.sdp;
      if (!sdp) throw new Error('WebRTC did not produce an answer.');
      this.options.sendSignal({ type: 'rtc:answer', targetUid: signal.fromUid, sessionId: session.sessionId, sdp });
      return;
    }

    if (!session || session.sessionId !== signal.sessionId) return;
    if (signal.type === 'rtc:answer') {
      await session.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
      for (const candidate of session.pendingCandidates.splice(0)) {
        await session.pc.addIceCandidate(candidate);
      }
      return;
    }
    if (signal.type === 'rtc:ice') {
      if (session.pc.remoteDescription) await session.pc.addIceCandidate(signal.candidate);
      else session.pendingCandidates.push(signal.candidate);
    }
  }

  send(peerUid: string, payload: unknown): void {
    const channel = this.peers.get(peerUid)?.channel;
    if (!channel || channel.readyState !== 'open') {
      throw new Error('Recipient is not directly connected. Message was not queued.');
    }
    const encoded = JSON.stringify(payload);
    const bytes = new TextEncoder().encode(encoded);
    if (bytes.byteLength > this.maxMessageBytes) {
      throw new Error(`Message exceeds the ${this.maxMessageBytes}-byte transport limit.`);
    }
    this.sendFrames(channel, bytes);
  }

  async sendWithBackpressure(peerUid: string, payload: unknown, highWaterMark = 4 * 1024 * 1024): Promise<void> {
    const channel = this.peers.get(peerUid)?.channel;
    if (!channel || channel.readyState !== 'open') {
      throw new Error('Recipient is not directly connected. Message was not queued.');
    }
    const bytes = new TextEncoder().encode(JSON.stringify(payload));
    if (bytes.byteLength > this.maxMessageBytes) {
      throw new Error(`Message exceeds the ${this.maxMessageBytes}-byte transport limit.`);
    }
    if (bytes.byteLength <= FRAGMENT_PAYLOAD_BYTES) {
      channel.send(new TextDecoder().decode(bytes));
      return;
    }
    const fragmentId = newSessionId();
    const count = Math.ceil(bytes.byteLength / FRAGMENT_PAYLOAD_BYTES);
    for (let index = 0; index < count; index++) {
      if (channel.readyState !== 'open') throw new Error('The direct connection closed during file transfer.');
      while (channel.bufferedAmount > highWaterMark) {
        await new Promise<void>((resolve, reject) => {
          const onLow = () => { cleanup(); resolve(); };
          const onClose = () => { cleanup(); reject(new Error('The direct connection closed during file transfer.')); };
          const cleanup = () => {
            channel.removeEventListener('bufferedamountlow', onLow);
            channel.removeEventListener('close', onClose);
          };
          channel.bufferedAmountLowThreshold = Math.floor(highWaterMark / 2);
          channel.addEventListener('bufferedamountlow', onLow, { once: true });
          channel.addEventListener('close', onClose, { once: true });
          if (channel.readyState !== 'open') onClose();
          else if (channel.bufferedAmount <= highWaterMark) onLow();
        });
      }
      const part = bytes.slice(index * FRAGMENT_PAYLOAD_BYTES, Math.min(bytes.byteLength, (index + 1) * FRAGMENT_PAYLOAD_BYTES));
      channel.send(JSON.stringify({ kind: FRAGMENT_KIND, id: fragmentId, index, count, data: toBase64Url(part) }));
    }
  }

  private sendFrames(channel: RTCDataChannel, bytes: Uint8Array): void {
    if (bytes.byteLength <= FRAGMENT_PAYLOAD_BYTES) {
      channel.send(new TextDecoder().decode(bytes));
      return;
    }
    const fragmentId = newSessionId();
    const count = Math.ceil(bytes.byteLength / FRAGMENT_PAYLOAD_BYTES);
    for (let index = 0; index < count; index++) {
      const part = bytes.slice(index * FRAGMENT_PAYLOAD_BYTES, Math.min(bytes.byteLength, (index + 1) * FRAGMENT_PAYLOAD_BYTES));
      channel.send(JSON.stringify({ kind: FRAGMENT_KIND, id: fragmentId, index, count, data: toBase64Url(part) }));
    }
  }
  closePeer(peerUid: string, notify = true): void {
    const session = this.peers.get(peerUid);
    if (!session) return;
    this.peers.delete(peerUid);
    if (notify) this.options.sendSignal({ type: 'rtc:hangup', targetUid: peerUid, sessionId: session.sessionId });
    for (const pending of session.fragments.values()) clearTimeout(pending.timer);
    session.fragments.clear();
    try { session.channel?.close(); } catch { /* already closed */ }
    try { session.pc.close(); } catch { /* already closed */ }
    this.options.onState?.(peerUid, 'closed');
  }

  closeAll(): void {
    for (const peerUid of [...this.peers.keys()]) this.closePeer(peerUid);
  }

  private createSession(peerUid: string, sessionId: string): PeerSession {
    const pc = new RTCPeerConnection({ iceServers: this.options.iceServers });
    const session: PeerSession = { sessionId, pc, channel: null, pendingCandidates: [], fragments: new Map() };
    this.peers.set(peerUid, session);
    pc.onicecandidate = event => {
      if (event.candidate) {
        this.options.sendSignal({
          type: 'rtc:ice', targetUid: peerUid, sessionId,
          candidate: event.candidate.toJSON(),
        });
      }
    };
    pc.onconnectionstatechange = () => {
      this.options.onState?.(peerUid, pc.connectionState);
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        this.closePeer(peerUid, false);
      }
    };
    pc.ondatachannel = event => this.attachChannel(peerUid, session, event.channel);
    return session;
  }

  private attachChannel(peerUid: string, session: PeerSession, channel: RTCDataChannel): void {
    session.channel = channel;
    channel.onopen = () => this.options.onState?.(peerUid, session.pc.connectionState);
    channel.onclose = () => this.options.onState?.(peerUid, 'closed');
    channel.onmessage = event => {
      if (typeof event.data !== 'string' || byteLength(event.data) > this.maxMessageBytes) return;
      try {
        const parsed = JSON.parse(event.data) as Record<string, unknown>;
        if (parsed.kind !== FRAGMENT_KIND) {
          this.options.onMessage(peerUid, parsed);
          return;
        }
        const id = typeof parsed.id === 'string' ? parsed.id : '';
        const index = Number(parsed.index);
        const count = Number(parsed.count);
        const data = typeof parsed.data === 'string' ? parsed.data : '';
        if (!/^[a-f0-9]{36}$/.test(id) || !Number.isSafeInteger(index) || !Number.isSafeInteger(count) ||
            count < 2 || count > Math.ceil(this.maxMessageBytes / FRAGMENT_PAYLOAD_BYTES) || index < 0 || index >= count || data.length > 25_000) return;
        let pending = session.fragments.get(id);
        if (!pending) {
          if (session.fragments.size >= 8) return;
          pending = {
            count, parts: new Array<Uint8Array | undefined>(count), received: 0, totalBytes: 0,
            timer: setTimeout(() => session.fragments.delete(id), 60_000),
          };
          session.fragments.set(id, pending);
        }
        if (pending.count !== count || pending.parts[index]) return;
        const normalized = data.replace(/-/g, '+').replace(/_/g, '/');
        const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
        const binary = atob(padded);
        const part = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) part[i] = binary.charCodeAt(i);
        pending.totalBytes += part.byteLength;
        if (pending.totalBytes > this.maxMessageBytes) {
          clearTimeout(pending.timer);
          session.fragments.delete(id);
          return;
        }
        pending.parts[index] = part;
        pending.received++;
        if (pending.received === pending.count) {
          clearTimeout(pending.timer);
          session.fragments.delete(id);
          const joined = new Uint8Array(pending.totalBytes);
          let offset = 0;
          for (const fragment of pending.parts) {
            if (!fragment) return;
            joined.set(fragment, offset);
            offset += fragment.byteLength;
          }
          const decoded = new TextDecoder().decode(joined);
          if (byteLength(decoded) > this.maxMessageBytes) return;
          this.options.onMessage(peerUid, JSON.parse(decoded));
        }
      } catch { /* malformed fragment or non-JSON application message */ }
    };
  }
}
