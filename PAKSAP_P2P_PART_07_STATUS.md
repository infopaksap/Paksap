> Historical Part 07 status; direct P2P file transfer and cloud-storage removal were subsequently implemented in Checkpoint 03. See `PAKSAP_CHECKPOINT_03_STATUS.md` for the current state.

# PAKSAP P2P Part 07 — Main chat messaging integration

Status: INCREMENTAL / NOT DEPLOYABLE

## Implemented in this increment

- Integrated `P2PDataChannelTransport` into `src/hooks/usePaksapEngine.ts`.
- Routed authenticated Railway `rtc:offer`, `rtc:answer`, `rtc:ice`, and `rtc:hangup` events into the DataChannel transport.
- Added deterministic perfect-negotiation glare handling for simultaneous WebRTC offers.
- Replaced the main text/voice-note send path with direct WebRTC DataChannel delivery.
- Added immediate online/direct-channel checks before encryption and immediately before sending. Messages are not queued.
- Added incoming packet validation, sender/recipient binding checks, expiry checks, ECDSA signature verification, and AES-GCM decryption.
- Added local-only encrypted IndexedDB persistence for outgoing and incoming text/voice messages.
- Added per-account local-history encryption keys and explicit missing-key errors.
- Added local P2P delivery/read receipt handling over the DataChannel.
- Replaced the main chat history Firestore listener with local IndexedDB history loading.
- Added local current-conversation history deletion.
- Added static integration tests for the main hook/transport wiring.

## Still not complete

- `src/services/paksapFileTransfer.ts` still uses Firebase Storage.
- `sendFile` still writes attachment message envelopes to Firestore and sends a WebSocket `chat:envelope` notification.
- Firebase Storage download/delete paths remain.
- Firestore conversation metadata for disappearing-message settings remains.
- No complete app-wide audit has yet proved that all message/attachment cloud paths are gone.
- Voice/video calling, QR pairing, and native device behavior have not been re-tested after the hook changes.
- No two-device WebRTC integration test has been run.
- No production build or Android/iOS build has been completed.

## Verification performed

- `src/services/p2pDataChannel.ts` and `src/services/localEncryptedHistory.ts` passed standalone TypeScript compilation with the available global TypeScript compiler.
- The main hook was checked for TypeScript parse diagnostics; none were reported.
- Static source assertions confirmed the text/voice send path no longer writes to Firestore and routes through the DataChannel.
- Full project TypeScript/build/tests were NOT run: dependency installation could not complete in this environment, and the available Node runtime is v22.16.0 while `package.json` and several dependencies require Node >=24.12.0.

## Important release warning

This increment is not production-ready. The file-transfer path still uses Firebase Storage and Firestore, and full project compilation, automated tests, device testing, and security review remain mandatory.
