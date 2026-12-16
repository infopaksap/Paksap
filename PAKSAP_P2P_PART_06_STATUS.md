# PAKSAP P2P Part 06 — Messaging bridge foundation

Status: INCREMENTAL / NOT DEPLOYABLE

## Included
- `src/services/p2pMessagingBridge.ts`: framework-independent bridge between existing E2EE envelope functions, the ephemeral `P2PDataChannelTransport` interface, and encrypted IndexedDB local history.
- Envelope shape and sender/recipient checks.
- Online/direct-channel checks both before encryption and immediately before transport send; no offline queue.
- Inbound packet type, sender, recipient, expiry and envelope validation before decryption/persistence.
- Local history persistence uses the existing encrypted IndexedDB service.
- `tests/p2p-messaging-bridge.test.ts`: offline-send, mid-encryption disconnect, and invalid inbound envelope tests.
- `npm run test:p2p-bridge` script.

## Important limitations
This is an incremental foundation, not completion of the messaging replacement. `usePaksapEngine.ts` is not yet switched to this bridge. Existing Firestore message listeners and Firestore message writes remain. The existing Firebase Storage file-transfer implementation also remains. No claim is made that messages are currently delivered only over WebRTC.

The app integration still needs to:
1. Create and own `P2PDataChannelTransport` in the chat engine.
2. Route authenticated `rtc:offer`, `rtc:answer`, `rtc:ice`, and `rtc:hangup` WebSocket messages into `handleSignal`.
3. Route DataChannel packets to `P2PMessageBridge.receive` and decrypt using existing identity/signature verification routines.
4. Replace the Firestore message listener and writes with bridge load/send/receive flows.
5. Add local UI status/read-receipt semantics without cloud message writes.
6. Handle Echo Vault separately as a local-only crypto test.

## Verification
Dependencies were not installed in this environment, so TypeScript checks, automated test execution, Vite production build, Android build, iOS build, and two-device tests have NOT been run. This package must not be deployed as a production release.
