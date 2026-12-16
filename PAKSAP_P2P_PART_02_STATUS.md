# PAKSAP P2P Part 02 — ephemeral signalling groundwork

This package includes Part 01 and adds server-side WebRTC signalling relay handlers in `server.ts`.

## Added
- `rtc:offer`, `rtc:answer`, `rtc:ice`, and `rtc:hangup` are relayed only to currently online authenticated WebSocket sessions.
- No offline queue, database write, or persistent signalling record is created.
- Invalid session IDs, oversized SDP, and oversized ICE candidate payloads are rejected.
- Existing blocking checks apply before RTC signalling is relayed.
- Sender receives `rtc:unavailable` when the target is offline.

## Still NOT a final deployable P2P release
The client does not yet create/manage a `RTCPeerConnection` from these events, exchange/verify the session key, send/receive messages over the DataChannel, or handle file chunks end-to-end. Existing Firestore message history and Firebase Storage file transfer remain active. This code has not passed the required Node 24.12+ dependency install, typecheck, build, emulator, or two-device tests.

Do not deploy this package as the requested final application.
