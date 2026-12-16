# PAKSAP P2P Part 04 — local-history key safety repair

Based on the uploaded Part 03 archive.

## Changes in this part
- Fixed IndexedDB key creation so WebCrypto is not awaited inside an active IndexedDB transaction.
- Uses atomic `add()` rather than `put()` for the device history key. Concurrent tabs cannot silently replace the key and strand previously encrypted messages.
- Added transaction completion handling and a WebCrypto availability check.

## Verification
- Isolated TypeScript check passed: `tsc --noEmit --target ES2022 --lib ES2022,DOM --strict src/services/localEncryptedHistory.ts`.
- ZIP integrity check passed.
- Full TypeScript typecheck, browser IndexedDB tests, production build, and two-device tests have NOT been run. This environment has Node 22.16.0, while the project requires Node 24.12.0 or newer, and the dependency tree is not installed.

## Release status: NOT DEPLOYABLE
This repair does not integrate the local history module into the chat lifecycle. The existing `usePaksapEngine.ts` still reads and writes `conversations/{id}/messages` in Firestore. `sendFile()` still calls Firebase Storage upload/delete helpers. The app still lacks a client-managed WebRTC DataChannel messaging/file-transfer lifecycle. Do not deploy this archive as the requested final release.
