# PAKSAP P2P Part 03 — encrypted local-history storage primitive

This package is based on the uploaded Part 02 archive.

## Added in Part 03
- `src/services/localEncryptedHistory.ts`: IndexedDB-backed local message-history primitive.
- AES-256-GCM encryption with a non-extractable CryptoKey stored in the same browser profile.
- Per-record random 96-bit IVs and authenticated metadata (message ID, conversation ID, timestamp).
- Read, save, delete, and clear operations.
- No network, Firebase, Firestore, or cloud-storage calls in this module.

## Important security and integration limits
- This is a storage primitive, NOT an integrated chat-history replacement.
- The existing app's Firestore listeners and Firestore message writes are still present.
- The existing Firebase Storage file-upload path is still present.
- Part 02's server RTC signalling exists, but the app does not yet establish peer DataChannels for chat/file payloads.
- A non-extractable key in browser IndexedDB protects stored ciphertext from casual inspection, but it is not protection against malware or a compromised logged-in browser profile. Browser profile reset/loss can make local history unrecoverable.
- This code has not been typechecked or run in a browser test harness.

## Release status
NOT DEPLOYABLE. Do not deploy as the requested final PAKSAP build.

Required next steps:
1. Integrate this module into the app's message load/send/delete lifecycle.
2. Remove Firestore conversation/message reads and writes while retaining only explicitly required account/device-pairing metadata.
3. Implement authenticated peer-to-peer DataChannel negotiation and online-only delivery.
4. Replace Firebase Storage file transfer with encrypted chunked DataChannel transfer, size limits, integrity checks, cancellation, and progress.
5. Run Node 24.12+ dependency install, typecheck, production build, emulator tests, and two-device tests.
