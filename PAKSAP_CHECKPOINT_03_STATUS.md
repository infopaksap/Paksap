# PAKSAP Checkpoint 03 — direct P2P file transfer increment

Date: 2026-12-16
Status: **INCREMENTAL — NOT A FINAL OR PRODUCTION RELEASE**

## Source selection

The newly uploaded `PAKSAP_P2P_SOURCE.zip` is an earlier snapshot than Checkpoint 02. It does not contain the WebRTC messaging transport or encrypted local history already present in Checkpoint 02. Checkpoint 02 was therefore retained as the base so the existing P2P messaging work was not regressed. The new archive was used as a comparison source; its Supabase proxy-storage approach was not adopted because it would still place attachment ciphertext in cloud storage rather than transfer it directly peer-to-peer.

## Implemented in this increment

- Replaced the Firebase Storage attachment implementation with a direct WebRTC DataChannel file protocol. The file service has no Firebase Storage, Supabase Storage, fetch, or server relay dependency.
- File descriptors are encrypted and signed with the existing PAKSAP end-to-end message envelope.
- File contents are divided into 128 KiB chunks and encrypted independently with AES-256-GCM.
- A SHA-256 hash is calculated for each plaintext chunk before sending. The authenticated manifest carries the hashes; the receiver verifies each hash after AES-GCM decryption.
- Sender-side encrypted chunks are cached in IndexedDB before the descriptor is sent, so the sender has a complete local resume source once a peer sees the descriptor.
- Receiver-side chunks are stored as ciphertext in IndexedDB. Incoming chunks are accepted only after a matching, signature-verified file descriptor from that peer is present in local encrypted history.
- Added bounded DataChannel frame fragmentation/reassembly for large manifests and file packets, per-chunk acknowledgements, up to three resend attempts, and DataChannel `bufferedAmount` backpressure.
- Added a **Resume sending** action. It resends all cached chunks; already received chunks are idempotently overwritten and acknowledged again.
- Chat clearing also clears that conversation's local encrypted file chunks; expired attachment ciphertext is removed the next time that conversation is loaded (not immediately while it remains open).
- Removed the Firebase `storageBucket` client config entry and replaced `storage.rules` with a valid deny-all deprecated policy.
- Added dedicated P2P file-transfer tests and wired them into the package scripts and GitHub Actions workflow.

## Protocol limits and behavior

- Maximum transfer size is 6,000 chunks, approximately 750 MiB, to keep the authenticated manifest within the DataChannel message-size limit.
- Both peers must be online and directly connected. There is no offline file queue or cloud fallback.
- A receiver can download only after all chunks arrive. Missing chunks produce an explicit incomplete-transfer error.
- Resuming re-sends the full cached encrypted file, not only missing chunks. The receiver overwrites matching chunk keys and acknowledges them again.
- Device/browser IndexedDB quota and network stability remain constraints. Expiry cleanup is deferred until the conversation is next loaded; it is not an immediate timer-driven purge.
- Legacy attachments previously stored in Firebase Storage are not migrated by this increment and may no longer be downloadable through the new local-only transfer service.

## Verification performed

- Dedicated file-transfer test suite: 7/7 passed using Node's built-in TypeScript stripping. Includes static protocol checks and an AES-GCM/SHA-256 crypto round-trip plus source-file-tamper rejection.
- P2P hook integration tests: 4/4 passed.
- Pairing storage tests: 7/7 passed.
- Combined selected test run: 18/18 passed.
- TypeScript/TSX syntax transpilation: 41 source/test files parsed, zero syntax diagnostics.
- Static release-readiness audit: correctly reports three remaining blockers (missing iOS project, missing Windows desktop project, missing `@capacitor/ios`).
- Source scan: no Firebase Storage upload/download/delete API references remain in application TypeScript source.

## Not verified / remaining blockers

1. Full semantic TypeScript check, `npm ci`, production web/server build, full test suite, and Android build were not run. The available Node is v22.16.0; this project requires Node >=24.12.0. `node_modules` is absent and dependency installation is unavailable in this workspace.
2. No two-device WebRTC file-transfer test has been run. The protocol still needs testing on independent networks, including restrictive NAT/firewall conditions and native Android.
3. No iOS project exists and `@capacitor/ios` is not declared. An iOS target and macOS build/signing validation remain.
4. No Windows desktop wrapper/project exists. Windows packaging and signing remain.
5. TURN credentials are not configured/verified in this workspace. Direct connectivity is not guaranteed on every network without TURN.
6. Live Firebase/Railway smoke tests, production deployment, domain configuration, and production secrets are not available from this workspace.
7. Voice/video calls, QR pairing, authentication, contacts, and linked-device flows have not received a complete regression pass after these changes.

Do not publish this archive as a production release. Existing authentication, pairing, contacts, calling, and P2P text/voice messaging source was preserved, but a successful local syntax pass and selected unit tests do not certify the complete application.
