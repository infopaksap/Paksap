# PAKSAP checkpoint 02 — historical release gate and source re-audit

> This is a historical checkpoint report. Its file-transfer blockers were superseded by Checkpoint 03; see `PAKSAP_CHECKPOINT_03_STATUS.md` for the current source state.

Date: 2026-12-16

## Work completed in this checkpoint

- Re-opened and inspected the Checkpoint 01 project archive rather than relying on the earlier status summary.
- Added `npm run release:readiness`, a dependency-free static audit that checks for the missing iOS and Windows projects, missing Capacitor iOS dependency, Firebase Storage attachment code, Firestore/WebSocket attachment envelope path, and absence of dedicated P2P file-transfer tests.
- Added a GitHub Actions release gate: tag-triggered GitHub Releases now require repository variable `PAKSAP_RELEASE_APPROVED=true`. This prevents the existing web build and Android **debug** APK from being automatically presented as a production release before release criteria are met.
- Re-ran the available pairing-storage tests: 7/7 passed under Node 22.16.0 using Node's experimental TypeScript stripping.

## Remaining blockers confirmed by source inspection

- `src/services/paksapFileTransfer.ts` still uses Firebase Storage upload/download/delete APIs.
- `sendFile` still writes conversation/message records to Firestore and sends a WebSocket `chat:envelope` notification. It is not direct P2P file transfer.
- No dedicated P2P file-transfer protocol/test exists for chunk acknowledgements, bounded buffering/backpressure, interruption recovery, and SHA-256 verification.
- No `ios/` project or `@capacitor/ios` dependency exists.
- No Windows/Electron/Tauri desktop project exists.
- Android source exists, but no signed production APK/AAB was built or tested in this environment.
- No two-device integration test, live Firebase/Railway smoke test, TURN validation, or production deployment was performed.

## Environment limitations

- Local Node is v22.16.0; project requires Node >=24.12.0.
- `node_modules` is absent.
- External DNS/network access is unavailable in this execution environment, so Node/npm dependencies cannot be installed here.
- No GitHub repository connection, Railway deployment access, Firebase Admin credentials, Apple Developer signing assets, or Windows signing assets are available in this workspace.

## Release status

**NOT COMPLETE — NOT PRODUCTION READY.** This checkpoint adds an explicit release safety gate and a repeatable static readiness audit. It does not claim completion of P2P file transfer, cloud-storage removal, iOS/Windows applications, signed releases, or deployment. Existing authentication, pairing, contacts, calls, and messaging runtime source was left unchanged.

## Next implementation work

1. Implement and test a DataChannel file protocol with encrypted bounded chunks, acknowledgements, resumable offsets, cancellation, and end-to-end SHA-256 verification; then remove the Firebase Storage path only after compatibility/migration behavior is covered.
2. Add two-device WebRTC integration tests and run offline/reconnect, authorization, encryption, and call regression tests.
3. Generate and validate the iOS Capacitor target on macOS; create the Windows desktop wrapper and package it on Windows.
4. Run full Node 24.12+ CI, signed platform builds, TURN-backed network tests, and production deployment/smoke tests using externally supplied accounts and secrets.
