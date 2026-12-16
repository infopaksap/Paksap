# PAKSAP checkpoint 01 — CI/CD and platform audit

Date: 2026-12-16

## What changed in this checkpoint

- Added explicit npm scripts for the existing P2P messaging bridge and hook integration tests.
- Expanded GitHub Actions verification to run the P2P tests in addition to pairing and Firestore tests.
- Added a Node 24.12 / Java 21 CI build for the web/server project and Android debug APK.
- Added artifact uploads for the web build and Android debug APK.
- Added tag-triggered GitHub Releases (`v*`) that publish the verified web and Android artifacts.
- No authentication, pairing, contact, call, encryption, or application runtime source files were changed in this checkpoint.

## Source audit findings — still blocking a final release

### P2P file transfers (Part 08)

- `src/services/paksapFileTransfer.ts` still imports Firebase Storage and uses `uploadBytesResumable`, `getBytes`, and `deleteObject`.
- `sendFile` in `src/hooks/usePaksapEngine.ts` still creates Firestore conversation/message documents and sends a WebSocket `chat:envelope` notification.
- The current file manifest exposes a file key inside the encrypted message payload; end-to-end peer delivery and receiver-side authorization/integrity handling need a reviewed design before replacing this path.
- There is no completed DataChannel file protocol with bounded chunk framing, backpressure, resume negotiation, cancellation, digest verification, and two-device tests.

### Cloud storage removal (Part 09)

- Firebase Storage attachment upload/download/delete code remains.
- Firestore conversation metadata remains in use for disappearing-message settings.
- A full source audit and migration plan are required before removing cloud paths; deleting code prematurely would break existing attachments and metadata behavior.

### Security and integration (Part 10)

- No real two-device WebRTC data-channel integration run is included in the supplied project evidence.
- TURN credentials and production TURN configuration are external prerequisites.
- Live Firebase/Railway authorization, revocation, offline, and call regression tests remain outstanding.

### Platform builds (Part 11)

- Android project exists; this checkpoint adds a CI attempt to build a debug APK, but no CI run has occurred from this archive and no APK is claimed as built.
- No `ios/` project exists in this archive; iOS project generation, Apple signing/provisioning, and TestFlight/App Store validation remain outstanding.
- No Windows desktop project or Electron/Tauri wrapper exists in this archive; Windows packaging and signing remain outstanding.

### Deployment (Part 13)

- No production deployment was performed.
- Railway/Firebase credentials, stable session secret, TURN credentials, production domain, DNS, and HTTPS validation must be configured in the deployment environment.
- Do not commit credentials or signing keys to this repository.

## Environment and verification limits

- Local runtime: Node v22.16.0; package requires Node >=24.12.0.
- `node_modules` is absent in this workspace, so npm type-check, app build, dependency-based tests, Capacitor sync, and Gradle APK build were not run here.
- GitHub Actions must be pushed to the repository and its run reviewed. A workflow file in a ZIP does not mean CI has passed.

## Release status

**NOT PRODUCTION READY.** This is a source checkpoint with CI/CD improvements and a platform/release audit, not the final PAKSAP release. It preserves the supplied Part 07 application source and does not claim that unfinished P2P file transfer, iOS, Windows, or production deployment work is complete.
