# PAKSAP release status — 16 December 2026

> Latest source increment: see `PAKSAP_CHECKPOINT_03_STATUS.md`. The attachment path now uses direct encrypted WebRTC DataChannel transfer and local IndexedDB caching; it no longer uses Firebase Storage. This is still not a production release: iOS and Windows targets are absent, full builds and two-device tests are outstanding, and deployment/signing have not been performed.

## Implemented in this source package

- `PairingEngine` uses `PairingStorage`; production selects `FirestorePairingStorage` and rejects in-memory/custom storage.
- Development/tests use `InMemoryPairingStorage` unless an adapter is injected.
- Pairing create, inspect/scan, approve, reject, poll/claim, linked-PC authentication, device listing/registration/revocation, logout, and encrypted snapshot routing use asynchronous storage calls.
- Firestore approval, single-use claim, session validation/touch, and device revocation use transactions.
- Re-linking the same PC identity revokes its earlier sessions before issuing a replacement session.
- Expired approved pairing claims are rejected and relayed key/snapshot material is scrubbed.
- Linked-PC HMAC tokens are checked against persisted session and active-device records.
- Firebase bearer tokens used by pairing/device APIs must belong to an email-verified account.
- Firebase Admin modules are dynamically imported after dotenv configuration.
- Railway proxy trust is configured for client-IP rate limiting in production.
- Pairing rejection, device registration/revocation/logout, and snapshot sync have shared-storage rate limits.
- Direct call rooms retain guest support but now cap active rooms and two participants per room, reject peer-ID takeover, and clean up a socket's previous room before joining another.
- Primary-device registration is transactional and cannot overwrite a linked PC or reactivate a revoked device identity.
- WebSocket account re-authentication removes the socket from its previous account presence record before binding the new account.
- Firestore security rules deny client access to server-only pairing/session/rate-limit collections through the global deny rule; Admin SDK access bypasses rules.
- Added `firebase.json` with the Firestore emulator on port 8085 and a GitHub Actions CI workflow on Node 24.12.0 to run type-check, production build, pairing tests, and Firestore emulator tests.

## Architecture and deployment limitations

- Live WebSocket presence, socket membership, and call-room state remain process-local. Run exactly one Railway replica. Multiple replicas will not share presence/signaling state; a shared pub/sub layer is required before horizontal scaling.
- TURN is not configured in this workspace. STUN-only connectivity can fail on restrictive NAT/firewall networks; configure TURN credentials for reliable production calls.
- The Firestore emulator, live Firebase project, and Railway deployment have not been exercised from this environment. Source integration is not deployment certification.
- The configured Firestore database ID is `ai-studio-62b30bc2-788e-4cde-83b1-6385cf14ebe8`; confirm it exists in the target Firebase project and the Railway service account has read/write access.

## Required Railway environment variables

- `NODE_ENV=production`
- `FIREBASE_PROJECT_ID=virtual-airlock-0zp2g` (or the intended project)
- `FIREBASE_SERVICE_ACCOUNT_JSON` or `FIREBASE_SERVICE_ACCOUNT_JSON_BASE64`, or `GOOGLE_APPLICATION_CREDENTIALS` pointing to a mounted credential file
- `PAKSAP_SESSION_SECRET` — stable random value, at least 32 characters
- `TURN_URLS`, `TURN_USERNAME`, and `TURN_CREDENTIAL` for TURN relay

Never commit Firebase service-account credentials or `PAKSAP_SESSION_SECRET`. Keep the session secret stable across restarts; changing it invalidates existing linked-PC tokens.

## Verification actually performed in this workspace

- TypeScript syntax transpilation: 36 `.ts`/`.tsx` files, zero syntax diagnostics.
- `node --experimental-strip-types --test tests/pairing-storage.test.ts`: passed, 7/7 tests, including primary-device identity collision and revoked-device protection.
- `node --experimental-strip-types --check` passed for the modified server and pairing-storage TypeScript modules.
- Firestore emulator integration test is included but skipped unless `FIRESTORE_EMULATOR_HOST` is configured.
- `npm ci --ignore-scripts --no-audit --no-fund`: timed out after 240 seconds. The available runtime is Node 22.16.0; `package.json` requires Node >=24.12.0.
- `npm run lint`: blocked because the incomplete dependency installation did not provide `vite/client`.
- Full HTTP/WebSocket tests, production build, Firestore emulator tests, and live Firebase/Railway smoke tests were not run.

Do not treat this package as a certified production release until the checks in `PAKSAP_RELEASE_BLOCKERS.md` pass under Node 24.12+ and against the intended Firestore database.
