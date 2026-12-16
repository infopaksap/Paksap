# PAKSAP release verification — 16 December 2026

> Checkpoint 03 supersedes the earlier Firebase Storage attachment notes: direct P2P file chunks, acknowledgements, backpressure, local resume cache, and per-chunk SHA-256 verification are now implemented in source. See `PAKSAP_CHECKPOINT_03_STATUS.md` for the exact implementation and verification scope. iOS, Windows, full builds, two-device testing, TURN, and deployment remain blockers.

## Current source state

The Firestore pairing integration is connected in source code:

- Production `PairingEngine` uses `FirestorePairingStorage`; production startup rejects missing session secrets, missing Firebase Admin credential configuration, and non-Firestore storage.
- Development/tests use `InMemoryPairingStorage` unless an adapter is injected.
- Pairing create, inspect, approve, reject, and claim/poll use the storage interface.
- Approval and one-time claim use Firestore transactions.
- Re-linking a PC identity revokes earlier sessions for that device.
- Expired approved claims are rejected and relayed key/snapshot fields are scrubbed.
- Linked-PC HMAC token validation checks persisted session and active-device records.
- Device registration/listing/revocation, logout, linked-session checks, and snapshot routing use persistent device/session state.
- WebSocket linked-PC authentication and pairing subscription await storage validation. Linked-PC messages trigger periodic persisted-session revalidation.
- Firebase bearer auth used by pairing/device APIs requires email verification.
- Production has no fallback to in-memory pairing storage; storage failures return 503.
- Production Express trusts the Railway proxy for client-IP rate limiting; additional device and pairing routes have shared-storage limits.
- Guest direct-call rooms are capped and enforce two participants per room.

## Remaining release blockers

1. Full dependency installation, semantic TypeScript type-check, production build, and HTTP/WebSocket integration tests have not completed locally. A GitHub Actions workflow now runs these checks on Node 24.12.0; its result must be reviewed after pushing this package.
2. Available runtime is Node 22.16.0; project requires Node 24.12.0 or newer.
3. Firestore emulator integration test has been added but was skipped because no `FIRESTORE_EMULATOR_HOST` was configured.
4. Live Firebase/Railway deployment and smoke tests have not been run. Confirm the named Firestore database exists and Railway service-account read/write permissions are correct.
5. WebSocket presence, active socket lists, and call-room state remain process-local. Keep Railway at one replica; multi-replica support requires shared pub/sub.
6. TURN is not configured in this workspace. STUN-only connectivity is not reliable for every NAT/firewall; configure TURN for production calls.

## Verification actually performed

- TypeScript syntax transpilation: passed for 36 `.ts`/`.tsx` files, zero syntax diagnostics.
- `node --experimental-strip-types --test tests/pairing-storage.test.ts`: passed (7/7 tests), including primary-device identity collision and revoked-device protection.
- Modified server/pairing TypeScript modules passed Node syntax checks.
- Firestore emulator test: added; skipped without `FIRESTORE_EMULATOR_HOST`.
- `npm ci --ignore-scripts --no-audit --no-fund`: timed out after 240 seconds; dependency tree incomplete.
- `npm run lint`: blocked because `vite/client` and the complete dependency tree were not installed.
- `npm run test:pairing`, `npm run test:firestore`, and production build: not run because the required dependency tree was unavailable.
- Live Firebase/Railway smoke test: not run.

## Railway environment variables

- `NODE_ENV=production`
- `FIREBASE_PROJECT_ID=virtual-airlock-0zp2g` (or the intended project ID)
- `FIREBASE_SERVICE_ACCOUNT_JSON` or `FIREBASE_SERVICE_ACCOUNT_JSON_BASE64` (or `GOOGLE_APPLICATION_CREDENTIALS` pointing to a mounted credential file)
- `PAKSAP_SESSION_SECRET` — stable random value, at least 32 characters
- `TURN_URLS`, `TURN_USERNAME`, and `TURN_CREDENTIAL` for TURN relay

Configured Firestore database ID: `ai-studio-62b30bc2-788e-4cde-83b1-6385cf14ebe8`.

Never commit Firebase service-account credentials or `PAKSAP_SESSION_SECRET`. Keep the session secret stable across restarts.

## Required release commands

Run on Node 24.12+ in a clean checkout:

```powershell
node --version
npm ci
npm run lint
npm run build
npm run test:pairing
$env:FIREBASE_PROJECT_ID = "demo-paksap"
npx firebase emulators:exec --only firestore --project demo-paksap "npm run test:firestore"
```

Then deploy to Railway with exactly one replica, configured Firebase Admin credentials, stable session secret, and TURN credentials. Verify `/api/health`, QR pairing from a fresh verified mobile account to a PC, duplicate claim rejection, device revocation, logout, and audio/video calls across two independent networks before declaring production ready.


## Latest implementation blockers — Checkpoint 03

- Main text, voice-note, and file messaging use WebRTC DataChannels and encrypted local IndexedDB history. File chunks are AES-GCM encrypted, SHA-256 verified, acknowledged, backpressured, and resumable from the sender's local encrypted cache.
- Application source no longer uses Firebase Storage for attachment bytes. File descriptors and chunks are not written to Firestore or relayed through the WebSocket server. Legacy Firebase Storage attachments are not migrated.
- Selected checks passed: 18/18 across P2P file protocol, P2P hook integration, and pairing storage tests. TypeScript/TSX syntax transpilation passed for 41 files with zero syntax diagnostics.
- Full dependency install, semantic type-check, production build, complete test suite, and Android build remain unverified because this workspace has Node 22.16.0 (project requires >=24.12.0), no `node_modules`, and no available dependency network.
- No physical two-device P2P file-transfer, calling, or QR-pairing regression tests have been completed. TURN is not configured/verified here.
- No iOS native project or `@capacitor/ios` dependency exists. No Windows desktop wrapper/project exists.
- No signed production builds, GitHub release run, Railway/Firebase smoke test, custom-domain deployment, or production secrets have been configured.

Checkpoint 03 remains incremental and must not be deployed or represented as a finished production release. See `PAKSAP_CHECKPOINT_03_STATUS.md` for the exact scope and limits.
