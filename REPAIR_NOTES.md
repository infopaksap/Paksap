# PAKSAP repair notes

## Changes made

1. Firestore rules deployment now targets the named database used by the app (`ai-studio-62b30bc2-788e-4cde-83b1-6385cf14ebe8`).
2. Conversation reads now allow a signed-in user to check whether a deterministic conversation document is absent before creating it. Existing conversation documents remain readable only by participants.
3. Message-list access is based on conversation membership. This permits the app's ordered, unfiltered conversation query while keeping non-members denied.
4. Text sending now refreshes Firebase authentication, checks email verification, returns an explicit success/failure result, preserves the draft on failure, and treats WebSocket delivery as best-effort after the Firestore write.
5. Voice-note recording and playback were added. Audio is encrypted with the existing per-message ECDH/AES-GCM envelope; the client records up to 20 seconds and rejects blobs larger than 250 KB.
6. Normal WebSocket registrations now require a verified Firebase ID token instead of trusting a client-supplied UID. Existing linked-PC session tokens continue through their separate HMAC validation.
7. The signaling server can include TURN configuration from server-only environment variables.

## Required deployment steps

From the project root on the machine with the Firebase CLI authenticated:

```powershell
firebase deploy --only firestore:rules --project virtual-airlock-0zp2g
```

Configure `TURN_URLS`, `TURN_USERNAME`, and `TURN_CREDENTIAL` on the signaling server using credentials from a TURN provider. Do not put TURN credentials in client-side code.

Then, on Windows with Node.js 24.12 or newer:

```powershell
npm ci
npm run lint
npm run build
npm run test:pairing
```

## Important remaining limitation

QR pairing is **not yet production-ready**. `PairingEngine` still uses in-memory Maps and deliberately blocks production startup until a persistent transactional pairing store is implemented. That guard has intentionally not been removed: deleting it would make device sessions and revocations disappear on restart and could break security. Do not deploy QR pairing as fixed yet.

## Verification status

- TypeScript `tsc --noEmit`: passed in the review environment after the core code changes.
- Vite production build and pairing tests: not completed in this Linux review environment because the uploaded `node_modules` contains Windows-only native binaries. Reinstall dependencies on Windows with `npm ci` before running them.
- Firebase rules have been edited locally but have not been deployed to the live Firebase project from this environment.
- Cross-network calls still require valid TURN credentials from a provider; STUN-only connectivity is not reliable on all mobile networks.


## Follow-up review change (2026-12-16)

- `src/server/firestore.ts` now reads the same Railway service-account environment variables as the pairing engine (`FIREBASE_SERVICE_ACCOUNT_JSON` or `FIREBASE_SERVICE_ACCOUNT_JSON_BASE64`) instead of always relying on Application Default Credentials. This prevents Firestore Admin from silently using a different credential source than Firebase Admin Auth in Railway.
- `.env.example` now documents `FIREBASE_PROJECT_ID` and clarifies that the Admin credential is shared by Auth and Firestore.
- This is a credential-initialization correction only. It does **not** implement the missing Firestore pairing adapter, does not refactor the in-memory engine, and does not enable production QR routes.
- Automated TypeScript/build tests were not run in this review environment because the uploaded archive does not contain `node_modules` and this environment cannot rely on the user's local Windows install.
