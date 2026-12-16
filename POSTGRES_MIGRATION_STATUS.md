# PAKSAP PostgreSQL / Google Identity Migration Status

This archive contains an initial backend migration stage, not a completed Firebase removal.

## Implemented in this stage
- Added `PostgresPairingStorage` for pairing records, rate-limit buckets, linked devices and linked sessions.
- Added PostgreSQL schema reference at `migrations/001_paksap_postgres_pairing.sql`.
- Changed the pairing engine's server-side identity verifier to Google ID token verification using `google-auth-library`.
- Uses the normalized Gmail address as the PAKSAP user ID.
- Does not require `email_verified` and does not send email verification messages.
- Production pairing now expects `DATABASE_URL`, `GOOGLE_CLIENT_ID`, and `PAKSAP_SESSION_SECRET`.
- Added `.env.example`.

## Not yet migrated (must be completed before deployment)
- `src/hooks/usePaksapEngine.ts` still imports Firebase Authentication and Firestore and performs many Firebase-backed profile, contacts, blocked-user, privacy, call-history and device operations.
- `src/firebase.ts` and `src/hooks/capacitor.config.ts` still configure Firebase.
- Native Google account retrieval has not yet been replaced with a non-Firebase Capacitor Google Sign-In implementation.
- Web Google Identity Services client flow and exchange/session persistence are not yet wired into the app.
- WebSocket and API clients still need a complete audit to ensure every mobile bearer token is a PAKSAP-issued session rather than a Google ID token.
- Firebase dependencies and Firebase-specific tests/configuration have not yet been removed.
- PostgreSQL user/profile/contact/settings tables and their API endpoints have not yet been implemented.
- Existing Firestore data has not been exported or imported.

## Important
Do not deploy this stage as a completed Firebase-to-PostgreSQL migration. The PostgreSQL pairing adapter and Google token verifier are foundations for the remaining application migration. Install dependencies and run the full typecheck, build, and test suite after the client and API migration is completed.
