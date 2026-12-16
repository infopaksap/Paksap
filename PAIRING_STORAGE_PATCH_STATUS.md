# Pairing storage integration status — 16 December 2026

- Firestore adapter is connected to `PairingEngine` for production.
- In-memory adapter is used only for development/tests; production rejects it.
- HTTP pairing/device handlers and linked-PC WebSocket checks await storage operations.
- Firestore approval, one-time claim, session validation/touch, and device revocation are transactional.
- Re-linking a device revokes its previous sessions; expired approved claims scrub relay secrets.
- Firebase bearer auth used by pairing/device APIs requires email verification.
- Shared-storage rate limits cover pairing rejection and device management/snapshot routes.
- Railway proxy trust is configured for originating client-IP rate limiting.
- Direct guest call rooms are capped at 1,000 active rooms and two participants per room, with peer-ID takeover protection.
- Six in-memory storage tests pass. A Firestore emulator integration test is included but has not run here.
- Full type-check/build/end-to-end tests and Railway/Firebase deployment remain unverified due incomplete dependencies, Node version mismatch, and lack of emulator/production credentials.
- WebSocket presence and call-room state remain process-local; use one Railway replica until shared pub/sub is implemented.

See `PAKSAP_RELEASE_BLOCKERS.md` for exact checks and deployment requirements.
