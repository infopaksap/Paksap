# Part 06 handover

Start from this complete project ZIP. Part 06 adds the messaging bridge foundation; it intentionally does not claim that the app's main chat hook has been migrated. Continue by integrating `P2PMessageBridge` and `P2PDataChannelTransport` into `src/hooks/usePaksapEngine.ts`, then remove the old message-history Firestore path only after equivalent local loading, incoming delivery, expiry, and UI behavior are wired and tested. Do not change Firebase authentication, contacts, profiles, or QR pairing metadata as part of message-history removal.
