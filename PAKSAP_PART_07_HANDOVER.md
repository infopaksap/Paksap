> Historical handover; the P2P messaging integration and direct file-transfer implementation described here were subsequently advanced in Checkpoints 02 and 03. See `PAKSAP_CHECKPOINT_03_STATUS.md`.

# Part 07 handover

Continue from this complete Part 07 project ZIP.

The main text and voice-note chat path is now wired to WebRTC DataChannels and encrypted local IndexedDB history. Do not revert it to Firestore or WebSocket message relay.

Next, replace `src/services/paksapFileTransfer.ts` and the `sendFile` / `downloadFile` paths in `src/hooks/usePaksapEngine.ts` with direct chunked WebRTC transfer. Require an online direct channel before starting; use bounded chunks, receiver-side ordering and size checks, SHA-256 verification, transfer IDs, progress, cancellation, and interruption reporting. Do not persist attachments or transfer queues in Firebase Storage, Firestore, Railway, or another cloud service.

Then remove the remaining Firestore attachment-envelope writes and `chat:envelope` relay, review conversation metadata separately, run the full build/tests under Node >=24.12.0, and test on two physical devices. Preserve Firebase Authentication, account/profile/contact metadata, QR pairing, and existing call functionality.
