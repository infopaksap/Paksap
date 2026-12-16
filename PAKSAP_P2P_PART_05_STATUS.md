# PAKSAP P2P Part 05 — WebRTC DataChannel transport foundation

## Changes
- Added `src/services/p2pDataChannel.ts`.
- Creates peer-to-peer WebRTC data channels and performs offer/answer/ICE exchange through an injected signalling callback.
- Sends bounded JSON payloads only while the recipient's data channel is open.
- Rejects sending while disconnected; it does not queue messages.
- Handles pending ICE candidates, peer teardown, and malformed incoming JSON.
- Does not persist message content and does not access Firestore or Firebase Storage.

## Important integration boundary
This is a transport module only. `usePaksapEngine.ts` has NOT yet been migrated to use it. The existing Firestore message listeners/writes and Firebase Storage file-transfer functions remain active in the application. Existing signalling callbacks must be wired to the authenticated WebSocket lifecycle, and session ownership/replay handling plus two-device tests remain necessary.

## Verification
- Source inspection confirms the module is self-contained and uses browser WebRTC APIs.
- Full application typecheck/build and runtime tests have not been run because the environment has Node 22.16.0 while `package.json` requires Node >=24.12.0, and dependencies are not installed.

## Release status: NOT DEPLOYABLE
