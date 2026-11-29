# NOVA group device encryption

Status: implemented in the `feature/group-device-e2ee` branch for web and Expo clients plus server. Native physical-device tests are not complete.

## Protocol

- Group key epochs are distributed to every active device belonging to every current group member.
- The admin client generates a fresh 256-bit group key and seals it independently to each active device's `message_public_key`.
- The server verifies exact active-device coverage, rejects missing device keys, and stores opaque envelopes in `group_device_key_envelopes`.
- Group messages are encrypted locally with the group epoch key using libsodium secretbox, then the payload is sealed separately to every active device.
- Group media files are encrypted locally with XChaCha20-Poly1305; the media key, nonce and attachment ID are carried inside the encrypted group payload. Attachment links are committed atomically with the group message.
- The server stores each envelope in `group_device_message_envelopes` and sends WebSocket packets to the exact device socket.
- History returns only the envelope for the authenticated device.
- Group read receipts remain user-level: when one of a user's devices reads the group, the user's device receipt rows are marked read.

## Migration and compatibility

- Existing groups start in legacy mode. When an admin first opens a group in the updated web or Expo client, the client creates the first device-key epoch.
- Existing legacy group messages and group-key envelopes remain readable through compatibility branches in the new device endpoints.
- Messages created after device-mode migration are available only to devices that were active and received an envelope at send time. A later-added device does not gain historical device-envelope access automatically.
- Once device encryption is enabled for a group, the old group-key and group-message APIs return HTTP 426 to prevent downgrade.
- Adding a new active device makes the current group key incomplete. The API marks rotation required and blocks new group messages until an admin distributes a fresh epoch to all active devices.
- Removing a member continues to require a key rotation. A removed member cannot fetch group history because membership is checked on every read.
- Revoking a device deletes that device's group key and message envelopes.

## API

- `POST /api/groups/:id/device-keys`: admin distributes the next epoch to every active device.
- `GET /api/groups/:id/device-keys/current`: returns the current device's key envelope and whether rotation is required.
- `GET /api/groups/:id/device-keys/:epoch`: returns the current device's envelope, or a legacy user envelope for pre-migration epochs.
- `POST /api/groups/:id/device-messages`: inserts a group message with exactly one envelope for every active device and optional `attachmentIds[]`.
- `GET /api/groups/:id/device-messages`: returns current-device envelopes plus compatible legacy history.

## Remaining limits

- This is sealed-box group key distribution, not Signal Sender Keys or a Double Ratchet group protocol.
- Web and Expo group media use the device-encrypted group message path and the opaque encrypted attachment store.
- Expo native group UI and crypto are implemented, but still require physical iOS/Android verification.
- A compromised web origin can still invoke browser-held keys; a compromised native device can access keys available to that device.
- Device key verification, identity transparency, forward secrecy and post-compromise security are not provided.
- Physical multi-device tests and independent cryptographic review are required before production rollout.
