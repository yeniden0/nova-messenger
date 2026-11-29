# NOVA device-specific cryptographic identity

Status: implemented on `feature/media-e2ee-foundation`; production rollout is not approved.
Last reviewed: 2026-11-30.

## Implemented architecture

- `users.public_key` remains the legacy account-level identity key.
- `devices.device_public_key` remains pairing-handshake material and is not reused as the message key.
- Each active installation registers a separate `devices.message_public_key` using `PUT /api/devices/me/message-key`.
- Device public keys are listed through `GET /api/users/:username/devices`; revoked and unpaired devices are excluded.
- Web private device keys are stored in IndexedDB using the web client's local wrapping mechanism. Expo private device keys and the stable device ID are stored using SecureStore.
- Direct messages use libsodium sealed-box ciphertext envelopes for every active sender device and every active recipient device.
- The server checks the exact active-device coverage, stores each envelope separately in `message_device_envelopes`, and fans out WebSocket packets by device.
- Conversation history and pending delivery return only the envelope for the authenticated device. Legacy account-key ciphertext remains readable for old messages.
- Account recovery creates a new device-bound session. Web and Expo clients use the shared Argon2id + secretbox password-vault v2 format; web retains read compatibility for PBKDF2 v1.

## Important API behavior

1. `PUT /api/devices/me/message-key` registers the authenticated device's public message key. A different key is not silently substituted for an existing key.
2. `GET /api/users/:username/devices` returns active device IDs and public message keys.
3. `POST /api/messages/device-envelopes` accepts:
   - `to`
   - `recipientEnvelopes[]` with `deviceId` and opaque `ciphertext`
   - `senderEnvelopes[]` with `deviceId` and opaque `ciphertext`
   - optional `attachmentIds[]`
4. The server validates complete active-device coverage and inserts message metadata, envelopes and attachment links in one transaction.
5. WebSocket and pending-delivery payloads contain only the current device's envelope. Delivery acknowledgment is still message-level after the recipient's device delivery policy is satisfied.

## Compatibility and recovery

- Old messages remain encrypted with the legacy account key and are decrypted through the compatibility path.
- A new device cannot decrypt messages sent before that device was enrolled unless a separately designed encrypted history-transfer/backup mechanism is implemented.
- The existing pairing flow still transfers the legacy account private key. Device message keys are independent, but full account-key isolation across devices is not yet achieved.
- Revoking a device prevents future server delivery to it. It cannot guarantee deletion of plaintext or keys already copied into that device's local storage.

## Cryptographic boundary

This is a device-specific sealed-box envelope architecture using libsodium `crypto_box_seal`. It is not Signal Protocol and does not implement Double Ratchet, forward secrecy, post-compromise security, identity transparency or automatic safety-number verification. A compromised web origin can still invoke browser-held key material; SecureStore does not make a compromised native device invulnerable.

## Remaining rollout blockers

- Group messages and group key envelopes remain account/user-level; group device coverage is not implemented.
- Native app builds and real iOS/Android device tests remain outstanding.
- Physical multi-device tests must cover device enrollment, offline delivery, duplicate/replayed packets, revoked devices, late-added devices and recovery.
- The legacy `/api/messages` direct-message route now returns HTTP 426 when either participant has an active enrolled device key. Compatibility remains only for accounts that have not enrolled a device message key; legacy group routes still need their own migration policy.
- An independent cryptographic/security review is required before any production-grade E2EE claim.
