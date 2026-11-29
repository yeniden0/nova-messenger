# NOVA device-specific cryptographic identity migration

Status: design proposal; not implemented by this document.
Branch: `feature/whatsapp-parity`
Date: 2026-11-29

## 1. Current state and verified constraints

- `users.public_key` is the account-level public key returned by `GET /api/users/:username`.
- A session is bound to a row in `devices`; device revocation invalidates its sessions.
- `devices.device_public_key` currently belongs to the one-time pairing handshake. Its private counterpart is temporarily held by the pairing client and is not the established message-encryption identity. It MUST NOT be repurposed as a messaging key without a separate migration.
- The pairing approval envelope transfers the account private key to the new device. Consequently, paired devices currently share the account private key.
- Direct messages currently use one `ciphertext` and optional `sender_ciphertext` per user-to-user message. Pending delivery, history, read receipts and WebSocket events all assume one recipient user.
- Existing clients and stored messages must continue to work during migration. No existing key material may be overwritten or silently discarded.

## 2. Target security model

Each installation has a distinct long-term device encryption key pair:
- private key: generated on device, stored in platform-protected storage (Expo SecureStore on mobile; IndexedDB/Web Crypto wrapping on web);
- public key: registered against the authenticated device row;
- key version and creation/revocation timestamps: server metadata only.

A message is encrypted separately for each active recipient device and for the sender's own active devices. The server stores opaque per-device ciphertext envelopes. The server must never receive private keys or plaintext message content.

This is a device-key distribution model, not Signal Protocol. It does not by itself provide Double Ratchet, forward secrecy, post-compromise security, identity transparency, or protection against a compromised client.

## 3. Additive database migration

Add nullable columns to `devices`:
- `message_public_key TEXT`
- `message_key_version INTEGER NOT NULL DEFAULT 1`
- `message_key_created_at TIMESTAMPTZ`

Add an index for active device lookup by user. Do not alter or reinterpret `devices.device_public_key` (pairing handshake key) or `users.public_key` (legacy account key).

Add a new `message_device_envelopes` table:
- `message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE`
- `device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE`
- `recipient_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
- `ciphertext TEXT NOT NULL`
- `created_at TIMESTAMPTZ NOT NULL DEFAULT now()`
- primary key `(message_id, device_id)`

The existing `messages.ciphertext` and `sender_ciphertext` remain as legacy fallback during the compatibility period. Do not backfill old messages with fabricated per-device envelopes: the server cannot derive them.

## 4. API contract (proposed)

1. `PUT /api/devices/me/message-key`
   - Authenticated device only.
   - Accepts a validated public key and supported key version.
   - Writes only to the current session's device row.
   - Re-registration with a different key requires explicit rotation semantics; it must not silently replace an existing key.

2. `GET /api/users/:username/devices`
   - Returns only active, paired devices and their message public keys, device IDs and key versions.
   - Does not expose pairing tokens, session data, or revoked devices.
   - Clients must handle a device with no registered key as a legacy device.

3. New message submission shape:
   - `to`, `envelopes[]` where each entry contains `deviceId` and opaque `ciphertext`.
   - Server validates that the submitted device IDs are currently active and belong to the intended recipient, and that the sender has included a self-envelope for every active sender device except the sending device only if the client explicitly opts out with a documented reason. Default policy: include all sender devices.
   - Insert message metadata and all envelopes in one database transaction.
   - WebSocket fanout is per device, not merely per user.

4. History and pending delivery:
   - A device receives only the envelope addressed to its device ID.
   - Legacy message rows continue to be returned through the current legacy API during the migration window.
   - Read/delivery receipts remain message-level initially; per-device receipt semantics are a separate product decision.

## 5. Client migration sequence

Phase A — device key enrollment:
- On a new installation, generate a dedicated libsodium `crypto_box_keypair`.
- Persist the private key before registering the public key.
- Register public key against the authenticated device.
- Do not delete the account private key or alter legacy message decryption.

Phase B — compatibility send:
- Fetch recipient active-device public keys.
- If all recipient devices have registered message keys, create a sealed-box envelope for each.
- Also create sender self-envelopes for all active sender devices.
- During the mixed-client period, keep the legacy ciphertext field only when a documented legacy client is active; avoid silently treating a device as covered when its key is absent.
- The server must reject incomplete envelope sets for the new protocol rather than accepting partial delivery.

Phase C — device-specific receive:
- Fetch only the envelope for the current device.
- Decrypt using the local device private key.
- Continue to read legacy account-key messages until the legacy cutoff is explicitly announced.

Phase D — retirement:
- Only after all active clients have enrolled and a tested recovery/export path exists, consider retiring account-key message encryption.
- Keep old message decryption available; do not attempt server-side re-encryption.

## 6. Pairing and recovery implications

The current pairing flow transfers the account private key. The target flow should instead:
- provision a new device's own message key pair locally;
- have the existing device approve the new device's public key and bind it to the account/device registry;
- avoid exporting the existing device's private key to the new device;
- use a separate, user-controlled recovery mechanism for restoring a device key when a device is lost.

A device-specific design cannot promise that an old device's historical messages automatically appear on a newly paired device unless the sender created envelopes for that device at send time or a separately designed encrypted backup exists. This is an intentional security/availability trade-off.

## 7. Required tests before rollout

- A device can register only its own public key; one user cannot overwrite another device's key.
- A revoked device cannot register, list, or receive new envelopes.
- Unknown, revoked, foreign-user, duplicate and missing envelope device IDs are rejected.
- Message row and all envelopes commit atomically; any invalid envelope rolls back the entire operation.
- Sender self-envelopes allow the sender's other active devices to read sent messages.
- A device cannot fetch another device's envelope by changing an ID.
- Legacy messages remain readable by legacy clients and are not falsely represented as device-encrypted.
- Pairing a new device does not copy an existing device private key.
- Key replacement/rotation has explicit authorization and cannot silently orphan history.
- Two real physical devices on web and mobile complete send, receive, offline delivery, revocation and recovery tests.

## 8. Rollout guardrails

- Additive schema only; no destructive migration.
- Feature flag the new protocol; do not switch all clients at once.
- Keep the current legacy path until measured enrollment coverage and recovery readiness meet an explicit release threshold.
- Do not apply migrations to production or deploy this design without explicit approval.
- Do not claim Signal-equivalent security or hardware-backed storage based solely on these changes.

## 9. Implemented first increment (server registry only)

The feature branch now contains the additive Phase A server foundation:
- `devices.message_public_key`, `message_key_version`, and `message_key_created_at` are added with additive `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` statements.
- `PUT /api/devices/me/message-key` registers a 32-byte URL-safe Base64 public key for the authenticated device only.
- Registration is idempotent for the same key. A different key on an already-enrolled device is rejected with HTTP 409; there is no silent replacement/rotation path.
- `GET /api/users/:username/devices` publishes active, non-pending device IDs and message public keys. Revoked devices and uncompleted pairing requests are excluded.
- Integration assertions cover successful enrollment, idempotency, overwrite rejection, malformed key rejection, lookup by another authenticated user, and removal from published keys after revocation.

Not implemented yet:
- Native mobile (Expo) generation/storage of a dedicated message key.
- Device-specific ciphertext envelopes for direct messages.
- Per-device pending delivery/history/WebSocket routing.
- Migration of the existing pairing flow to approve a public key without transferring the legacy account private key.

Until those pieces land and are tested together, this endpoint is a registry foundation only. It does not change the existing message encryption path and must not be described as device-specific end-to-end encryption.


### Web client enrollment increment

The browser client now generates a separate libsodium `crypto_box` key pair after session entry, stores the private key encrypted in IndexedDB using the existing non-extractable Web Crypto wrapping key, stores the public key locally, and registers it through `PUT /api/devices/me/message-key`. The private key is not sent to the server. If local public/private key state is incomplete, the client fails closed for enrollment rather than silently generating a replacement key. This remains browser-only; the Expo mobile client is not yet enrolled. The message send/receive path still uses the legacy account key until per-device envelopes are implemented.


## 10. Implemented direct-message envelope increment

The feature branch now also implements the first end-to-end server/client path for device envelopes:
- `message_device_envelopes` stores one ciphertext envelope per active sender/recipient device. The migration is additive and the table is created after `messages`.
- `POST /api/messages/device-envelopes` validates the complete active device set for both parties, rejects missing keys, duplicate IDs, foreign IDs and incomplete envelope coverage, then inserts the message and all envelopes in one transaction.
- The browser client encrypts the same message separately to every registered recipient device public key and every sender device public key. Its own device private key stays in the browser vault; only public keys and ciphertexts are sent to the server.
- Conversation history, latest-conversation previews and pending delivery select only the envelope addressed to the authenticated device. Legacy messages continue through the old account-key path.
- Delivery acknowledgement is tracked per recipient device. A message is marked delivered only after all envelope rows for the recipient have acknowledged. Revoking a device removes its stored envelopes and its published key.
- Integration tests cover multi-device sender/recipient envelope coverage, rejection when any active device has no key, per-device history and pending retrieval, and delivery waiting for every recipient device.

### Remaining limitations

- The Expo client now generates and stores device message keys in SecureStore and uses per-device envelopes for direct messages. Web and Expo also share the XChaCha20-Poly1305 v2 media format. CI type-checking is configured, but native builds and physical-device interoperability remain unverified.
- New devices do not automatically receive historical device-envelope messages created before they enrolled. No server-side re-encryption or plaintext backup is provided.
- The old pairing protocol still transfers the shared account private key for legacy-message compatibility. Device message keys are distinct, but this does not yet give full account-key isolation.
- The protocol uses libsodium sealed boxes; it is not Signal Protocol and has no Double Ratchet or forward secrecy.
- New web/Expo media payloads use XChaCha20-Poly1305 AEAD with the attachment UUID as additional authenticated data. Media keys and nonces are carried only inside per-device envelopes; the server stores opaque ciphertext and checks device-specific access.
- Real two-physical-device browser/mobile tests and independent security review remain required.
- The legacy direct-message endpoint now returns HTTP 426 when either participant has an active enrolled device key. Legacy group routes still require a separate migration policy.


## 11. Expo and encrypted-media implementation increment

- An Expo SDK 58 project shell now exists under `mobile/`, including package/app configuration, SecureStore, AsyncStorage, image/document/file pickers and TypeScript CI validation.
- Native login, registration and recovery now create device-bound sessions. Password vault v2 uses libsodium Argon2id plus secretbox; web reads both v1 PBKDF2 and v2 Argon2id vaults. A fresh native installation of an older v1 account requires the account recovery key to migrate its vault.
- Expo sends and receives direct messages through per-device sealed-box envelopes and can read legacy account-key messages through the compatibility path.
- Web and Expo media payload v2 uses XChaCha20-Poly1305 AEAD. Web retains read compatibility for earlier AES-GCM v1 media; native v1 media reading is not implemented.
- Media is uploaded once as opaque ciphertext in PostgreSQL BYTEA for this prototype. Production object storage, quota/retention policy, streaming uploads, physical-device tests and independent review remain required.
- Web group key distribution and group-message fanout now use per-device envelopes. Group membership changes, device enrollment and device revocation force a new group epoch; removed devices/members lose server-side group envelopes. Native mobile group UI, group media, pairing migration and encrypted history transfer remain outstanding.
