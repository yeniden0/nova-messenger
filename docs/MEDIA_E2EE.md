# NOVA encrypted media transport — implementation increment

Status: direct web/Expo media and web group media are implemented on the feature branches. Native group UI/media remain outstanding.
This is an incremental MVP transport, not a claim of Signal Protocol parity or an independent security audit.

## Data flow

1. The web or Expo client generates a random 256-bit XChaCha20-Poly1305 key and a fresh 192-bit nonce, and a random attachment UUID.
2. The web or Expo client encrypts the file locally with libsodium XChaCha20-Poly1305 AEAD. The attachment UUID is authenticated as additional authenticated data (AAD), so ciphertext cannot be moved to another attachment identifier without decryption failure.
3. Only the encrypted bytes are uploaded to `POST /api/media/encrypted`. The server stores the opaque bytes in PostgreSQL `BYTEA`; it never receives the media key or plaintext file.
4. For direct messages, the client puts the attachment UUID, AEAD key, nonce, MIME type and display filename in a JSON payload and seals it separately to every sender/recipient device. For group messages, the same payload is encrypted under the group epoch key and the group payload is sealed separately to every active group device.
5. `POST /api/messages/device-envelopes` or `POST /api/groups/:id/device-messages` validates device coverage and attachment ownership. Message metadata, device envelopes and attachment links commit in one transaction.
6. A client obtains the encrypted bytes from `GET /api/media/encrypted/:id`. The API only returns them when the current authenticated device has an envelope for a direct or group message linked to that attachment.
7. The web or Expo client decrypts locally using the AEAD key from its device envelope and the attachment UUID as AAD.

## Server data model

- `encrypted_attachments`: UUID, uploader, MIME metadata, ciphertext byte count and creation time; stores either opaque `BYTEA` (development fallback) or a private S3 object key.
- When `S3_BUCKET`, `S3_ACCESS_KEY_ID` and `S3_SECRET_ACCESS_KEY` are configured together, uploads are stored in S3-compatible object storage (AWS S3, Cloudflare R2 or MinIO). `S3_ENDPOINT`, `S3_REGION` and `S3_FORCE_PATH_STYLE` configure the provider. See [`.env.example`](../.env.example).
- `message_attachments`: links a direct message to one or more encrypted attachment objects.
- `group_message_attachments`: links a device-encrypted group message to one or more encrypted attachment objects.
- Maximum encrypted object size: 7 MiB plus the 16-byte Poly1305 authentication tag.
- Maximum attachments per message: 5.
- Orphan upload cleanup: `DELETE /api/media/encrypted/:id` deletes only the uploader's attachment if no message references it.

## Security properties and limits

- The server stores opaque ciphertext and cannot decrypt media using server-held data.
- The file key and nonce are included only in the per-device sealed-box message payload or the encrypted group epoch payload, not in the upload request.
- Download authorization is device-specific and requires a stored message envelope for the requesting device.
- The legacy direct-message endpoint returns HTTP 426 whenever either participant has an active enrolled device key, preventing downgrade to account-key ciphertext for those accounts.
- XChaCha20-Poly1305 authenticates the encrypted file and its attachment identifier. Web clients retain a read-only compatibility branch for earlier AES-GCM media payloads. The message envelope protects the file key and metadata.
- The current implementation buffers each file in client memory and sends one encrypted object; it is not a streaming/resumable upload protocol.
- The S3 adapter moves opaque media bytes out of PostgreSQL when configured, but the current API still proxies Base64 uploads/downloads through the app server and buffers up to 7 MiB in memory. Presigned multipart streaming, quotas, retention policy, abuse controls, object lifecycle rules and load testing remain production work. Keep the bucket private; never enable public object access.
- Web and Expo direct-message clients use the same v2 XChaCha20-Poly1305 media envelope. Earlier AES-GCM v1 media remains readable in the web client only. Web and Expo group media are carried inside per-device group message envelopes. The legacy media path remains for older clients and must be retired only after all clients migrate.
- This architecture still uses sealed-box envelopes and does not provide Double Ratchet, forward secrecy, post-compromise security, or Signal Protocol equivalence.
- Web cryptographic operations remain exposed to a compromised same-origin JavaScript context (for example, XSS). Native device storage uses SecureStore, but device compromise can still expose keys to an attacker with sufficient local privileges.

## Required verification before production

- Run `npm run test:integration` with an isolated `NOVA_TEST_DATABASE_URL` (the CI object-storage job also runs the full integration suite against a pinned S3-compatible Silo container; a production AWS/R2 bucket still needs a deployment smoke test).
- Verify upload size boundary, malformed Base64, invalid MIME metadata, unlinked cleanup, duplicate IDs and ownership checks.
- Test two or more real browser devices, including offline delivery and revoked-device access.
- Inspect PostgreSQL storage growth, upload concurrency, request memory and retention behavior.
- Test the same file-key envelope contract in Expo on physical iOS and Android devices before advertising cross-platform encrypted media.
- Implement Expo native group media and retire legacy media only with a versioned compatibility policy.
- Perform an independent security review before a production security claim.

