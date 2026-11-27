# NOVA Messenger — server-backed foundation

This repository is a real server-backed application foundation, not the earlier local-only demo.

## Included
- Username-only account registration (no email or phone field)
- Argon2id password hashing
- One-time recovery key verification and password reset endpoint
- PostgreSQL username uniqueness and session storage
- Per-user public key and encrypted key-vault fields
- Authenticated user lookup and personal profile links (`/u/:username`)
- Real-time WebSocket presence and message notification
- Encrypted message-envelope relay and temporary offline queue
- Messages are stored as ciphertext only and deleted from the delivery queue after recipient acknowledgement
- Browser-side RSA-OAEP + AES-256-GCM message encryption
- Private key is wrapped separately by the password and one-time recovery key
- Decrypted chat history is kept in browser-local storage

## Important security status
This is a deployable backend foundation, **not a security-audited finished messenger**. The browser client includes WebCrypto RSA-OAEP (3072-bit) + AES-256-GCM message envelopes, password- and recovery-key-wrapped private keys, and device-local browser history. This is a functional first implementation, but it has not undergone an independent security audit. Before public launch, commission a cryptographic/security review, move history to IndexedDB with export/import, add device management and key rotation, attachment scanning/limits, abuse reporting, production-tuned rate limits, backups, monitoring, and automated tests.

The server never receives a plaintext message field; `/api/messages` accepts only a ciphertext envelope. Pending ciphertext is deleted after recipient acknowledgement. This means offline delivery requires temporary server-side ciphertext storage.

## Deploy to Railway
1. Push this repository to GitHub.
2. In Railway, create a project from the GitHub repository.
3. Add a PostgreSQL service.
4. In the app service variables, set `DATABASE_URL` using Railway's PostgreSQL reference variable, and set `PUBLIC_URL` to the deployed public domain.
5. Deploy. Check `/api/health`.
6. Add a custom domain and set `ALLOWED_ORIGIN` to that origin.

## Local run
- Node.js 20+
- PostgreSQL 14+
- `npm install`
- Copy `.env.example` to `.env` and set `DATABASE_URL`
- `npm start`

## API outline
- `POST /api/register`
- `POST /api/login`
- `POST /api/recover`
- `GET /api/me`
- `GET /api/users/:username`
- `POST /api/messages`
- `GET /api/messages/pending`
- `DELETE /api/messages/:id`
- `WS /ws?token=...`

Never commit `.env`, database credentials, or recovery keys.
