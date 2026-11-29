# NOVA mobile app

Expo / React Native client source for iOS and Android.

## Setup

1. Copy `.env.example` to `.env`.
2. Set `EXPO_PUBLIC_API_URL` to the HTTPS Railway API origin. Do not include the trailing slash.
3. Install dependencies: `npm install`.
4. Run `npx expo install --check` and resolve any SDK compatibility warnings.
5. Start the development server: `npm start`.
6. For native development builds, use `npm run ios` or `npm run android` on the matching development host.

This project targets Expo SDK 58 / React Native 0.88 / React 19.3. Native build validation is still required on macOS/Xcode and Android SDK toolchains before store submission.

## Cryptographic behavior

- Account identity private key and recovery key remain in SecureStore.
- Device message keypair is generated per installation and the private key is stored in SecureStore.
- Direct messages use per-device sealed-box envelopes. Legacy account-key messages remain readable.
- Groups support per-device group-key distribution and per-device message envelopes; group membership/device changes require key rotation.
- Password vault v2 uses libsodium Argon2id and secretbox. Existing web PBKDF2 v1 vaults require the account recovery key on a fresh native installation; web continues to read both formats.
- Photos, videos and documents use the shared XChaCha20-Poly1305 v2 media format and per-device message envelopes. Older web AES-GCM v1 media is not readable in the native client.
- Group media, Double Ratchet and Signal Protocol are not implemented.

Never commit `.env`, signing credentials, recovery keys, private keys, or production tokens.
