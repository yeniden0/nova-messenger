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
- New direct messages use per-device sealed-box envelopes. Legacy account-key messages remain readable.
- Password vault v2 uses libsodium Argon2id and secretbox. Existing web PBKDF2 v1 vaults require the account recovery key on a fresh native installation; web continues to read both formats.
- This client does not yet implement encrypted media, group device envelopes, Double Ratchet, or Signal Protocol.

Never commit `.env`, signing credentials, recovery keys, private keys, or production tokens.
