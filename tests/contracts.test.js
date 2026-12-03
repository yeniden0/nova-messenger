import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const server = readFileSync(new URL('../server.js', import.meta.url), 'utf8');
const client = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('API requires recipient and sender encrypted message copies', () => {
  assert.match(server, /senderCiphertext:\s*z\.string\(\)\.min\(20\)/);
  assert.match(server, /sender_ciphertext\s+TEXT/);
  assert.match(server, /sender_ciphertext\)\s+VALUES/);
});

test('message history returns sender ciphertext to the sender', () => {
  assert.match(server, /CASE WHEN m\.sender_id=\$1 THEN m\.sender_ciphertext ELSE m\.ciphertext END AS ciphertext/);
  assert.match(server, /CASE WHEN latest\.sender_id=\$1 THEN latest\.sender_ciphertext ELSE latest\.ciphertext END AS ciphertext/);
});

test('web text and media send paths include sender encrypted copies', () => {
  assert.match(client, /senderCiphertext:b64\(selfEncrypted\)/);
  assert.doesNotMatch(client, /\.\.\.\(selfEncrypted\?\{senderCiphertext:/);
  assert.ok((client.match(/const selfEncrypted=sodium\.crypto_box_seal/g) || []).length >= 1);
});


test('large media is encrypted client-side and stored outside message rows', () => {
  assert.match(server, /CREATE TABLE IF NOT EXISTS media_attachments/);
  assert.match(server, /100 \* 1024 \* 1024/);
  assert.match(server, /25 \* 1024 \* 1024/);
  assert.match(server, /presignMediaUrl\('PUT'/);
  assert.match(client, /crypto_secretbox_easy/);
  assert.match(client, /\/media\/init/);
  assert.match(client, /loadEncryptedMedia/);
});

test('web client validates its private key before encrypted media sends', () => {
  assert.match(client, /privateKey\.length!==sodium\.crypto_box_SECRETKEYBYTES/);
  assert.match(client, /Kurtarma anahtarıyla hesabınızı kurtarın/);
});

test('pending delivery is acknowledged only by the intended recipient', () => {
  assert.match(server, /WHERE id=\$1 AND recipient_id=\$2/);
  assert.match(client, /\/messages\/['\+]\s*\+\s*p\.id\s*\+\s*['\+]\/ack/);
});

test('React Native clients acknowledge delivery through the supported API route', async () => {
  const { readFileSync } = await import('node:fs');
  const rootMobile = readFileSync(new URL('../index.tsx', import.meta.url), 'utf8');
  const expoMobile = readFileSync(new URL('../mobile/app/index.tsx', import.meta.url), 'utf8');
  for (const source of [rootMobile, expoMobile]) {
    assert.match(source, /\/api\/messages\/\$\{packet\.id\}\/ack/);
    assert.match(source, /undefined, 'POST'/);
    assert.doesNotMatch(source, /\/api\/messages\/\$\{packet\.id\}`, undefined, 'DELETE'/);
  }
});

test('websocket signaling requires a valid authenticated session', () => {
  assert.match(server, /SELECT user_id FROM sessions WHERE token_hash=\$1 AND expires_at>now\(\)/);
  assert.match(server, /\['offer','answer','ice','hangup','decline','busy'\]/);
});
