import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { randomBytes, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const sodium = require('libsodium-wrappers-sumo');

const databaseUrl = process.env.NOVA_TEST_DATABASE_URL;

test('NOVA encrypted media is opaque and device-authorized', { skip: !databaseUrl }, async t => {
  const port = await new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const value = probe.address().port;
      probe.close(error => error ? reject(error) : resolve(value));
    });
  });
  const base = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['server.js'], {
    env: { ...process.env, DATABASE_URL: databaseUrl, PORT: String(port), ALLOWED_ORIGIN: '' },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  let serverErrorLog = '';
  child.stderr.on('data', chunk => { serverErrorLog += chunk.toString(); });
  t.after(() => child.kill('SIGTERM'));

  let ready = false;
  for (let i = 0; i < 60; i++) {
    if (child.exitCode !== null) throw new Error(`NOVA test server exited with code ${child.exitCode}`);
    try {
      const response = await fetch(`${base}/api/health`);
      if (response.ok) { ready = true; break; }
    } catch {}
    await delay(500);
  }
  assert.equal(ready, true, 'NOVA server did not become ready');

  const suffix = randomBytes(5).toString('hex');
  async function register(label) {
    await sodium.ready;
    const accountKeys = sodium.crypto_box_keypair();
    const username = `${label}_${suffix}`;
    const password = `Strong-Test-Password-${randomUUID()}!`;
    const deviceId = randomUUID();
    const recoveryKey = randomBytes(32).toString('base64');
    const response = await fetch(`${base}/api/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username, password, publicKey: sodium.to_base64(accountKeys.publicKey, sodium.base64_variants.URLSAFE_NO_PADDING),
        deviceId, deviceName: 'CI test device',
        recoveryKey,
        recoveryVault: randomBytes(48).toString('base64'),
        passwordVault: randomBytes(48).toString('base64')
      })
    });
    const responseBody = await response.json().catch(() => ({}));
    assert.equal(response.status, 201, JSON.stringify(responseBody));
    const body = responseBody;
    const token = body.token;
    const deviceMessageKeyPair = sodium.crypto_box_keypair();
    const key = sodium.to_base64(deviceMessageKeyPair.publicKey, sodium.base64_variants.URLSAFE_NO_PADDING);
    const enrolled = await api('/api/devices/me/message-key', token, 'PUT', { publicKey: key });
    assert.equal(enrolled.status, 200);
    return { username, token, deviceId, password, recoveryKey, deviceMessageKeyPair };
  }
  async function api(path, token, method = 'GET', body) {
    const response = await fetch(`${base}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    const parsed = await response.json().catch(() => ({}));
    return { status: response.status, body: parsed };
  }

  const sender = await register('alice');
  const recipient = await register('bob');
  const outsider = await register('carol');

  await sodium.ready;
  const clearFixture = randomBytes(4096);
  const mediaId = randomUUID();
  const mediaKey = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
  const mediaNonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const mediaAad = sodium.from_string(mediaId);
  const encryptedFixture = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(clearFixture, mediaAad, null, mediaNonce, mediaKey);
  const opaqueCiphertext = sodium.to_base64(encryptedFixture, sodium.base64_variants.ORIGINAL);
  const uploaded = await api('/api/media/encrypted', sender.token, 'POST', {
    id: mediaId,
    ciphertext: opaqueCiphertext,
    mimeType: 'application/octet-stream'
  });
  assert.equal(uploaded.status, 201, 'authenticated device can upload encrypted opaque bytes');
  assert.equal(uploaded.body.byteSize, Buffer.from(opaqueCiphertext, 'base64').length);

  const mediaPayload = JSON.stringify({
    v: 2,
    alg: 'xchacha20poly1305-ietf',
    type: 'image',
    attachmentId: mediaId,
    key: sodium.to_base64(mediaKey, sodium.base64_variants.URLSAFE_NO_PADDING),
    nonce: sodium.to_base64(mediaNonce, sodium.base64_variants.URLSAFE_NO_PADDING),
    mimeType: 'application/octet-stream',
    name: 'fixture.bin'
  });
  const sealedPayload = sodium.from_string(mediaPayload);
  const sent = await api('/api/messages/device-envelopes', sender.token, 'POST', {
    to: recipient.username,
    recipientEnvelopes: [{
      deviceId: recipient.deviceId,
      ciphertext: sodium.to_base64(sodium.crypto_box_seal(sealedPayload, recipient.deviceMessageKeyPair.publicKey), sodium.base64_variants.ORIGINAL)
    }],
    senderEnvelopes: [{
      deviceId: sender.deviceId,
      ciphertext: sodium.to_base64(sodium.crypto_box_seal(sealedPayload, sender.deviceMessageKeyPair.publicKey), sodium.base64_variants.ORIGINAL)
    }],
    attachmentIds: [uploaded.body.id]
  });
  assert.equal(sent.status, 201, 'attachment reference and all device envelopes commit together');

  const recipientHistory = await api(`/api/conversations/${sender.username}/messages`, recipient.token);
  const recipientMessage = (recipientHistory.body.messages || []).find(item => item.id === sent.body.id);
  assert.ok(recipientMessage?.deviceEnvelope, 'recipient history returns its device-specific sealed envelope');
  const openedRecipientPayload = sodium.crypto_box_seal_open(
    sodium.from_base64(recipientMessage.ciphertext, sodium.base64_variants.ORIGINAL),
    recipient.deviceMessageKeyPair.publicKey,
    recipient.deviceMessageKeyPair.privateKey
  );
  assert.ok(openedRecipientPayload, 'recipient device can open its sealed envelope');
  const deliveredPayload = JSON.parse(sodium.to_string(openedRecipientPayload));
  assert.equal(deliveredPayload.attachmentId, mediaId);
  assert.equal(deliveredPayload.v, 2);

  const senderHistory = await api(`/api/conversations/${recipient.username}/messages`, sender.token);
  const senderMessage = (senderHistory.body.messages || []).find(item => item.id === sent.body.id);
  assert.ok(senderMessage?.deviceEnvelope, 'sender history returns its own-device envelope');
  const openedSenderPayload = sodium.crypto_box_seal_open(
    sodium.from_base64(senderMessage.ciphertext, sodium.base64_variants.ORIGINAL),
    sender.deviceMessageKeyPair.publicKey,
    sender.deviceMessageKeyPair.privateKey
  );
  assert.ok(openedSenderPayload, 'sender device can open its self-envelope');
  const legacyDowngrade = await api('/api/messages', sender.token, 'POST', {
    to: recipient.username,
    ciphertext: randomBytes(64).toString('base64')
  });
  assert.equal(legacyDowngrade.status, 426, 'legacy direct-message endpoint cannot downgrade enrolled accounts');

  const recipientDownload = await api(`/api/media/encrypted/${uploaded.body.id}`, recipient.token);
  assert.equal(recipientDownload.status, 200, 'recipient device with a message envelope can download ciphertext');
  assert.equal(recipientDownload.body.ciphertext, opaqueCiphertext, 'server returns exact ciphertext without decrypting it');
  assert.equal(recipientDownload.body.mimeType, 'application/octet-stream');
  const recovered = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null,
    sodium.from_base64(recipientDownload.body.ciphertext, sodium.base64_variants.ORIGINAL),
    sodium.from_string(deliveredPayload.attachmentId),
    sodium.from_base64(deliveredPayload.nonce, sodium.base64_variants.URLSAFE_NO_PADDING),
    sodium.from_base64(deliveredPayload.key, sodium.base64_variants.URLSAFE_NO_PADDING)
  );
  assert.deepEqual(Buffer.from(recovered), clearFixture, 'authorized client can authenticate and decrypt the downloaded bytes');
  assert.throws(() => sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null, sodium.from_base64(recipientDownload.body.ciphertext, sodium.base64_variants.ORIGINAL), sodium.from_string(randomUUID()), mediaNonce, mediaKey
  ));

  const secondDeviceId = randomUUID();
  const secondDeviceLogin = await fetch(`${base}/api/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username: recipient.username,
      password: recipient.password,
      deviceId: secondDeviceId,
      deviceName: 'Late linked device'
    })
  });
  assert.equal(secondDeviceLogin.status, 200);
  const secondDeviceSession = await secondDeviceLogin.json();
  const lateDeviceDownload = await api(`/api/media/encrypted/${uploaded.body.id}`, secondDeviceSession.token);
  assert.equal(lateDeviceDownload.status, 404, 'a device added after message delivery has no retroactive media access');

  const revokeLateDevice = await api(`/api/devices/${secondDeviceId}`, recipient.token, 'DELETE');
  assert.equal(revokeLateDevice.status, 200, 'account owner can revoke another active device');
  const revokedDeviceLogin = await fetch(`${base}/api/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username: recipient.username,
      password: recipient.password,
      deviceId: secondDeviceId,
      deviceName: 'Revoked device'
    })
  });
  assert.equal(revokedDeviceLogin.status, 403, 'revoked device IDs cannot be silently reactivated by login');

  const senderDownload = await api(`/api/media/encrypted/${uploaded.body.id}`, sender.token);
  assert.equal(senderDownload.status, 200, 'sender device self-envelope permits download');
  const outsiderDownload = await api(`/api/media/encrypted/${uploaded.body.id}`, outsider.token);
  assert.equal(outsiderDownload.status, 404, 'unrelated account cannot discover or download the attachment');

  const notOwned = await api('/api/messages/device-envelopes', outsider.token, 'POST', {
    to: recipient.username,
    recipientEnvelopes: [{ deviceId: recipient.deviceId, ciphertext: randomBytes(64).toString('base64') }],
    senderEnvelopes: [{ deviceId: outsider.deviceId, ciphertext: randomBytes(64).toString('base64') }],
    attachmentIds: [uploaded.body.id]
  });
  assert.equal(notOwned.status, 409, 'another account cannot attach an uploader-owned media object');
  const linkedDelete = await api(`/api/media/encrypted/${uploaded.body.id}`, sender.token, 'DELETE');
  assert.equal(linkedDelete.status, 404, 'linked media cannot be deleted through orphan cleanup');

  const orphanId = randomUUID();
  const orphan = await api('/api/media/encrypted', sender.token, 'POST', {
    id: orphanId,
    ciphertext: Buffer.concat([randomBytes(32), randomBytes(16)]).toString('base64'),
    mimeType: 'application/octet-stream'
  });
  assert.equal(orphan.status, 201, 'unlinked ciphertext can be staged before message submission');
  const orphanDeleted = await api(`/api/media/encrypted/${orphanId}`, sender.token, 'DELETE');
  assert.equal(orphanDeleted.status, 204, 'uploader can delete an unlinked orphan upload');

  const invalidBase64 = await api('/api/media/encrypted', sender.token, 'POST', {
    id: randomUUID(),
    ciphertext: 'not-valid-base64-data!!',
    mimeType: 'image/png'
  });
  assert.notEqual(invalidBase64.status, 201, 'malformed ciphertext is rejected');
  const recoveredDeviceId = randomUUID();
  const recoveryPassword = randomBytes(32).toString('base64url');
  const recoveredSession = await api('/api/recover', '', 'POST', {
    username: outsider.username,
    recoveryKey: outsider.recoveryKey,
    newPassword: recoveryPassword,
    passwordVault: randomBytes(64).toString('base64'),
    deviceId: recoveredDeviceId,
    deviceName: 'Recovery test device'
  });
  assert.equal(recoveredSession.status, 200, `recovery creates a new device-bound session: ${JSON.stringify(recoveredSession.body)} ${serverErrorLog}`);
  const recoveredKey = await api('/api/devices/me/message-key', recoveredSession.body.token, 'PUT', {
    publicKey: randomBytes(32).toString('base64url')
  });
  assert.equal(recoveredKey.status, 200, 'recovered session can register a device message key');

  const invalidMime = await api('/api/media/encrypted', sender.token, 'POST', {
    id: randomUUID(),
    ciphertext: Buffer.concat([randomBytes(32), randomBytes(16)]).toString('base64'),
    mimeType: 'font/woff2'
  });
  assert.equal(invalidMime.status, 400, 'unsupported plaintext MIME categories are rejected');
});
