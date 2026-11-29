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

test('NOVA group encryption migrates to per-device envelopes and preserves legacy history', { skip: !databaseUrl }, async t => {
  await sodium.ready;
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
    stdio: 'ignore'
  });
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

  const suffix = randomBytes(4).toString('hex');
  async function api(path, token, method = 'GET', body) {
    const response = await fetch(`${base}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    return { status: response.status, body: await response.json().catch(() => ({})) };
  }
  async function register(label) {
    const username = `${label}_${suffix}`;
    const password = `Strong-Test-Password-${randomUUID()}!`;
    const deviceId = randomUUID();
    const account = sodium.crypto_box_keypair();
    const device = sodium.crypto_box_keypair();
    const recoveryKey = randomBytes(32).toString('base64');
    const response = await fetch(`${base}/api/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username, password,
        publicKey: sodium.to_base64(account.publicKey, sodium.base64_variants.URLSAFE_NO_PADDING),
        deviceId, deviceName: 'Group security test',
        recoveryKey,
        recoveryVault: randomBytes(48).toString('base64'),
        passwordVault: randomBytes(48).toString('base64')
      })
    });
    const body = await response.json().catch(() => ({}));
    assert.equal(response.status, 201, JSON.stringify(body));
    const enrolled = await api('/api/devices/me/message-key', body.token, 'PUT', {
      publicKey: sodium.to_base64(device.publicKey, sodium.base64_variants.URLSAFE_NO_PADDING)
    });
    assert.equal(enrolled.status, 200);
    return { username, password, token: body.token, deviceId, account, device };
  }
  const b64 = value => sodium.to_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
  const sealed = (message, publicKey) => sodium.to_base64(
    sodium.crypto_box_seal(message, publicKey),
    sodium.base64_variants.ORIGINAL
  );
  const openSealed = (ciphertext, pair) => sodium.crypto_box_seal_open(
    sodium.from_base64(ciphertext, sodium.base64_variants.ORIGINAL),
    pair.publicKey,
    pair.privateKey
  );

  const alice = await register('ga');
  const bob = await register('gb');
  const created = await api('/api/groups', alice.token, 'POST', {
    name: 'Device encryption test',
    members: [bob.username]
  });
  assert.equal(created.status, 201);
  const groupId = created.body.id;

  // Seed a valid legacy epoch and message to verify history remains readable after migration.
  const legacyGroupKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  const legacyKeyEnvelopes = [
    { username: alice.username, ciphertext: sealed(legacyGroupKey, alice.account.publicKey) },
    { username: bob.username, ciphertext: sealed(legacyGroupKey, bob.account.publicKey) }
  ];
  const legacyKey = await api(`/api/groups/${groupId}/keys`, alice.token, 'POST', {
    epoch: 1,
    envelopes: legacyKeyEnvelopes
  });
  assert.equal(legacyKey.status, 200, 'legacy group key can be created before migration');

  const legacyText = 'Legacy group history survives migration';
  const legacyNonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const legacyPayload = JSON.stringify({
    v: 2, epoch: 1, nonce: b64(legacyNonce),
    ciphertext: b64(sodium.crypto_secretbox_easy(sodium.from_string(legacyText), legacyNonce, legacyGroupKey))
  });
  const legacyMessage = await api(`/api/groups/${groupId}/messages`, alice.token, 'POST', {
    envelopes: [
      { username: alice.username, ciphertext: sealed(sodium.from_string(legacyPayload), alice.account.publicKey) },
      { username: bob.username, ciphertext: sealed(sodium.from_string(legacyPayload), bob.account.publicKey) }
    ]
  });
  assert.equal(legacyMessage.status, 201);

  const currentBefore = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(currentBefore.status, 200);
  assert.equal(currentBefore.body.rotationRequired, true, 'legacy group requires device-key migration');

  const aliceDevices = await api(`/api/users/${alice.username}/devices`, alice.token);
  const bobDevices = await api(`/api/users/${bob.username}/devices`, alice.token);
  const initialDevices = [...aliceDevices.body.devices, ...bobDevices.body.devices];
  assert.equal(initialDevices.length, 2);
  const groupKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  const keyEnvelopes = initialDevices.map(device => ({
    deviceId: device.id,
    ciphertext: sealed(groupKey, sodium.from_base64(device.publicKey, sodium.base64_variants.URLSAFE_NO_PADDING))
  }));
  const migrated = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: 2,
    envelopes: keyEnvelopes
  });
  assert.equal(migrated.status, 200, 'admin distributes a group key to every active device');
  assert.equal(migrated.body.deviceCount, 2);

  const bobLegacyEpoch = await api(`/api/groups/${groupId}/device-keys/1`, bob.token);
  assert.equal(bobLegacyEpoch.status, 200, 'legacy group key remains available through compatibility endpoint');
  assert.equal(bobLegacyEpoch.body.deviceEnvelope, false);
  const bobLegacyKey = openSealed(bobLegacyEpoch.body.ciphertext, bob.account);
  assert.deepEqual(Buffer.from(bobLegacyKey), Buffer.from(legacyGroupKey));

  const bobHistory = await api(`/api/groups/${groupId}/device-messages`, bob.token);
  const oldHistoryItem = bobHistory.body.messages.find(message => message.id === legacyMessage.body.id);
  assert.ok(oldHistoryItem, 'legacy group message is included in migrated history');
  assert.equal(oldHistoryItem.deviceEnvelope, false);
  const oldOuter = openSealed(oldHistoryItem.ciphertext, bob.account);
  const oldPayload = JSON.parse(sodium.to_string(oldOuter));
  const oldKey = openSealed(bobLegacyEpoch.body.ciphertext, bob.account);
  const oldClear = sodium.crypto_secretbox_open_easy(
    sodium.from_base64(oldPayload.ciphertext, sodium.base64_variants.URLSAFE_NO_PADDING),
    sodium.from_base64(oldPayload.nonce, sodium.base64_variants.URLSAFE_NO_PADDING),
    oldKey
  );
  assert.equal(sodium.to_string(oldClear), legacyText, 'legacy message decrypts after device migration');

  const currentBob = await api(`/api/groups/${groupId}/device-keys/current`, bob.token);
  assert.equal(currentBob.body.rotationRequired, false);
  assert.equal(currentBob.body.deviceEncryptionEnabled, true);
  assert.deepEqual(Buffer.from(openSealed(currentBob.body.ciphertext, bob.device)), Buffer.from(groupKey));

  const newText = 'Per-device encrypted group message';
  const newNonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const newPayload = sodium.from_string(JSON.stringify({
    v: 2, epoch: 2, nonce: b64(newNonce),
    ciphertext: b64(sodium.crypto_secretbox_easy(sodium.from_string(newText), newNonce, groupKey))
  }));
  const allEnvelopes = initialDevices.map(device => {
    const owner = device.id === alice.deviceId ? alice : bob;
    return {
      deviceId: device.id,
      ciphertext: sealed(newPayload, owner.device.publicKey)
    };
  });
  const sent = await api(`/api/groups/${groupId}/device-messages`, alice.token, 'POST', { envelopes: allEnvelopes });
  assert.equal(sent.status, 201, 'group message is committed with one envelope per active device');

  const bobAfter = await api(`/api/groups/${groupId}/device-messages`, bob.token);
  const newMessage = bobAfter.body.messages.find(message => message.id === sent.body.id);
  assert.ok(newMessage?.deviceEnvelope, 'new group message is returned as a device envelope');
  const openedNew = openSealed(newMessage.ciphertext, bob.device);
  const parsedNew = JSON.parse(sodium.to_string(openedNew));
  const bobGroupKeyEnvelope = await api(`/api/groups/${groupId}/device-keys/2`, bob.token);
  const openedGroupKey = openSealed(bobGroupKeyEnvelope.body.ciphertext, bob.device);
  const newClear = sodium.crypto_secretbox_open_easy(
    sodium.from_base64(parsedNew.ciphertext, sodium.base64_variants.URLSAFE_NO_PADDING),
    sodium.from_base64(parsedNew.nonce, sodium.base64_variants.URLSAFE_NO_PADDING),
    openedGroupKey
  );
  assert.equal(sodium.to_string(newClear), newText, 'recipient device decrypts its group message');
  const groupRead = await api(`/api/groups/${groupId}/read`, bob.token, 'POST', {});
  assert.equal(groupRead.status, 200, 'group read receipts include device-envelope messages');
  assert.ok(groupRead.body.readCount >= 1, 'reading on one member device records a user-level group read receipt');

  const legacyDowngrade = await api(`/api/groups/${groupId}/messages`, alice.token, 'POST', {
    envelopes: [
      { username: alice.username, ciphertext: randomBytes(64).toString('base64') },
      { username: bob.username, ciphertext: randomBytes(64).toString('base64') }
    ]
  });
  assert.equal(legacyDowngrade.status, 426, 'legacy group message API cannot downgrade a migrated group');
  const legacyKeyDowngrade = await api(`/api/groups/${groupId}/keys`, alice.token, 'POST', {
    epoch: 3,
    envelopes: legacyKeyEnvelopes
  });
  assert.equal(legacyKeyDowngrade.status, 426, 'legacy group key endpoint cannot downgrade a migrated group');
  const legacyHistoryDowngrade = await api(`/api/groups/${groupId}/messages`, bob.token);
  assert.equal(legacyHistoryDowngrade.status, 426, 'legacy group history endpoint is disabled after migration');

  const lateDeviceId = randomUUID();
  const lateLogin = await fetch(`${base}/api/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username: bob.username,
      password: bob.password,
      deviceId: lateDeviceId,
      deviceName: 'Newly linked group device'
    })
  });
  assert.equal(lateLogin.status, 200);
  const lateSession = await lateLogin.json();
  const lateDevicePair = sodium.crypto_box_keypair();
  const lateEnroll = await api('/api/devices/me/message-key', lateSession.token, 'PUT', {
    publicKey: b64(lateDevicePair.publicKey)
  });
  assert.equal(lateEnroll.status, 200);

  const aliceKeyStateAfterNewDevice = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(aliceKeyStateAfterNewDevice.body.rotationRequired, true, 'new device invalidates current group key coverage');
  const bobLateState = await api(`/api/groups/${groupId}/device-keys/current`, lateSession.token);
  assert.equal(bobLateState.body.ciphertext, null, 'late device cannot read a group key that predates enrollment');
  const blockedAfterLateDevice = await api(`/api/groups/${groupId}/device-messages`, alice.token, 'POST', { envelopes: allEnvelopes });
  assert.equal(blockedAfterLateDevice.status, 409, 'group messages are blocked until the newly enrolled device receives the current group key');

  const refreshedAliceDevices = await api(`/api/users/${alice.username}/devices`, alice.token);
  const refreshedBobDevices = await api(`/api/users/${bob.username}/devices`, alice.token);
  const refreshedDevices = [...refreshedAliceDevices.body.devices, ...refreshedBobDevices.body.devices];
  const nextGroupKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  const nextEnvelopes = refreshedDevices.map(device => ({
    deviceId: device.id,
    ciphertext: sealed(nextGroupKey, sodium.from_base64(device.publicKey, sodium.base64_variants.URLSAFE_NO_PADDING))
  }));
  const rotated = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: 3,
    envelopes: nextEnvelopes
  });
  assert.equal(rotated.status, 200, 'admin rotates group key to include the newly enrolled device');
  const lateCurrent = await api(`/api/groups/${groupId}/device-keys/current`, lateSession.token);
  assert.equal(lateCurrent.body.rotationRequired, false);
  assert.deepEqual(Buffer.from(openSealed(lateCurrent.body.ciphertext, lateDevicePair)), Buffer.from(nextGroupKey));
});
