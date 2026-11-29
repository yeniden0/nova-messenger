import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { randomBytes, randomUUID } from 'node:crypto';

const databaseUrl = process.env.NOVA_TEST_DATABASE_URL;
test('NOVA group authorization and membership invariants', { skip: !databaseUrl }, async t => {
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
  t.after(() => { child.kill('SIGTERM'); });

  let ready = false;
  for (let i = 0; i < 60; i++) {
    if (child.exitCode !== null) throw new Error(`NOVA test server exited with code ${child.exitCode}`);
    try {
      const response = await fetch(`${base}/api/health`);
      if (response.ok) { ready = true; break; }
    } catch {}
    await delay(500);
  }
  assert.equal(ready, true, 'NOVA server did not become ready against NOVA_TEST_DATABASE_URL');

  const suffix = randomBytes(5).toString('hex');
  async function register(label) {
    const username = `${label}_${suffix}`;
    const password = `Strong-Test-Password-${randomUUID()}!`;
    const deviceId = randomUUID();
    const response = await fetch(`${base}/api/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username,
        password,
        publicKey: randomBytes(48).toString('base64'),
        deviceId,
        deviceName: 'CI test device',
        recoveryKey: randomBytes(32).toString('base64'),
        recoveryVault: randomBytes(48).toString('base64'),
        passwordVault: randomBytes(48).toString('base64')
      })
    });
    assert.equal(response.status, 201, `registration failed for ${username}`);
    const body = await response.json();
    return { username, token: body.token, password, deviceId, publicKey: undefined };
  }
  async function api(path, token, method='GET', body) {
    const response = await fetch(`${base}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    return { status: response.status, body: await response.json() };
  }

  const alice = await register('alice');
  const bob = await register('bob');
  const outsider = await register('out');

  const aliceMessageKey = randomBytes(32).toString('base64url');
  const enrolled = await api('/api/devices/me/message-key', alice.token, 'PUT', { publicKey: aliceMessageKey });
  assert.equal(enrolled.status, 200, 'current device can enroll a distinct message public key');
  assert.equal(enrolled.body.key.publicKey, aliceMessageKey);
  const idempotentEnroll = await api('/api/devices/me/message-key', alice.token, 'PUT', { publicKey: aliceMessageKey });
  assert.equal(idempotentEnroll.status, 200, 'same device key enrollment is idempotent');
  const overwriteAttempt = await api('/api/devices/me/message-key', alice.token, 'PUT', { publicKey: randomBytes(32).toString('base64url') });
  assert.equal(overwriteAttempt.status, 409, 'device key cannot be silently replaced');
  const aliceKeysFromBob = await api(`/api/users/${alice.username}/devices`, bob.token);
  assert.equal(aliceKeysFromBob.status, 200, 'authenticated users can retrieve recipient device public keys');
  assert.equal(aliceKeysFromBob.body.devices.some(device => device.publicKey === aliceMessageKey), true);
  const missingUserKeys = await api('/api/users/no_such_nova_user/devices', bob.token);
  assert.equal(missingUserKeys.status, 404, 'unknown account device lookup is rejected');
  const invalidKey = await api('/api/devices/me/message-key', bob.token, 'PUT', { publicKey: 'not-a-32-byte-public-key' });
  assert.equal(invalidKey.status, 400, 'malformed device public keys are rejected');

  const pairedDeviceId=randomUUID();
  const pairingStart=await api('/api/devices/pairing',alice.token,'POST',{
    deviceId:pairedDeviceId,deviceName:'QR paired device',devicePublicKey:randomBytes(48).toString('base64')
  });
  assert.equal(pairingStart.status,201,'authenticated device can create a pairing request');
  const pendingPairings=await api('/api/devices/pairing/pending',alice.token);
  assert.equal(pendingPairings.status,200);
  assert.equal(pendingPairings.body.requests.some(item=>item.id===pairedDeviceId),true,'account owner can see pending device pairing');
  const cancelledDeviceId=randomUUID();
  const cancelledStart=await api('/api/devices/pairing',alice.token,'POST',{
    deviceId:cancelledDeviceId,deviceName:'Cancelled pairing device',devicePublicKey:randomBytes(48).toString('base64')
  });
  assert.equal(cancelledStart.status,201,'owner can create a second pending pairing');
  const cancelled=await api(`/api/devices/pairing/${cancelledDeviceId}`,alice.token,'DELETE',{});
  assert.equal(cancelled.status,200,'owner can cancel a pending pairing request');
  const cancelledPending=await api('/api/devices/pairing/pending',alice.token);
  assert.equal(cancelledPending.body.requests.some(item=>item.id===cancelledDeviceId),false,'cancelled request disappears from pending list');
  const activeAfterCancel=await api('/api/devices',alice.token);
  assert.equal(activeAfterCancel.body.devices.some(item=>item.id===cancelledDeviceId),false,'cancelled device is revoked and excluded from active devices');
  const cancelledComplete=await fetch(`${base}/api/devices/pairing/${cancelledDeviceId}/complete`,{
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({pairingToken:cancelledStart.body.pairingToken})
  });
  assert.equal(cancelledComplete.status,404,'cancelled pairing token cannot create a session');

  const pairingApproval=await api(`/api/devices/pairing/${pairedDeviceId}/approve`,alice.token,'POST',{
    envelope:randomBytes(64).toString('base64')
  });
  assert.equal(pairingApproval.status,200,'existing device can approve opaque key envelope');
  const approvedPending=await api('/api/devices/pairing/pending',alice.token);
  assert.equal(approvedPending.body.requests.some(item=>item.id===pairedDeviceId),true,'approved handoff remains cancellable until token completion');
  const pairingComplete=await fetch(`${base}/api/devices/pairing/${pairedDeviceId}/complete`,{
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({pairingToken:pairingStart.body.pairingToken})
  });
  assert.equal(pairingComplete.status,200,'new device can complete one-time pairing');
  const pairedSession=await pairingComplete.json();
  const pairedMe=await api('/api/me',pairedSession.token);
  assert.equal(pairedMe.status,200,'paired device receives an authenticated session');
  const pairedDeviceMessageKey=randomBytes(32).toString('base64url');
  const pairedDeviceEnroll=await api('/api/devices/me/message-key',pairedSession.token,'PUT',{publicKey:pairedDeviceMessageKey});
  assert.equal(pairedDeviceEnroll.status,200,'paired device can enroll its own independent message key');
  const pairingReplay=await fetch(`${base}/api/devices/pairing/${pairedDeviceId}/complete`,{
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({pairingToken:pairingStart.body.pairingToken})
  });
  assert.equal(pairingReplay.status,404,'pairing token is single-use');

    const secondDeviceId = randomUUID();
  const secondLogin = await fetch(`${base}/api/login`, {
    method: 'POST',
    headers: {'content-type':'application/json'},
    body: JSON.stringify({username:alice.username,password:alice.password,deviceId:secondDeviceId,deviceName:'Second CI device'})
  });
  assert.equal(secondLogin.status,200,'same account can establish a second device session');
  const secondDeviceSession = await secondLogin.json();
  const deviceList = await api('/api/devices',alice.token);
  assert.equal(deviceList.status,200);
  assert.equal(deviceList.body.devices.length,3,'original, paired, and second-login devices are listed');
  assert.equal(deviceList.body.devices.filter(d=>d.current).length,1,'current device is identified');
  const secondDeviceMessageKey = randomBytes(32).toString('base64url');
  const secondDeviceEnroll = await api('/api/devices/me/message-key',secondDeviceSession.token,'PUT',{publicKey:secondDeviceMessageKey});
  assert.equal(secondDeviceEnroll.status,200,'second device can enroll its own independent message key');
  const revokedDevice = await api(`/api/devices/${secondDeviceId}`,alice.token,'DELETE',{});
  assert.equal(revokedDevice.status,200,'account can revoke a different device');
  const revokedSession = await api('/api/me',secondDeviceSession.token);
  assert.equal(revokedSession.status,401,'revoked device sessions are rejected');
  const remainingDevices = await api('/api/devices',alice.token);
  assert.equal(remainingDevices.body.devices.length,2,'revoked device disappears while original and paired devices remain');
  const keysAfterRevocation = await api(`/api/users/${alice.username}/devices`,bob.token);
  assert.equal(keysAfterRevocation.body.devices.some(device=>device.publicKey===secondDeviceMessageKey),false,'revoked device key is no longer published');
  const revokedKeyEnroll = await api('/api/devices/me/message-key',secondDeviceSession.token,'PUT',{publicKey:secondDeviceMessageKey});
  assert.equal(revokedKeyEnroll.status,401,'revoked device cannot enroll or update a message key');

  const bobSecondDeviceId=randomUUID();
  const bobSecondLogin=await fetch(`${base}/api/login`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:bob.username,password:bob.password,deviceId:bobSecondDeviceId,deviceName:'Bob second CI device'})});
  assert.equal(bobSecondLogin.status,200,'recipient can log in on a second device');
  const bobSecondSession=await bobSecondLogin.json();
  const bobSecondMessageKey=randomBytes(32).toString('base64url');
  const bobSecondEnroll=await api('/api/devices/me/message-key',bobSecondSession.token,'PUT',{publicKey:bobSecondMessageKey});
  assert.equal(bobSecondEnroll.status,200,'recipient second device enrolls an independent message key');
  const sendBeforePrimaryEnrollment = await api('/api/messages/device-envelopes',alice.token,'POST',{
    to:bob.username,
    recipientEnvelopes:[{deviceId:bob.deviceId,ciphertext:randomBytes(64).toString('base64')},{deviceId:bobSecondDeviceId,ciphertext:randomBytes(64).toString('base64')}],
    senderEnvelopes:[{deviceId:alice.deviceId,ciphertext:randomBytes(64).toString('base64')},{deviceId:pairedDeviceId,ciphertext:randomBytes(64).toString('base64')}]
  });
  assert.equal(sendBeforePrimaryEnrollment.status,409,'an active recipient device without a key blocks sending');
  const bobMessageKey = randomBytes(32).toString('base64url');
  const bobKeyEnroll = await api('/api/devices/me/message-key',bob.token,'PUT',{publicKey:bobMessageKey});
  assert.equal(bobKeyEnroll.status,200,'recipient device enrolls its own message key');
  const incompleteEnvelopeSet = await api('/api/messages/device-envelopes',alice.token,'POST',{
    to:bob.username,
    recipientEnvelopes:[{deviceId:bob.deviceId,ciphertext:randomBytes(64).toString('base64')},{deviceId:bobSecondDeviceId,ciphertext:randomBytes(64).toString('base64')}],
    senderEnvelopes:[]
  });
  assert.equal(incompleteEnvelopeSet.status,400,'empty sender envelope set is rejected by schema');
  const completeEnvelopeSet = await api('/api/messages/device-envelopes',alice.token,'POST',{
    to:bob.username,
    recipientEnvelopes:[{deviceId:bob.deviceId,ciphertext:randomBytes(64).toString('base64')},{deviceId:bobSecondDeviceId,ciphertext:randomBytes(64).toString('base64')}],
    senderEnvelopes:[{deviceId:alice.deviceId,ciphertext:randomBytes(64).toString('base64')},{deviceId:pairedDeviceId,ciphertext:randomBytes(64).toString('base64')}]
  });
  assert.equal(completeEnvelopeSet.status,201,'complete per-device envelope set is accepted: '+JSON.stringify(completeEnvelopeSet.body));
  assert.equal(completeEnvelopeSet.body.deviceEnvelope,true);
  const bobHistory = await api(`/api/conversations/${alice.username}/messages`,bob.token);
  const bobDeviceMessage = bobHistory.body.messages.find(message=>message.id===completeEnvelopeSet.body.id);
  assert.equal(bobDeviceMessage.ciphertext.length>40,true,'recipient history returns ciphertext for its own device');
  const aliceHistory = await api(`/api/conversations/${bob.username}/messages`,alice.token);
  const aliceDeviceMessage = aliceHistory.body.messages.find(message=>message.id===completeEnvelopeSet.body.id);
  assert.equal(aliceDeviceMessage.ciphertext.length>40,true,'sender history returns its own device envelope');
  const pendingBob = await api('/api/messages/pending',bob.token);
  assert.equal(pendingBob.body.messages.some(message=>message.id===completeEnvelopeSet.body.id && message.deviceEnvelope),true,'pending delivery returns the current device envelope');
  const pendingBobSecond=await api('/api/messages/pending',bobSecondSession.token);
  assert.equal(pendingBobSecond.body.messages.some(message=>message.id===completeEnvelopeSet.body.id),true,'second recipient device receives its own pending envelope');
  const ackBobPrimary=await api(`/api/messages/${completeEnvelopeSet.body.id}/ack`,bob.token,'POST',{});
  assert.equal(ackBobPrimary.status,200);
  const stillPendingSecond=await api('/api/messages/pending',bobSecondSession.token);
  assert.equal(stillPendingSecond.body.messages.some(message=>message.id===completeEnvelopeSet.body.id),true,'message remains pending until every recipient device acknowledges');
  const ackBobSecond=await api(`/api/messages/${completeEnvelopeSet.body.id}/ack`,bobSecondSession.token,'POST',{});
  assert.equal(ackBobSecond.status,200);
  const pendingAfterBoth=await api('/api/messages/pending',bob.token);
  assert.equal(pendingAfterBoth.body.messages.some(message=>message.id===completeEnvelopeSet.body.id),false,'all device acknowledgements complete delivery');
  const wrongDeviceEnvelope = await api('/api/messages/device-envelopes',alice.token,'POST',{
    to:bob.username,
    recipientEnvelopes:[{deviceId:alice.deviceId,ciphertext:randomBytes(64).toString('base64')}],
    senderEnvelopes:[{deviceId:alice.deviceId,ciphertext:randomBytes(64).toString('base64')}]
  });
  assert.equal(wrongDeviceEnvelope.status,409,'foreign or incomplete recipient device envelope set is rejected');

  const created = await api('/api/groups', alice.token, 'POST', {
    name: 'Security test group', members: [bob.username]
  });
  assert.equal(created.status, 201);
  const groupId = created.body.id;

  const legacyGroupSend = await api(`/api/groups/${groupId}/messages`, alice.token, 'POST', { envelopes: [] });
  assert.equal(legacyGroupSend.status, 426, 'legacy per-user group send is blocked for enrolled device groups');
  const legacyGroupHistory = await api(`/api/groups/${groupId}/messages`, alice.token);
  assert.equal(legacyGroupHistory.status, 426, 'legacy per-user group history is blocked for enrolled device groups');

  const rosterResponse = await api(`/api/groups/${groupId}/devices`, alice.token);
  assert.equal(rosterResponse.status, 200);
  let roster = rosterResponse.body.devices;
  const deviceEnvelopes = () => roster.map(device => ({
    deviceId: device.deviceId,
    ciphertext: randomBytes(64).toString('base64')
  }));

  const outsiderPost = await api(`/api/groups/${groupId}/device-messages`, outsider.token, 'POST', {
    envelopes: deviceEnvelopes()
  });
  assert.equal(outsiderPost.status, 403, 'non-member cannot post device group messages');
  const outsiderRead = await api(`/api/groups/${groupId}/device-messages`, outsider.token);
  assert.equal(outsiderRead.status, 404, 'non-member cannot read device group history');

  const blockedBeforeRotation = await api(`/api/groups/${groupId}/device-messages`, alice.token, 'POST', {
    envelopes: deviceEnvelopes()
  });
  assert.equal(blockedBeforeRotation.status, 409, 'group messages are blocked until all device keys are distributed');

  const initialState = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(initialState.body.rotationRequired, true);
  const initialRotation = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: initialState.body.keyEpoch + 1,
    envelopes: deviceEnvelopes()
  });
  assert.equal(initialRotation.status, 200, 'admin can distribute a first key envelope to every active device');
  const initialStateAfterRotation = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(initialStateAfterRotation.body.rotationRequired, false);
  assert.equal(typeof initialStateAfterRotation.body.ciphertext, 'string', 'current device receives its own group key envelope');

  // Adding a new device to an existing group must invalidate the current group epoch.
  const addedDeviceId = randomUUID();
  const addedDeviceLogin = await fetch(`${base}/api/login`, {
    method: 'POST',
    headers: {'content-type':'application/json'},
    body: JSON.stringify({
      username: alice.username,
      password: alice.password,
      deviceId: addedDeviceId,
      deviceName: 'New Alice group device'
    })
  });
  assert.equal(addedDeviceLogin.status, 200, 'account can add a new device after group creation');
  const addedDeviceSession = await addedDeviceLogin.json();
  const addedDeviceKey = randomBytes(32).toString('base64url');
  const addedDeviceEnroll = await api('/api/devices/me/message-key', addedDeviceSession.token, 'PUT', { publicKey: addedDeviceKey });
  assert.equal(addedDeviceEnroll.status, 200, 'new device can enroll its own message key');
  const stateAfterDeviceAdd = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(stateAfterDeviceAdd.body.rotationRequired, true, 'new device enrollment invalidates the group key epoch');
  const blockedAfterDeviceAdd = await api(`/api/groups/${groupId}/device-messages`, alice.token, 'POST', {
    envelopes: deviceEnvelopes()
  });
  assert.equal(blockedAfterDeviceAdd.status, 409, 'group sending is blocked until the new device receives a group key');
  roster = (await api(`/api/groups/${groupId}/devices`, alice.token)).body.devices;
  const rotationAfterDeviceAdd = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: stateAfterDeviceAdd.body.keyEpoch + 1,
    envelopes: deviceEnvelopes()
  });
  assert.equal(rotationAfterDeviceAdd.status, 200, 'admin distributes a fresh group key to the expanded device roster');
  const addedDeviceCurrentKey = await api(`/api/groups/${groupId}/device-keys/current`, addedDeviceSession.token);
  assert.equal(addedDeviceCurrentKey.status, 200, 'new device receives its own group key envelope');
  assert.equal(typeof addedDeviceCurrentKey.body.ciphertext, 'string');

  // Revoking a device must erase its envelopes and force another group-key rotation.
  const revokeAddedDevice = await api(`/api/devices/${addedDeviceId}`, alice.token, 'DELETE', {});
  assert.equal(revokeAddedDevice.status, 200, 'account can revoke the newly added device');
  const revokedAddedDeviceSession = await api('/api/me', addedDeviceSession.token);
  assert.equal(revokedAddedDeviceSession.status, 401, 'revoked device session is no longer accepted');
  const stateAfterDeviceRevoke = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(stateAfterDeviceRevoke.body.rotationRequired, true, 'device revocation invalidates the group key epoch');
  roster = (await api(`/api/groups/${groupId}/devices`, alice.token)).body.devices;
  assert.equal(roster.some(device => device.deviceId === addedDeviceId), false, 'revoked device is excluded from the active group roster');
  const rotationAfterDeviceRevoke = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: stateAfterDeviceRevoke.body.keyEpoch + 1,
    envelopes: deviceEnvelopes()
  });
  assert.equal(rotationAfterDeviceRevoke.status, 200, 'admin rotates the group key after device revocation');


  const duplicate = await api(`/api/groups/${groupId}/device-messages`, alice.token, 'POST', {
    envelopes: [...deviceEnvelopes(), deviceEnvelopes()[0]]
  });
  assert.equal(duplicate.status, 400, 'duplicate device envelopes are rejected');

  const validSend = await api(`/api/groups/${groupId}/device-messages`, alice.token, 'POST', {
    envelopes: deviceEnvelopes()
  });
  assert.equal(validSend.status, 201, 'member sends one sealed group message envelope per active device');
  const bobDeviceHistory = await api(`/api/groups/${groupId}/device-messages`, bob.token);
  assert.equal(bobDeviceHistory.status, 200);
  assert.equal(bobDeviceHistory.body.messages.some(message => message.id === validSend.body.id && message.deviceEnvelope), true, 'recipient device history returns its own encrypted group envelope');

  const bobRead = await api(`/api/groups/${groupId}/device-read`, bob.token, 'POST', {});
  assert.equal(bobRead.status, 200, 'member can mark its own device group messages as read');
  assert.equal(bobRead.body.readCount, 1, 'device read receipt updates the sender message envelope');
  const repeatedRead = await api(`/api/groups/${groupId}/device-read`, bob.token, 'POST', {});
  assert.equal(repeatedRead.body.readCount, 0, 'repeated device read does not duplicate receipts');

  const lastAdminDemotion = await api(
    `/api/groups/${groupId}/members/${alice.username}`, alice.token, 'PATCH', { role: 'member' }
  );
  assert.equal(lastAdminDemotion.status, 400, 'last admin must not demote themselves');

  const bobSend = await api(`/api/groups/${groupId}/device-messages`, bob.token, 'POST', {
    envelopes: deviceEnvelopes()
  });
  assert.equal(bobSend.status, 201, 'ordinary current member may send a device-enveloped group message');

  const addMember = await api(`/api/groups/${groupId}/members`, alice.token, 'POST', { username: outsider.username });
  assert.equal(addMember.status, 201, 'admin can add a member');
  const blockedAfterMembershipChange = await api(`/api/groups/${groupId}/device-messages`, bob.token, 'POST', {
    envelopes: deviceEnvelopes()
  });
  assert.equal(blockedAfterMembershipChange.status, 409, 'membership change requires a new key and complete device roster');

  const outsiderKey = randomBytes(32).toString('base64url');
  const outsiderEnroll = await api('/api/devices/me/message-key', outsider.token, 'PUT', { publicKey: outsiderKey });
  assert.equal(outsiderEnroll.status, 200, 'new group member enrolls a device message key');
  const updatedRoster = await api(`/api/groups/${groupId}/devices`, alice.token);
  roster = updatedRoster.body.devices;
  const stateAfterAdd = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(stateAfterAdd.body.rotationRequired, true);
  const newEpoch = stateAfterAdd.body.keyEpoch + 1;
  const rotatedAfterAdd = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: newEpoch,
    envelopes: deviceEnvelopes()
  });
  assert.equal(rotatedAfterAdd.status, 200, 'admin rotates group key for all devices after adding a member');
  const outsiderHistoryAfterJoin = await api(`/api/groups/${groupId}/device-messages`, outsider.token);
  assert.equal(outsiderHistoryAfterJoin.body.messages.length, 0, 'new member device does not receive messages from before joining');

  const newcomerOldKey = await api(`/api/groups/${groupId}/device-keys/1`, outsider.token);
  assert.equal(newcomerOldKey.status, 404, 'new member device cannot retrieve historical group epoch keys');

  const leave = await api(`/api/groups/${groupId}/members/${outsider.username}`, outsider.token, 'DELETE');
  assert.equal(leave.status, 200, 'member can leave the group');
  const departedKey = await api(`/api/groups/${groupId}/device-keys/${newEpoch}`, outsider.token);
  assert.equal(departedKey.status, 404, 'departed member cannot retrieve group epoch keys');

  const stateAfterRemoval = await api(`/api/groups/${groupId}/device-keys/current`, alice.token);
  assert.equal(stateAfterRemoval.body.rotationRequired, true);
  roster = (await api(`/api/groups/${groupId}/devices`, alice.token)).body.devices;
  const postRemovalRotation = await api(`/api/groups/${groupId}/device-keys`, alice.token, 'POST', {
    epoch: stateAfterRemoval.body.keyEpoch + 1,
    envelopes: deviceEnvelopes()
  });
  assert.equal(postRemovalRotation.status, 200, 'admin rotates group keys after member departure');
});
