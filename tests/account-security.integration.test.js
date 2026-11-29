import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { randomBytes, randomUUID } from 'node:crypto';

const databaseUrl = process.env.NOVA_TEST_DATABASE_URL;

test('NOVA recovery key lockout and password change policy', { skip: !databaseUrl }, async t => {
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
  assert.equal(ready, true, 'NOVA server did not become ready');

  async function register(label) {
    const username = `${label}_${randomBytes(5).toString('hex')}`;
    const password = `Initial-Password-${randomUUID()}!`;
    const recoveryKey = randomBytes(32).toString('base64');
    const response = await fetch(`${base}/api/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username, password, publicKey: randomBytes(48).toString('base64'),
        deviceId: randomUUID(), deviceName: 'Account security test',
        recoveryKey, recoveryVault: randomBytes(48).toString('base64'),
        passwordVault: randomBytes(48).toString('base64')
      })
    });
    assert.equal(response.status, 201);
    const result = await response.json();
    return { username, password, recoveryKey, token: result.token };
  }

  async function request(path, body, token = '') {
    const response = await fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body)
    });
    return { status: response.status, body: await response.json() };
  }

  const locked = await register('locked');
  for (let attempt = 1; attempt <= 2; attempt++) {
    const result = await request('/api/recovery/verify', { username: locked.username, recoveryKey: randomBytes(32).toString('base64') });
    assert.equal(result.status, 401, `wrong key attempt ${attempt} is rejected but does not yet lock`);
    assert.equal(result.body.attemptsRemaining, 3 - attempt);
  }
  const third = await request('/api/recovery/verify', { username: locked.username, recoveryKey: randomBytes(32).toString('base64') });
  assert.equal(third.status, 429, 'third consecutive wrong key starts the one-hour lock');
  assert.equal(third.body.retryAfter, 3600);
  const whileLocked = await request('/api/recovery/verify', { username: locked.username, recoveryKey: locked.recoveryKey });
  assert.equal(whileLocked.status, 429, 'correct key cannot bypass the active lock');

  const account = await register('password');
  const verified = await request('/api/recovery/verify', { username: account.username, recoveryKey: account.recoveryKey });
  assert.equal(verified.status, 200, 'correct recovery key is accepted');
  assert.ok(verified.body.recoveryVault, 'recovery vault is returned only after server-side key verification');

  const newPassword = `Changed-Password-${randomUUID()}!`;
  const changed = await request('/api/password/change', {
    recoveryKey: account.recoveryKey,
    newPassword,
    passwordVault: randomBytes(64).toString('base64')
  }, account.token);
  assert.equal(changed.status, 200, 'authenticated password change requires and accepts the immutable recovery key');
  assert.match(changed.body.message, /Güvenlik anahtarınız değişmedi/);

  const oldLogin = await fetch(`${base}/api/login`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: account.username, password: account.password, deviceId: randomUUID(), deviceName: 'Old password check' })
  });
  assert.equal(oldLogin.status, 401, 'old password stops working after password change');

  const newLogin = await fetch(`${base}/api/login`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: account.username, password: newPassword, deviceId: randomUUID(), deviceName: 'New password check' })
  });
  assert.equal(newLogin.status, 200, 'new password works after password change');

  const stillSameKey = await request('/api/recovery/verify', { username: account.username, recoveryKey: account.recoveryKey });
  assert.equal(stillSameKey.status, 200, 'password change does not rotate or replace the account recovery key');
});
