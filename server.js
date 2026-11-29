import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { Pool } from 'pg';
import argon2 from 'argon2';
import { randomBytes, createHash, randomUUID } from 'node:crypto';
import { WebSocketServer, WebSocket } from 'ws';
import { z } from 'zod';

const app = express();
const PORT = Number(process.env.PORT || 3000);
if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL ortam değişkeni gerekli.');
const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === 'disable' ? false : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
const hash = value => createHash('sha256').update(value).digest('hex');
const newToken = () => randomBytes(32).toString('base64url');
const sockets = new Map();
const sendToUser = (userId, packet) => { const devices=sockets.get(userId); if(!devices)return; const raw=JSON.stringify(packet); for(const ws of devices.values())if(ws.readyState===WebSocket.OPEN){try{ws.send(raw)}catch{}} };
const sendToDevice = (userId, deviceId, packet) => { const ws=sockets.get(userId)?.get(deviceId); if(ws?.readyState===WebSocket.OPEN){try{ws.send(JSON.stringify(packet))}catch{}} };
const usernameSchema = z.string().trim().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/);
const passwordSchema = z.string().min(12).max(200);
const publicKeySchema = z.string().min(40).max(5000);
const encryptedVaultSchema = z.string().min(40).max(10000);
const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

async function groupHasEnrolledDevices(queryable, groupId) {
  const result = await queryable.query(`SELECT EXISTS(
    SELECT 1 FROM group_members gm JOIN devices d ON d.user_id=gm.user_id
    WHERE gm.group_id=$1 AND d.revoked_at IS NULL AND d.pairing_token_hash IS NULL
      AND d.message_public_key IS NOT NULL
  ) AS enrolled`, [groupId]);
  return result.rows[0].enrolled;
}

async function loadGroupDeviceRoster(queryable, groupId) {
  const result = await queryable.query(`
    SELECT gm.user_id AS "userId",u.username,d.id AS "deviceId",
           d.message_public_key AS "publicKey"
    FROM group_members gm
    JOIN users u ON u.id=gm.user_id
    LEFT JOIN devices d ON d.user_id=gm.user_id
      AND d.revoked_at IS NULL AND d.pairing_token_hash IS NULL
    WHERE gm.group_id=$1
    ORDER BY u.username,d.created_at
  `, [groupId]);
  return result.rows;
}


app.set('trust proxy', 1);
// API responses must never be served from stale browser caches (especially on mobile Safari).
app.set('etag', false);
app.use('/api', (_req, res, next) => { res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private'); res.set('Pragma', 'no-cache'); next(); });
app.use(helmet({ contentSecurityPolicy: false }));
const allowedOrigins = (process.env.ALLOWED_ORIGIN || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({ origin: allowedOrigins.length ? allowedOrigins : false }));
app.use(express.json({ limit: '30mb' }));
app.use('/api', rateLimit({ windowMs: 60_000, limit: 100, standardHeaders: true, legacyHeaders: false }));
// Keep authentication limits separate so a login attempt cannot consume
// the registration or recovery allowance for the same browser/IP.
const loginLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 20, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla giriş denemesi. Lütfen biraz bekleyip tekrar deneyin.' } });
const registerLimiter = rateLimit({ windowMs: 60 * 60_000, limit: 5, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla hesap oluşturma denemesi. Daha sonra tekrar deneyin.' } });
const recoveryLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla kurtarma denemesi. Lütfen biraz bekleyip tekrar deneyin.' } });
const pairingCreateLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 10, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla cihaz eşleştirme isteği. Daha sonra tekrar deneyin.' } });
const pairingCompleteLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 15, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla eşleştirme kodu denemesi. Daha sonra tekrar deneyin.' } });
const mediaUploadLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'Çok fazla medya yükleme isteği. Daha sonra tekrar deneyin.' } });
app.get('/', (req, res) => {

  res.sendFile('index.html', {

    root: process.cwd()

  });

});
async function init() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      public_key TEXT NOT NULL,
      recovery_hash TEXT,
      recovery_vault TEXT,
      password_vault TEXT,
      recovery_failed_attempts INTEGER NOT NULL DEFAULT 0,
      recovery_locked_until TIMESTAMPTZ,
      last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_vault TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS password_vault TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_failed_attempts INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_locked_until TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now();
    CREATE INDEX IF NOT EXISTS users_last_activity_idx ON users(last_activity_at);
    CREATE TABLE IF NOT EXISTS devices (
      id UUID PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL DEFAULT 'NOVA cihazı',
      public_key TEXT NOT NULL,
      device_public_key TEXT,
      pairing_token_hash TEXT,
      pairing_expires_at TIMESTAMPTZ,
      pairing_envelope TEXT,
      paired_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      revoked_at TIMESTAMPTZ,
      UNIQUE(user_id,id)
    );
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_public_key TEXT;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS pairing_token_hash TEXT;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS pairing_expires_at TIMESTAMPTZ;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS pairing_envelope TEXT;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS paired_at TIMESTAMPTZ;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS message_public_key TEXT;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS message_key_version INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE devices ADD COLUMN IF NOT EXISTS message_key_created_at TIMESTAMPTZ;
    CREATE INDEX IF NOT EXISTS devices_message_keys_active_idx ON devices(user_id,id) WHERE revoked_at IS NULL AND message_public_key IS NOT NULL;

    CREATE UNIQUE INDEX IF NOT EXISTS devices_pairing_token_idx ON devices(pairing_token_hash) WHERE pairing_token_hash IS NOT NULL;
    CREATE INDEX IF NOT EXISTS devices_user_active_idx ON devices(user_id,last_seen_at DESC) WHERE revoked_at IS NULL;
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      device_id UUID REFERENCES devices(id) ON DELETE CASCADE
    );
    ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device_id UUID REFERENCES devices(id) ON DELETE CASCADE;
    CREATE TABLE IF NOT EXISTS messages (
      id UUID PRIMARY KEY,
      sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      sender_ciphertext TEXT,
      delivered_at TIMESTAMPTZ,
      read_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS sender_ciphertext TEXT;
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;
    CREATE INDEX IF NOT EXISTS messages_unread_idx ON messages(recipient_id, read_at) WHERE read_at IS NULL;
    CREATE INDEX IF NOT EXISTS messages_recipient_idx ON messages(recipient_id, created_at);
    CREATE INDEX IF NOT EXISTS messages_sender_idx ON messages(sender_id, created_at);
    CREATE TABLE IF NOT EXISTS message_device_envelopes (
      message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
      device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      recipient_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      delivered_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY(message_id,device_id)
    );
    CREATE INDEX IF NOT EXISTS message_device_envelopes_device_idx ON message_device_envelopes(device_id,created_at);
    CREATE TABLE IF NOT EXISTS encrypted_attachments (
      id UUID PRIMARY KEY,
      uploader_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext BYTEA NOT NULL,
      mime_type TEXT NOT NULL,
      byte_size INTEGER NOT NULL CHECK (byte_size > 0 AND byte_size <= 7340048),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS message_attachments (
      message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
      attachment_id UUID NOT NULL REFERENCES encrypted_attachments(id) ON DELETE CASCADE,
      PRIMARY KEY(message_id,attachment_id)
    );
    CREATE INDEX IF NOT EXISTS message_attachments_attachment_idx ON message_attachments(attachment_id);

    ALTER TABLE message_device_envelopes ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS chat_groups (
      id UUID PRIMARY KEY,
      name TEXT NOT NULL CHECK (char_length(name) BETWEEN 2 AND 60),
      created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      key_epoch INTEGER NOT NULL DEFAULT 0 CHECK (key_epoch >= 0),
      key_rotation_required BOOLEAN NOT NULL DEFAULT TRUE
    );
    ALTER TABLE chat_groups ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE chat_groups ADD COLUMN IF NOT EXISTS key_rotation_required BOOLEAN NOT NULL DEFAULT TRUE;
    CREATE TABLE IF NOT EXISTS group_key_envelopes (
      group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
      epoch INTEGER NOT NULL CHECK (epoch > 0),
      recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY(group_id,epoch,recipient_id)
    );
    CREATE TABLE IF NOT EXISTS group_members (
      group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin','member')),
      joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY(group_id,user_id)
    );
    CREATE TABLE IF NOT EXISTS group_messages (
      id UUID PRIMARY KEY,
      group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
      sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    ALTER TABLE group_messages ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS group_message_envelopes (
      message_id UUID NOT NULL REFERENCES group_messages(id) ON DELETE CASCADE,
      recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      delivered_at TIMESTAMPTZ,
      read_at TIMESTAMPTZ,
      PRIMARY KEY(message_id,recipient_id)
    );
    CREATE TABLE IF NOT EXISTS group_device_key_envelopes (
      group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
      epoch INTEGER NOT NULL CHECK (epoch > 0),
      device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      recipient_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY(group_id,epoch,device_id)
    );
    CREATE TABLE IF NOT EXISTS group_device_message_envelopes (
      message_id UUID NOT NULL REFERENCES group_messages(id) ON DELETE CASCADE,
      device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      recipient_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      delivered_at TIMESTAMPTZ,
      read_at TIMESTAMPTZ,
      PRIMARY KEY(message_id,device_id)
    );
    CREATE INDEX IF NOT EXISTS group_device_key_recipient_idx ON group_device_key_envelopes(group_id,recipient_user_id,epoch);
    CREATE INDEX IF NOT EXISTS group_device_message_recipient_idx ON group_device_message_envelopes(recipient_user_id,device_id,message_id);
    CREATE INDEX IF NOT EXISTS group_members_user_idx ON group_members(user_id,group_id);
    CREATE INDEX IF NOT EXISTS group_messages_group_idx ON group_messages(group_id,created_at);
    CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  `);
}

async function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!token) return res.status(401).json({ error: 'Oturum gerekli.' });
    const q = await db.query(
      `SELECT u.id,u.username,u.public_key AS "publicKey" FROM sessions s JOIN users u ON u.id=s.user_id
       WHERE s.token_hash=$1 AND s.expires_at>now() AND (s.device_id IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id=s.device_id AND d.user_id=u.id AND d.revoked_at IS NULL))`, [hash(token)]
    );
    if (!q.rowCount) return res.status(401).json({ error: 'Oturum geçersiz veya süresi dolmuş.' });
    req.user = q.rows[0];
    req.token = token;
    const device=await db.query('SELECT device_id FROM sessions WHERE token_hash=$1',[hash(token)]);
    req.deviceId=device.rows[0]?.device_id||null;
    // Track real account activity without writing on every polling request.
    await db.query("UPDATE users SET last_activity_at=now() WHERE id=$1 AND last_activity_at < now()-interval '5 minutes'", [req.user.id]);
    next();
  } catch (error) { next(error); }
}

app.get('/api/health', asyncRoute(async (_req, res) => {
  await db.query('SELECT 1');
  res.json({ ok: true, service: 'nova-api', database: 'connected' });
}));

app.post('/api/register', registerLimiter, asyncRoute(async (req, res) => {
  const data = z.object({
    username: usernameSchema,
    password: passwordSchema,
    publicKey: publicKeySchema,
    deviceId:z.string().uuid(),deviceName:z.string().trim().min(1).max(80).default('NOVA cihazı'),
    recoveryKey: z.string().min(35).max(100),
    recoveryVault: encryptedVaultSchema,
    passwordVault: encryptedVaultSchema
  }).parse(req.body);
  const id = randomUUID();
  const passwordHash = await argon2.hash(data.password, { type: argon2.argon2id });
  const recoveryHash = await argon2.hash(data.recoveryKey, { type: argon2.argon2id });
  const token = newToken();
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO users(id,username,password_hash,public_key,recovery_hash,recovery_vault,password_vault)
       VALUES($1,$2,$3,$4,$5,$6,$7)`,
      [id, data.username.toLowerCase(), passwordHash, data.publicKey, recoveryHash, data.recoveryVault, data.passwordVault]
    );
    await client.query('INSERT INTO devices(id,user_id,name,public_key) VALUES($1,$2,$3,$4)',[data.deviceId,id,data.deviceName,data.publicKey]);
    await client.query('INSERT INTO sessions(token_hash,user_id,expires_at,device_id) VALUES($1,$2,now()+interval \'30 days\',$3)', [hash(token), id,data.deviceId]);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') return res.status(409).json({ error: 'Bu kullanıcı adı alınmış.' });
    throw error;
  } finally { client.release(); }
  res.status(201).json({ token, user: { id, username: data.username.toLowerCase(), publicKey: data.publicKey } });
}));

app.post('/api/login', loginLimiter, asyncRoute(async (req, res) => {
  const data = z.object({ username: usernameSchema, password: passwordSchema, deviceId:z.string().uuid(),deviceName:z.string().trim().min(1).max(80).default('NOVA cihazı') }).parse(req.body);
  const q = await db.query('SELECT * FROM users WHERE username=$1', [data.username.toLowerCase()]);
  if (!q.rowCount || !(await argon2.verify(q.rows[0].password_hash, data.password))) {
    return res.status(401).json({ error: 'Kullanıcı adı veya şifre hatalı.' });
  }
  const user = q.rows[0], token = newToken(), client = await db.connect();
  await db.query('UPDATE users SET last_activity_at=now() WHERE id=$1', [user.id]);
  try {
    await client.query('BEGIN');
    const existing = await client.query('SELECT user_id,revoked_at FROM devices WHERE id=$1 FOR UPDATE', [data.deviceId]);
    if (existing.rowCount && existing.rows[0].user_id !== user.id) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Bu cihaz kimliği başka bir hesaba bağlı.' });
    }
    if (existing.rowCount && existing.rows[0].revoked_at) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Bu cihaz iptal edilmiş. Yeni bir cihaz kaydı oluşturmanız gerekiyor.' });
    }
    if (existing.rowCount) {
      await client.query('UPDATE devices SET name=$1,last_seen_at=now() WHERE id=$2 AND user_id=$3', [data.deviceName,data.deviceId,user.id]);
    } else {
      await client.query('INSERT INTO devices(id,user_id,name,public_key) VALUES($1,$2,$3,$4)', [data.deviceId,user.id,data.deviceName,user.public_key]);
    }
    await client.query('INSERT INTO sessions(token_hash,user_id,expires_at,device_id) VALUES($1,$2,now()+interval \'30 days\',$3)', [hash(token), user.id,data.deviceId]);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
  res.json({ token, user: { id: user.id, username: user.username, publicKey: user.public_key }, passwordVault: user.password_vault });
}));

async function verifyRecoveryKeyInTransaction(client, username, recoveryKey) {
  const result = await client.query(
    'SELECT id,username,public_key,recovery_hash,recovery_vault,recovery_failed_attempts,recovery_locked_until FROM users WHERE username=$1 FOR UPDATE',
    [username.toLowerCase()]
  );
  if (!result.rowCount || !result.rows[0].recovery_hash) return { status: 404 };
  const user = result.rows[0];
  const lockedUntil = user.recovery_locked_until ? new Date(user.recovery_locked_until) : null;
  if (lockedUntil && lockedUntil.getTime() > Date.now()) {
    return { status: 429, retryAfter: Math.max(1, Math.ceil((lockedUntil.getTime() - Date.now()) / 1000)) };
  }
  const valid = await argon2.verify(user.recovery_hash, recoveryKey);
  if (!valid) {
    const attempts = Number(user.recovery_failed_attempts || 0) + 1;
    if (attempts >= 3) {
      await client.query(
        "UPDATE users SET recovery_failed_attempts=0,recovery_locked_until=now()+interval '1 hour' WHERE id=$1",
        [user.id]
      );
      return { status: 429, retryAfter: 3600, locked: true };
    }
    await client.query('UPDATE users SET recovery_failed_attempts=$1 WHERE id=$2', [attempts, user.id]);
    return { status: 401, remaining: 3 - attempts };
  }
  await client.query(
    'UPDATE users SET recovery_failed_attempts=0,recovery_locked_until=NULL WHERE id=$1',
    [user.id]
  );
  return { status: 200, user };
}

app.post('/api/recovery/verify', recoveryLimiter, asyncRoute(async (req, res) => {
  const data = z.object({ username: usernameSchema, recoveryKey: z.string().min(35).max(100) }).parse(req.body);
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const checked = await verifyRecoveryKeyInTransaction(client, data.username, data.recoveryKey);
    await client.query('COMMIT');
    if (checked.status === 404) return res.status(404).json({ error: 'Kurtarma kaydı bulunamadı.' });
    if (checked.status === 401) return res.status(401).json({ error: 'Güvenlik anahtarı yanlış.', attemptsRemaining: checked.remaining });
    if (checked.status === 429) return res.status(429).json({ error: 'Güvenlik anahtarı üç kez yanlış girildi. Bir saat sonra tekrar deneyin.', retryAfter: checked.retryAfter });
    res.json({ recoveryVault: checked.user.recovery_vault });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}));

app.post('/api/recover', recoveryLimiter, asyncRoute(async (req, res) => {
  const data = z.object({
    username: usernameSchema,
    recoveryKey: z.string().min(35).max(100),
    newPassword: passwordSchema,
    passwordVault: encryptedVaultSchema,
    deviceId: z.string().uuid(),
    deviceName: z.string().trim().min(1).max(80).default('NOVA cihazı')
  }).parse(req.body);
  const passwordHash = await argon2.hash(data.newPassword, { type: argon2.argon2id });
  const token = newToken();
  const client = await db.connect();
  let revokedIds = [];
  let recoveredUser = null;
  try {
    await client.query('BEGIN');
    const checked = await verifyRecoveryKeyInTransaction(client, data.username, data.recoveryKey);
    if (checked.status !== 200) {
      await client.query('COMMIT');
      if (checked.status === 404) return res.status(404).json({ error: 'Kurtarma kaydı bulunamadı.' });
      if (checked.status === 401) return res.status(401).json({ error: 'Güvenlik anahtarı yanlış.', attemptsRemaining: checked.remaining });
      return res.status(429).json({ error: 'Güvenlik anahtarı üç kez yanlış girildi. Bir saat sonra tekrar deneyin.', retryAfter: checked.retryAfter });
    }
    const user = checked.user;
    recoveredUser = user;
    const existing = await client.query('SELECT user_id,revoked_at FROM devices WHERE id=$1 FOR UPDATE', [data.deviceId]);
    if (existing.rowCount && existing.rows[0].user_id !== user.id) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Bu cihaz kimliği başka bir hesaba bağlı.' });
    }
    if (existing.rowCount && existing.rows[0].revoked_at) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Bu cihaz iptal edilmiş. Kurtarma için yeni bir cihaz kaydı oluşturun.' });
    }
    const revokedDevices = await client.query(
      'UPDATE devices SET revoked_at=now() WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL RETURNING id',
      [user.id, data.deviceId]
    );
    revokedIds = revokedDevices.rows.map(row => row.id);
    if (revokedIds.length) {
      await client.query('DELETE FROM message_device_envelopes WHERE device_id=ANY($1::uuid[])', [revokedIds]);
      await client.query('DELETE FROM group_device_key_envelopes WHERE device_id=ANY($1::uuid[])', [revokedIds]);
      await client.query('DELETE FROM group_device_message_envelopes WHERE device_id=ANY($1::uuid[])', [revokedIds]);
    }
    await client.query(`UPDATE chat_groups SET key_epoch=key_epoch+1,key_rotation_required=TRUE
      WHERE EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id=chat_groups.id AND gm.user_id=$1)`, [user.id]);
    await client.query('UPDATE users SET password_hash=$1,password_vault=$2,last_activity_at=now() WHERE id=$3', [passwordHash, data.passwordVault, user.id]);
    await client.query('DELETE FROM sessions WHERE user_id=$1', [user.id]);
    if (existing.rowCount) {
      await client.query('UPDATE devices SET name=$1,last_seen_at=now() WHERE id=$2 AND user_id=$3', [data.deviceName,data.deviceId,user.id]);
    } else {
      await client.query('INSERT INTO devices(id,user_id,name,public_key) VALUES($1,$2,$3,$4)', [data.deviceId,user.id,data.deviceName,user.public_key]);
    }
    await client.query('INSERT INTO sessions(token_hash,user_id,expires_at,device_id) VALUES($1,$2,now()+interval \'30 days\',$3)', [hash(token), user.id, data.deviceId]);
    await client.query('COMMIT');
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
  const userSockets = sockets.get(recoveredUser.id);
  for (const deviceId of revokedIds) {
    const oldSocket = userSockets?.get(deviceId);
    if (oldSocket) oldSocket.close(4001, 'Account recovered');
    userSockets?.delete(deviceId);
  }
  res.json({ token, user: { id: recoveredUser.id, username: recoveredUser.username, publicKey: recoveredUser.public_key }, recoveryVault: recoveredUser.recovery_vault, passwordVault: data.passwordVault });
}));

app.post('/api/password/change', auth, recoveryLimiter, asyncRoute(async (req, res) => {
  const data = z.object({
    recoveryKey: z.string().min(35).max(100),
    newPassword: passwordSchema,
    passwordVault: encryptedVaultSchema
  }).parse(req.body);
  const passwordHash = await argon2.hash(data.newPassword, { type: argon2.argon2id });
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const checked = await verifyRecoveryKeyInTransaction(client, req.user.username, data.recoveryKey);
    if (checked.status !== 200) {
      await client.query('COMMIT');
      if (checked.status === 404) return res.status(404).json({ error: 'Hesap bulunamadı.' });
      if (checked.status === 401) return res.status(401).json({ error: 'Güvenlik anahtarı yanlış.', attemptsRemaining: checked.remaining });
      return res.status(429).json({ error: 'Güvenlik anahtarı üç kez yanlış girildi. Bir saat sonra tekrar deneyin.', retryAfter: checked.retryAfter });
    }
    await client.query(
      'UPDATE users SET password_hash=$1,password_vault=$2,last_activity_at=now() WHERE id=$3',
      [passwordHash, data.passwordVault, req.user.id]
    );
    await client.query('DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2', [req.user.id, hash(req.token)]);
    await client.query('COMMIT');
    res.json({ ok: true, message: 'Parola güncellendi. Güvenlik anahtarınız değişmedi.' });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}));

// Device pairing: the server relays only a sealed-box envelope; it never receives a plaintext account key.
app.post('/api/devices/pairing',pairingCreateLimiter,auth,asyncRoute(async(req,res)=>{
 const data=z.object({deviceId:z.string().uuid(),deviceName:z.string().trim().min(1).max(80),devicePublicKey:publicKeySchema}).parse(req.body);
 if(data.deviceId===req.deviceId)return res.status(400).json({error:'Bu cihaz zaten bağlı.'});
 const token=newToken();
 const q=await db.query(`INSERT INTO devices(id,user_id,name,public_key,device_public_key,pairing_token_hash,pairing_expires_at)
 VALUES($1,$2,$3,$4,$5,$6,now()+interval '10 minutes')
 ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,device_public_key=EXCLUDED.device_public_key,pairing_token_hash=EXCLUDED.pairing_token_hash,pairing_expires_at=EXCLUDED.pairing_expires_at,pairing_envelope=NULL,paired_at=NULL,revoked_at=NULL,last_seen_at=now()
 WHERE devices.user_id=EXCLUDED.user_id AND devices.id<>$7
 RETURNING id`,[data.deviceId,req.user.id,data.deviceName,req.user.publicKey,data.devicePublicKey,hash(token),req.deviceId]);
 if(!q.rowCount)return res.status(409).json({error:'Cihaz kimliği kullanılamıyor.'});
 res.status(201).json({deviceId:data.deviceId,pairingToken:token,expiresIn:600});
}));
app.get('/api/devices/pairing/pending',auth,asyncRoute(async(req,res)=>{
 const q=await db.query(`SELECT id,name,device_public_key AS "devicePublicKey",created_at AS "createdAt",pairing_expires_at AS "expiresAt"
 FROM devices WHERE user_id=$1 AND revoked_at IS NULL AND pairing_token_hash IS NOT NULL AND pairing_expires_at>now()
 ORDER BY created_at DESC`,[req.user.id]);
 res.json({requests:q.rows});
}));
app.delete('/api/devices/pairing/:id',auth,asyncRoute(async(req,res)=>{
 const result=await db.query(`UPDATE devices SET pairing_token_hash=NULL,pairing_expires_at=NULL,pairing_envelope=NULL,paired_at=NULL,device_public_key=NULL,revoked_at=now()
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND pairing_token_hash IS NOT NULL RETURNING id`,[req.params.id,req.user.id]);
 if(!result.rowCount)return res.status(404).json({error:'İptal edilebilir bekleyen eşleştirme isteği bulunamadı.'});
 res.json({ok:true});
}));
app.post('/api/devices/pairing/:id/approve',auth,asyncRoute(async(req,res)=>{
 const data=z.object({envelope:z.string().min(20).max(20000)}).parse(req.body);
 const result=await db.query(`UPDATE devices SET pairing_envelope=$1,paired_at=now(),last_seen_at=now()
 WHERE id=$2 AND user_id=$3 AND revoked_at IS NULL AND pairing_token_hash IS NOT NULL AND pairing_expires_at>now() AND pairing_envelope IS NULL
 RETURNING id`,[data.envelope,req.params.id,req.user.id]);
 if(!result.rowCount)return res.status(404).json({error:'Eşleştirme isteği bulunamadı veya süresi doldu.'});
 res.json({ok:true});
}));
app.post('/api/devices/pairing/:id/complete',pairingCompleteLimiter,asyncRoute(async(req,res)=>{
 const data=z.object({pairingToken:z.string().min(30).max(100)}).parse(req.body);
 const client=await db.connect();
 try{
  await client.query('BEGIN');
  const q=await client.query(`SELECT d.id,d.user_id,d.public_key,d.pairing_envelope,u.username FROM devices d JOIN users u ON u.id=d.user_id
   WHERE d.id=$1 AND pairing_token_hash=$2 AND pairing_expires_at>now() AND paired_at IS NOT NULL AND pairing_envelope IS NOT NULL AND revoked_at IS NULL FOR UPDATE`,[req.params.id,hash(data.pairingToken)]);
  if(!q.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Eşleştirme onayı bulunamadı veya süresi doldu.'});}
  const d=q.rows[0],sessionToken=newToken();
  await client.query('UPDATE devices SET pairing_token_hash=NULL,pairing_expires_at=NULL,pairing_envelope=NULL WHERE id=$1',[d.id]);
  await client.query('INSERT INTO sessions(token_hash,user_id,expires_at,device_id) VALUES($1,$2,now()+interval \'30 days\',$3)',[hash(sessionToken),d.user_id,d.id]);
  await client.query('COMMIT');
  res.json({token:sessionToken,user:{id:d.user_id,username:d.username,publicKey:d.public_key},envelope:d.pairing_envelope,deviceId:d.id});
 }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.get('/api/devices',auth,asyncRoute(async(req,res)=>{
 const q=await db.query(`SELECT id,name,created_at AS "createdAt",last_seen_at AS "lastSeenAt",id=$2 AS current
 FROM devices WHERE user_id=$1 AND revoked_at IS NULL ORDER BY last_seen_at DESC`,[req.user.id,req.deviceId]);
 res.json({devices:q.rows});
}));
app.delete('/api/devices/:id',auth,asyncRoute(async(req,res)=>{
 if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
 if(req.params.id===req.deviceId)return res.status(400).json({error:'Aktif cihazınızı buradan kaldıramazsınız.'});
 const client=await db.connect();
 try{
  await client.query('BEGIN');
  const removed=await client.query('UPDATE devices SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL RETURNING id',[req.params.id,req.user.id]);
  if(!removed.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Aktif cihaz bulunamadı.'});}
  await client.query('DELETE FROM sessions WHERE device_id=$1',[req.params.id]);
  await client.query('DELETE FROM message_device_envelopes WHERE device_id=$1',[req.params.id]);
  await client.query('DELETE FROM group_device_key_envelopes WHERE device_id=$1',[req.params.id]);
  await client.query('DELETE FROM group_device_message_envelopes WHERE device_id=$1',[req.params.id]);
  await client.query(`UPDATE chat_groups SET key_epoch=key_epoch+1,key_rotation_required=TRUE
    WHERE EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id=chat_groups.id AND gm.user_id=$1)`,[req.user.id]);
  await client.query('COMMIT');
  const socketsForUser=sockets.get(req.user.id);const old=socketsForUser?.get(req.params.id);if(old)old.close(4001,'Device revoked');socketsForUser?.delete(req.params.id);
  res.json({ok:true});
 }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.get('/api/me', auth, (req, res) => res.json(req.user));
app.post('/api/keys/password-vault', auth, asyncRoute(async (req, res) => {
  const data = z.object({ passwordVault: encryptedVaultSchema }).parse(req.body);
  await db.query('UPDATE users SET password_vault=$1 WHERE id=$2', [data.passwordVault, req.user.id]);
  res.json({ ok: true });
}));
app.post('/api/logout', auth, asyncRoute(async (req, res) => {
  await db.query('DELETE FROM sessions WHERE token_hash=$1', [hash(req.token)]);
  res.json({ ok: true });
}));
// Device message-key enrollment. This key is deliberately separate from the one-time pairing key and the legacy account key.
const deviceMessagePublicKeySchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/, 'Geçersiz cihaz açık anahtarı.');
app.put('/api/devices/me/message-key', auth, asyncRoute(async (req, res) => {
  if (!req.deviceId) return res.status(400).json({ error: 'Bu oturum bir cihaza bağlı değil.' });
  const data = z.object({ publicKey: deviceMessagePublicKeySchema, version: z.literal(1).default(1) }).parse(req.body);
  if (Buffer.from(data.publicKey, 'base64url').length !== 32) return res.status(400).json({ error: 'Cihaz açık anahtarı 32 bayt olmalıdır.' });
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const prior = await client.query(
      'SELECT message_public_key FROM devices WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND pairing_token_hash IS NULL FOR UPDATE',
      [req.deviceId, req.user.id]
    );
    if (!prior.rowCount) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Etkin cihaz kaydı bulunamadı.' }); }
    if (prior.rows[0].message_public_key && prior.rows[0].message_public_key !== data.publicKey) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Bu cihazda zaten başka bir mesaj anahtarı kayıtlı. Anahtar değiştirme işlemi ayrı onay gerektirir.' });
    }
    const result = await client.query(`
      UPDATE devices SET message_public_key=COALESCE(message_public_key,$1),
        message_key_version=1,
        message_key_created_at=COALESCE(message_key_created_at,now())
      WHERE id=$2 AND user_id=$3 AND revoked_at IS NULL AND pairing_token_hash IS NULL
      RETURNING message_public_key AS "publicKey",message_key_version AS version,message_key_created_at AS "createdAt"
    `, [data.publicKey, req.deviceId, req.user.id]);
    if (!prior.rows[0].message_public_key) {
      await client.query(`UPDATE chat_groups SET key_epoch=key_epoch+1,key_rotation_required=TRUE
        WHERE EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id=chat_groups.id AND gm.user_id=$1)`, [req.user.id]);
    }
    await client.query('COMMIT');
    res.json({ key: result.rows[0] });
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
}));
app.get('/api/users/:username/devices', auth, asyncRoute(async (req, res) => {
  const username = usernameSchema.parse(req.params.username).toLowerCase();
  const owner = await db.query('SELECT id FROM users WHERE username=$1', [username]);
  if (!owner.rowCount) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  const q = await db.query(`
    SELECT id,name,message_public_key AS "publicKey",message_key_version AS "version",
           message_key_created_at AS "createdAt"
    FROM devices
    WHERE user_id=$1 AND revoked_at IS NULL AND pairing_token_hash IS NULL
    ORDER BY created_at ASC
  `, [owner.rows[0].id]);
  res.json({ devices: q.rows });
}));
app.get('/api/users/:username', auth, asyncRoute(async (req, res) => {
  const username = usernameSchema.parse(req.params.username).toLowerCase();
  const q = await db.query('SELECT username,public_key AS "publicKey" FROM users WHERE username=$1', [username]);
  if (!q.rowCount) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  res.json(q.rows[0]);
}));
app.get('/api/conversations', auth, asyncRoute(async (req, res) => {
  const q = await db.query(
    `SELECT peer.username AS "username", latest.created_at AS "createdAt",
            COALESCE(latest_env.ciphertext,CASE WHEN latest.sender_id=$1 THEN latest.sender_ciphertext ELSE latest.ciphertext END) AS ciphertext,
            (latest_env.ciphertext IS NOT NULL) AS "deviceEnvelope",
            CASE WHEN latest.sender_id=$1 THEN true ELSE false END AS mine,
            COALESCE(unread.count,0)::int AS unread
     FROM (
       SELECT DISTINCT CASE WHEN sender_id=$1 THEN recipient_id ELSE sender_id END AS peer_id
       FROM messages WHERE sender_id=$1 OR recipient_id=$1
     ) peers
     JOIN users peer ON peer.id=peers.peer_id
     JOIN LATERAL (
       SELECT id,sender_id,ciphertext,sender_ciphertext,created_at
       FROM messages
       WHERE (sender_id=$1 AND recipient_id=peers.peer_id) OR (sender_id=peers.peer_id AND recipient_id=$1)
       ORDER BY created_at DESC LIMIT 1
     ) latest ON true
     LEFT JOIN message_device_envelopes latest_env ON latest_env.message_id=latest.id AND latest_env.device_id=$2
     LEFT JOIN LATERAL (
       SELECT count(*) AS count FROM messages
       WHERE sender_id=peers.peer_id AND recipient_id=$1 AND read_at IS NULL
     ) unread ON true
     ORDER BY latest.created_at DESC LIMIT 100`, [req.user.id, req.deviceId]
  );
  res.json({ conversations: q.rows });
}));
app.get('/api/conversations/:username/messages', auth, asyncRoute(async (req, res) => {
  const username = usernameSchema.parse(req.params.username).toLowerCase();
  const peer = await db.query('SELECT id FROM users WHERE username=$1', [username]);
  if (!peer.rowCount) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  const q = await db.query(
    `SELECT m.id, CASE WHEN env.ciphertext IS NOT NULL THEN env.ciphertext ELSE CASE WHEN m.sender_id=$1 THEN m.sender_ciphertext ELSE m.ciphertext END END AS ciphertext,
            (env.ciphertext IS NOT NULL) AS "deviceEnvelope",
            CASE WHEN m.sender_id=$1 THEN true ELSE false END AS mine,
            CASE WHEN m.sender_id=$1 THEN $2 ELSE $3 END AS "from",
            m.created_at AS "createdAt", m.delivered_at AS "deliveredAt", m.read_at AS "readAt"
     FROM messages m
     LEFT JOIN message_device_envelopes env ON env.message_id=m.id AND env.device_id=$5
     WHERE ((m.sender_id=$1 AND m.recipient_id=$4) OR (m.sender_id=$4 AND m.recipient_id=$1))
       AND (m.ciphertext<>'NOVA_DEVICE_ENVELOPES_V1' OR env.ciphertext IS NOT NULL)
     ORDER BY m.created_at DESC LIMIT 200`,
    [req.user.id, req.user.username, username, peer.rows[0].id, req.deviceId]
  );
  res.json({ messages: q.rows.reverse() });
}));
app.get('/api/messages/pending', auth, asyncRoute(async (req, res) => {
  const q = await db.query(
    `SELECT m.id,u.username AS sender,COALESCE(env.ciphertext,m.ciphertext) AS ciphertext,m.created_at AS "createdAt",(env.ciphertext IS NOT NULL) AS "deviceEnvelope"
     FROM messages m JOIN users u ON u.id=m.sender_id
     LEFT JOIN message_device_envelopes env ON env.message_id=m.id AND env.device_id=$2
     WHERE m.recipient_id=$1 AND ((env.ciphertext IS NOT NULL AND env.delivered_at IS NULL) OR (env.ciphertext IS NULL AND m.delivered_at IS NULL AND m.ciphertext<>'NOVA_DEVICE_ENVELOPES_V1'))
     ORDER BY m.created_at ASC LIMIT 200`, [req.user.id, req.deviceId]
  );
  res.json({ messages: q.rows });
}));
// Device-envelope message submission. The server validates complete sender/recipient device coverage and stores ciphertext only.
app.post('/api/messages/device-envelopes', auth, asyncRoute(async (req, res) => {
  if (!req.deviceId) return res.status(400).json({ error: 'Bu oturum bir cihaza bağlı değil.' });
  const envelopeSchema = z.object({
    deviceId: z.string().uuid(),
    ciphertext: z.string().min(40).max(13000000)
  });
  const data = z.object({
    to: usernameSchema,
    recipientEnvelopes: z.array(envelopeSchema).min(1).max(50),
    senderEnvelopes: z.array(envelopeSchema).min(1).max(50),
    attachmentIds: z.array(z.string().uuid()).max(5).default([])
  }).parse(req.body);
  const recipient = await db.query('SELECT id FROM users WHERE username=$1', [data.to.toLowerCase()]);
  if (!recipient.rowCount) return res.status(404).json({ error: 'Alıcı bulunamadı.' });
  if (recipient.rows[0].id === req.user.id) return res.status(400).json({ error: 'Kendinize mesaj gönderemezsiniz.' });
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const senderDevices = await client.query(`
      SELECT id,message_public_key FROM devices WHERE user_id=$1 AND revoked_at IS NULL AND pairing_token_hash IS NULL
      ORDER BY id FOR SHARE
    `, [req.user.id]);
    const recipientDevices = await client.query(`
      SELECT id,message_public_key FROM devices WHERE user_id=$1 AND revoked_at IS NULL AND pairing_token_hash IS NULL
      ORDER BY id FOR SHARE
    `, [recipient.rows[0].id]);
    const uniqueIds = list => new Set(list.map(x => x.deviceId));
    const senderIds = uniqueIds(data.senderEnvelopes), recipientIds = uniqueIds(data.recipientEnvelopes);
    if (senderDevices.rows.some(x=>!x.message_public_key) || recipientDevices.rows.some(x=>!x.message_public_key)) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Gönderenin veya alıcının etkin cihazlarından birinde henüz mesaj anahtarı yok. Önce tüm cihazları eşleştirip anahtar kaydını tamamlayın.' });
    }
    const expectedSender = senderDevices.rows.map(x => x.id).sort();
    const expectedRecipient = recipientDevices.rows.map(x => x.id).sort();
    const suppliedSender = [...senderIds].sort(), suppliedRecipient = [...recipientIds].sort();
    if (senderIds.size !== data.senderEnvelopes.length || recipientIds.size !== data.recipientEnvelopes.length ||
        expectedSender.length !== suppliedSender.length || expectedSender.some((id,i)=>id!==suppliedSender[i]) ||
        expectedRecipient.length !== suppliedRecipient.length || expectedRecipient.some((id,i)=>id!==suppliedRecipient[i]) ||
        !senderIds.has(req.deviceId)) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Etkin cihaz anahtarları değişti veya zarf listesi eksik. Cihaz listesini yenileyip tekrar deneyin.' });
    }
    if (new Set(data.attachmentIds).size !== data.attachmentIds.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Aynı medya eki birden fazla kez gönderilemez.' });
    }
    if (data.attachmentIds.length) {
      const owned = await client.query(
        'SELECT id FROM encrypted_attachments WHERE id=ANY($1::uuid[]) AND uploader_id=$2 FOR SHARE',
        [data.attachmentIds, req.user.id]
      );
      if (owned.rowCount !== data.attachmentIds.length) {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'Medya eki bulunamadı veya bu cihazın hesabına ait değil.' });
      }
    }
    const id = randomUUID();
    const saved = await client.query(
      "INSERT INTO messages(id,sender_id,recipient_id,ciphertext,sender_ciphertext) VALUES($1,$2,$3,'NOVA_DEVICE_ENVELOPES_V1',NULL) RETURNING created_at",
      [id, req.user.id, recipient.rows[0].id]
    );
    const allEnvelopes = [
      ...data.recipientEnvelopes.map(x=>({...x,userId:recipient.rows[0].id})),
      ...data.senderEnvelopes.map(x=>({...x,userId:req.user.id}))
    ];
    for (const envelope of allEnvelopes) {
      await client.query(
        'INSERT INTO message_device_envelopes(message_id,device_id,recipient_user_id,ciphertext) VALUES($1,$2,$3,$4)',
        [id,envelope.deviceId,envelope.userId,envelope.ciphertext]
      );
    }
    for (const attachmentId of data.attachmentIds) {
      await client.query('INSERT INTO message_attachments(message_id,attachment_id) VALUES($1,$2)', [id, attachmentId]);
    }
    await client.query('COMMIT');
    for (const envelope of allEnvelopes) {
      const targetUserId = envelope.userId;
      const target = sockets.get(targetUserId)?.get(envelope.deviceId);
      if (target?.readyState === WebSocket.OPEN) {
        try { target.send(JSON.stringify({type:'message',id,from:req.user.username,to:data.to.toLowerCase(),ciphertext:envelope.ciphertext,deviceEnvelope:true,mine:targetUserId===req.user.id,attachmentIds:data.attachmentIds,createdAt:saved.rows[0].created_at})); } catch {}
      }
    }
    res.status(201).json({ id, createdAt: saved.rows[0].created_at, deviceEnvelope: true, attachmentIds: data.attachmentIds });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}));
// Encrypted media is uploaded once as opaque bytes. Its decryption key belongs inside device envelopes only.
app.post('/api/media/encrypted', mediaUploadLimiter, auth, asyncRoute(async (req, res) => {
  if (!req.deviceId) return res.status(400).json({ error: 'Bu oturum bir cihaza bağlı değil.' });
  const data = z.object({
    id: z.string().uuid(),
    ciphertext: z.string().min(24).max(9800000),
    mimeType: z.string().trim().min(3).max(120)
  }).parse(req.body);
  if (!data.mimeType.includes('/') || !/^[a-zA-Z0-9.+\/-]+$/.test(data.mimeType) ||
      !/^(image|video|application|audio|text)\//i.test(data.mimeType)) {
    return res.status(400).json({ error: 'Desteklenmeyen medya türü.' });
  }
  const encryptedBytes = Buffer.from(data.ciphertext, 'base64');
  const maxEncryptedBytes = 7 * 1024 * 1024 + 16;
  if (!encryptedBytes.length || encryptedBytes.length > maxEncryptedBytes ||
      encryptedBytes.toString('base64') !== data.ciphertext) {
    return res.status(413).json({ error: 'Şifreli dosya boyutu veya Base64 biçimi geçersiz.' });
  }
  const id = data.id;
  await db.query(
    'INSERT INTO encrypted_attachments(id,uploader_id,ciphertext,mime_type,byte_size) VALUES($1,$2,$3,$4,$5)',
    [id, req.user.id, encryptedBytes, data.mimeType, encryptedBytes.length]
  );
  res.status(201).json({ id, byteSize: encryptedBytes.length });
}));

app.delete('/api/media/encrypted/:id', auth, asyncRoute(async (req, res) => {
  if (!req.deviceId) return res.status(400).json({ error: 'Bu oturum bir cihaza bağlı değil.' });
  const attachmentId = z.string().uuid().parse(req.params.id);
  const removed = await db.query(`
    DELETE FROM encrypted_attachments a
    WHERE a.id=$1 AND a.uploader_id=$2
      AND NOT EXISTS (SELECT 1 FROM message_attachments ma WHERE ma.attachment_id=a.id)
    RETURNING a.id
  `, [attachmentId, req.user.id]);
  if (!removed.rowCount) return res.status(404).json({ error: 'Silinebilecek sahipsiz medya bulunamadı.' });
  res.status(204).end();
}));

app.get('/api/media/encrypted/:id', auth, asyncRoute(async (req, res) => {
  if (!req.deviceId) return res.status(400).json({ error: 'Bu oturum bir cihaza bağlı değil.' });
  const attachmentId = z.string().uuid().parse(req.params.id);
  const q = await db.query(`
    SELECT a.ciphertext,a.mime_type AS "mimeType",a.byte_size AS "byteSize"
    FROM encrypted_attachments a
    JOIN message_attachments ma ON ma.attachment_id=a.id
    JOIN messages m ON m.id=ma.message_id
    JOIN message_device_envelopes env ON env.message_id=m.id AND env.device_id=$2 AND env.recipient_user_id=$3
    WHERE a.id=$1 AND (m.sender_id=$3 OR m.recipient_id=$3)
    LIMIT 1
  `, [attachmentId, req.deviceId, req.user.id]);
  if (!q.rowCount) return res.status(404).json({ error: 'Şifreli medya bulunamadı veya bu cihazın erişim izni yok.' });
  res.json({
    ciphertext: q.rows[0].ciphertext.toString('base64'),
    mimeType: q.rows[0].mimeType,
    byteSize: q.rows[0].byteSize
  });
}));

app.post('/api/messages', auth, asyncRoute(async (req, res) => {
  const data = z.object({ to: usernameSchema, ciphertext: z.string().min(20).max(13000000), senderCiphertext: z.string().min(20).max(13000000).optional() }).parse(req.body);
  const recipient = await db.query('SELECT id FROM users WHERE username=$1', [data.to.toLowerCase()]);
  if (!recipient.rowCount) return res.status(404).json({ error: 'Alıcı bulunamadı.' });
  if (recipient.rows[0].id === req.user.id) return res.status(400).json({ error: 'Kendinize mesaj gönderemezsiniz.' });
  const enrolled = await db.query(
    `SELECT count(*)::int AS count FROM devices
     WHERE user_id=ANY($1::uuid[]) AND revoked_at IS NULL
       AND pairing_token_hash IS NULL AND message_public_key IS NOT NULL`,
    [[req.user.id, recipient.rows[0].id]]
  );
  if (enrolled.rows[0].count > 0) {
    return res.status(426).json({ error: 'Bu sohbet cihaz bazlı şifreleme kullanıyor. Eski mesaj gönderim yolu kapatıldı.' });
  }
  const id = randomUUID();
  const saved = await db.query(
    'INSERT INTO messages(id,sender_id,recipient_id,ciphertext,sender_ciphertext) VALUES($1,$2,$3,$4,$5) RETURNING created_at',
    [id, req.user.id, recipient.rows[0].id, data.ciphertext, data.senderCiphertext || null]
  );
  const packet = { type: 'message', id, from: req.user.username, ciphertext: data.ciphertext, createdAt: saved.rows[0].created_at };
  sendToUser(recipient.rows[0].id,packet);
  res.status(201).json({ id, createdAt: saved.rows[0].created_at });
}));
app.post('/api/messages/:id/ack', auth, asyncRoute(async (req, res) => {
  let result;
  if (req.deviceId) {
    const envelope = await db.query(
      'UPDATE message_device_envelopes SET delivered_at=COALESCE(delivered_at,now()) WHERE message_id=$1 AND device_id=$2 AND recipient_user_id=$3 RETURNING message_id',
      [req.params.id,req.deviceId,req.user.id]
    );
    if (envelope.rowCount) {
      const remaining = await db.query('SELECT count(*)::int AS count FROM message_device_envelopes WHERE message_id=$1 AND recipient_user_id=$2 AND delivered_at IS NULL',[req.params.id,req.user.id]);
      if (remaining.rows[0].count===0) result=await db.query('UPDATE messages SET delivered_at=COALESCE(delivered_at,now()) WHERE id=$1 AND recipient_id=$2 RETURNING id,sender_id,delivered_at',[req.params.id,req.user.id]);
      else result={rowCount:0,rows:[]};
    } else {
      result=await db.query("UPDATE messages SET delivered_at=COALESCE(delivered_at,now()) WHERE id=$1 AND recipient_id=$2 AND ciphertext<>'NOVA_DEVICE_ENVELOPES_V1' RETURNING id,sender_id,delivered_at",[req.params.id,req.user.id]);
    }
  } else {
    result=await db.query("UPDATE messages SET delivered_at=COALESCE(delivered_at,now()) WHERE id=$1 AND recipient_id=$2 AND ciphertext<>'NOVA_DEVICE_ENVELOPES_V1' RETURNING id,sender_id,delivered_at",[req.params.id,req.user.id]);
  }
  if (result?.rowCount) sendToUser(result.rows[0].sender_id,{type:'delivery_receipt',by:req.user.username,message:{id:result.rows[0].id,deliveredAt:result.rows[0].delivered_at}});
  res.json({ ok: true });
}));

// Read receipts: only the recipient can mark their incoming messages as read.
app.post('/api/conversations/:username/read', auth, asyncRoute(async (req, res) => {
  const username = usernameSchema.parse(req.params.username).toLowerCase();
  const peer = await db.query('SELECT id FROM users WHERE username=$1', [username]);
  if (!peer.rowCount) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  const updated = await db.query(
    `UPDATE messages SET delivered_at=COALESCE(delivered_at,now()), read_at=COALESCE(read_at,now())
     WHERE sender_id=$1 AND recipient_id=$2 AND read_at IS NULL
     RETURNING id, read_at AS "readAt"`,
    [peer.rows[0].id, req.user.id]
  );
  if(updated.rowCount)sendToUser(peer.rows[0].id,{ type: 'read_receipt', by: req.user.username, messages: updated.rows });
  res.json({ ok: true, count: updated.rowCount, messages: updated.rows });
}));


app.post('/api/groups', auth, asyncRoute(async (req, res) => {
  const data = z.object({ name: z.string().trim().min(2).max(60), members: z.array(usernameSchema).max(99).default([]) }).parse(req.body);
  const names = [...new Set(data.members.map(x => x.toLowerCase()))].filter(x => x !== req.user.username);
  const users = names.length ? await db.query('SELECT id,username,public_key AS "publicKey" FROM users WHERE username=ANY($1::text[])', [names]) : { rows: [] };
  if (users.rows.length !== names.length) return res.status(400).json({ error: 'Üye listesinde bulunamayan kullanıcı var.' });
  const id = randomUUID(), client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query('INSERT INTO chat_groups(id,name,created_by) VALUES($1,$2,$3)', [id,data.name,req.user.id]);
    await client.query("INSERT INTO group_members(group_id,user_id,role) VALUES($1,$2,'admin')", [id,req.user.id]);
    for (const user of users.rows) await client.query("INSERT INTO group_members(group_id,user_id,role) VALUES($1,$2,'member')", [id,user.id]);
    await client.query('COMMIT');
  } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
  res.status(201).json({ id, name:data.name, members:[{username:req.user.username,role:'admin'},...users.rows.map(u=>({username:u.username,publicKey:u.publicKey,role:'member'}))] });
}));
app.get('/api/groups', auth, asyncRoute(async (req,res) => {
  const q=await db.query(`SELECT g.id,g.name,g.created_at AS "createdAt",gm.role,
    (SELECT count(*)::int FROM group_members x WHERE x.group_id=g.id) AS "memberCount",
    (SELECT max(m.created_at) FROM group_messages m WHERE m.group_id=g.id) AS "lastMessageAt"
    FROM group_members gm JOIN chat_groups g ON g.id=gm.group_id
    WHERE gm.user_id=$1 ORDER BY COALESCE((SELECT max(m.created_at) FROM group_messages m WHERE m.group_id=g.id),g.created_at) DESC`,[req.user.id]);
  res.json({groups:q.rows});
}));
app.get('/api/groups/:id', auth, asyncRoute(async (req,res) => {
  const group=await db.query('SELECT g.id,g.name,g.created_at AS "createdAt",gm.role FROM chat_groups g JOIN group_members gm ON gm.group_id=g.id WHERE g.id=$1 AND gm.user_id=$2',[req.params.id,req.user.id]);
  if(!group.rowCount)return res.status(404).json({error:'Grup bulunamadı.'});
  const members=await db.query('SELECT u.username,u.public_key AS "publicKey",gm.role FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=$1 ORDER BY gm.joined_at',[req.params.id]);
  res.json({group:group.rows[0],members:members.rows});
}));
app.post('/api/groups/:id/members', auth, asyncRoute(async(req,res)=>{
  const data=z.object({username:usernameSchema}).parse(req.body);
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const admin=await client.query("SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2 AND role='admin'",[req.params.id,req.user.id]);
    if(!admin.rowCount){await client.query('ROLLBACK');return res.status(403).json({error:'Üye eklemek için grup yöneticisi olmalısınız.'});}
    const user=await client.query('SELECT id,username,public_key AS "publicKey" FROM users WHERE username=$1',[data.username.toLowerCase()]);
    if(!user.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Kullanıcı bulunamadı.'});}
    const added=await client.query("INSERT INTO group_members(group_id,user_id,role) VALUES($1,$2,'member') ON CONFLICT DO NOTHING RETURNING user_id",[req.params.id,user.rows[0].id]);
    if(added.rowCount)await client.query('UPDATE chat_groups SET key_epoch=key_epoch+1,key_rotation_required=TRUE WHERE id=$1',[req.params.id]);
    await client.query('COMMIT');
    res.status(added.rowCount?201:200).json({member:user.rows[0],alreadyMember:!added.rowCount});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.patch('/api/groups/:id/members/:username', auth, asyncRoute(async(req,res)=>{
  const name=usernameSchema.parse(req.params.username).toLowerCase();
  const data=z.object({role:z.enum(['admin','member'])}).parse(req.body);
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    // Serialize role changes against other membership changes for this group.
    const group=await client.query('SELECT id FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const admin=await client.query("SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2 AND role='admin'",[req.params.id,req.user.id]);
    if(!admin.rowCount){await client.query('ROLLBACK');return res.status(403).json({error:'Yalnızca grup yöneticisi rol değiştirebilir.'});}
    const target=await client.query('SELECT u.id,gm.role FROM users u JOIN group_members gm ON gm.user_id=u.id WHERE gm.group_id=$1 AND u.username=$2',[req.params.id,name]);
    if(!target.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup üyesi bulunamadı.'});}
    if(target.rows[0].role==='admin'&&data.role==='member'){
      const admins=await client.query("SELECT count(*)::int AS n FROM group_members WHERE group_id=$1 AND role='admin'",[req.params.id]);
      if(admins.rows[0].n<=1){await client.query('ROLLBACK');return res.status(400).json({error:'Son yönetici yöneticilikten düşürülemez.'});}
    }
    await client.query('UPDATE group_members SET role=$3 WHERE group_id=$1 AND user_id=$2',[req.params.id,target.rows[0].id,data.role]);
    await client.query('COMMIT');
    res.json({ok:true,username:name,role:data.role});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.delete('/api/groups/:id/members/:username', auth, asyncRoute(async(req,res)=>{
  const name=usernameSchema.parse(req.params.username).toLowerCase();
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const target=await client.query('SELECT id FROM users WHERE username=$1',[name]);
    if(!target.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Kullanıcı bulunamadı.'});}
    const isSelf=target.rows[0].id===req.user.id;
    const admin=await client.query("SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2 AND role='admin'",[req.params.id,req.user.id]);
    if(!isSelf&&!admin.rowCount){await client.query('ROLLBACK');return res.status(403).json({error:'Üye çıkarmak için grup yöneticisi olmalısınız.'});}
    const member=await client.query('SELECT role FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,target.rows[0].id]);
    if(!member.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Bu kullanıcı grup üyesi değil.'});}
    if(member.rows[0].role==='admin'){
      const admins=await client.query("SELECT count(*)::int AS n FROM group_members WHERE group_id=$1 AND role='admin'",[req.params.id]);
      if(admins.rows[0].n<=1){await client.query('ROLLBACK');return res.status(400).json({error:'Son yönetici gruptan ayrılamaz.'});}
    }
    await client.query('DELETE FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,target.rows[0].id]);
    await client.query('DELETE FROM group_device_key_envelopes WHERE group_id=$1 AND recipient_user_id=$2',[req.params.id,target.rows[0].id]);
    await client.query(`DELETE FROM group_device_message_envelopes
      WHERE recipient_user_id=$2 AND message_id IN (SELECT id FROM group_messages WHERE group_id=$1)`,[req.params.id,target.rows[0].id]);
    await client.query('UPDATE chat_groups SET key_epoch=key_epoch+1,key_rotation_required=TRUE WHERE id=$1',[req.params.id]);
    await client.query('COMMIT');
    res.json({ok:true});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.post('/api/groups/:id/messages', auth, asyncRoute(async(req,res)=>{
  if(await groupHasEnrolledDevices(db,req.params.id))return res.status(426).json({error:'Bu grup cihaz bazlı şifreleme kullanıyor. Eski grup mesaj yolu kapatıldı.'});

  const data=z.object({envelopes:z.array(z.object({username:usernameSchema,ciphertext:z.string().min(20).max(13000000)})).min(1).max(100)}).parse(req.body);
  const id=randomUUID(),client=await db.connect();
  let createdAt,members=[];
  try{
    await client.query('BEGIN');
    // Serialize sending against member additions/removals so envelopes match the committed roster.
    const group=await client.query('SELECT id FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const roster=await client.query('SELECT u.id,u.username FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=$1',[req.params.id]);
    members=roster.rows;
    if(!members.some(m=>m.id===req.user.id)){await client.query('ROLLBACK');return res.status(403).json({error:'Bu gruba mesaj gönderme yetkiniz yok.'});}
    const groupState=await client.query('SELECT key_rotation_required AS "rotationRequired",key_epoch AS "keyEpoch" FROM chat_groups WHERE id=$1',[req.params.id]);
    if(groupState.rows[0].rotationRequired){await client.query('ROLLBACK');return res.status(409).json({error:'Grup üyeliği değişti. Yeni mesajlardan önce grup şifreleme anahtarı yenilenmeli.'});}
    const expected=new Map(members.map(m=>[m.username,m.id]));
    const normalized=data.envelopes.map(e=>({username:e.username.toLowerCase(),ciphertext:e.ciphertext}));
    const supplied=new Map(normalized.map(e=>[e.username,e.ciphertext]));
    if(normalized.length!==expected.size||supplied.size!==expected.size||[...expected.keys()].some(n=>!supplied.has(n))){
      await client.query('ROLLBACK');
      return res.status(400).json({error:'Her grup üyesi için tam olarak bir ayrı şifreli mesaj zarfı gereklidir.'});
    }
    const inserted=await client.query('INSERT INTO group_messages(id,group_id,sender_id,key_epoch) VALUES($1,$2,$3,$4) RETURNING created_at',[id,req.params.id,req.user.id,groupState.rows[0].keyEpoch]);
    createdAt=inserted.rows[0].created_at;
    for(const [username,userId] of expected)await client.query('INSERT INTO group_message_envelopes(message_id,recipient_id,ciphertext) VALUES($1,$2,$3)',[id,userId,supplied.get(username)]);
    await client.query('COMMIT');
    for(const [username,userId] of expected)sendToUser(userId,{type:'group_message',groupId:req.params.id,id,from:req.user.username,ciphertext:supplied.get(username),createdAt,keyEpoch:groupState.rows[0].keyEpoch});
    res.status(201).json({id,createdAt});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.post('/api/groups/:id/keys', auth, asyncRoute(async(req,res)=>{
  if(await groupHasEnrolledDevices(db,req.params.id))return res.status(426).json({error:'Bu grup cihaz bazlı anahtar dağıtımı kullanıyor. Eski grup anahtar yolu kapatıldı.'});

  const data=z.object({epoch:z.number().int().positive(),envelopes:z.array(z.object({username:usernameSchema,ciphertext:z.string().min(20).max(20000)})).min(1).max(100)}).parse(req.body);
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id,key_epoch AS "keyEpoch",key_rotation_required AS "rotationRequired" FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const admin=await client.query("SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2 AND role='admin'",[req.params.id,req.user.id]);
    if(!admin.rowCount){await client.query('ROLLBACK');return res.status(403).json({error:'Grup anahtarını yalnızca yönetici yenileyebilir.'});}
    const roster=await client.query('SELECT u.id,u.username FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=$1',[req.params.id]);
    const expected=new Map(roster.rows.map(m=>[m.username,m.id]));
    const normalized=data.envelopes.map(e=>({username:e.username.toLowerCase(),ciphertext:e.ciphertext}));
    const supplied=new Map(normalized.map(e=>[e.username,e.ciphertext]));
    const expectedEpoch=group.rows[0].keyEpoch+1;
    if(data.epoch!==expectedEpoch||normalized.length!==expected.size||supplied.size!==expected.size||[...expected.keys()].some(n=>!supplied.has(n))){
      await client.query('ROLLBACK');return res.status(409).json({error:'Anahtar dönemi veya üye zarfları güncel grup üyeliğiyle eşleşmiyor.'});
    }
    for(const [username,userId] of expected){
      await client.query('INSERT INTO group_key_envelopes(group_id,epoch,recipient_id,ciphertext) VALUES($1,$2,$3,$4)',[req.params.id,data.epoch,userId,supplied.get(username)]);
    }
    await client.query('UPDATE chat_groups SET key_epoch=$2,key_rotation_required=FALSE WHERE id=$1',[req.params.id,data.epoch]);
    await client.query('COMMIT');
    res.json({ok:true,epoch:data.epoch});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.get('/api/groups/:id/keys/current', auth, asyncRoute(async(req,res)=>{
  if(await groupHasEnrolledDevices(db,req.params.id))return res.status(426).json({error:'Bu grup cihaz bazlı anahtar dağıtımı kullanıyor.'});

  const q=await db.query(`SELECT g.key_epoch AS "keyEpoch",g.key_rotation_required AS "rotationRequired",e.ciphertext
    FROM chat_groups g JOIN group_members gm ON gm.group_id=g.id AND gm.user_id=$2
    LEFT JOIN group_key_envelopes e ON e.group_id=g.id AND e.epoch=g.key_epoch AND e.recipient_id=$2
    WHERE g.id=$1`,[req.params.id,req.user.id]);
  if(!q.rowCount)return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'});
  res.json(q.rows[0]);
}));
app.get('/api/groups/:id/keys/:epoch', auth, asyncRoute(async(req,res)=>{
  if(await groupHasEnrolledDevices(db,req.params.id))return res.status(426).json({error:'Bu grup cihaz bazlı anahtar dağıtımı kullanıyor.'});

  const epoch=Number(req.params.epoch);
  if(!Number.isSafeInteger(epoch)||epoch<1)return res.status(400).json({error:'Anahtar dönemi geçersiz.'});
  const q=await db.query(`SELECT e.ciphertext FROM group_key_envelopes e
    JOIN group_members gm ON gm.group_id=e.group_id AND gm.user_id=e.recipient_id
    WHERE e.group_id=$1 AND e.epoch=$2 AND e.recipient_id=$3`,[req.params.id,epoch,req.user.id]);
  if(!q.rowCount)return res.status(404).json({error:'Bu anahtar dönemi için erişiminiz yok.'});
  res.json({epoch,ciphertext:q.rows[0].ciphertext});
}));
app.get('/api/groups/:id/devices', auth, asyncRoute(async(req,res)=>{
  const member=await db.query('SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,req.user.id]);
  if(!member.rowCount)return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'});
  const roster=await loadGroupDeviceRoster(db,req.params.id);
  res.json({devices:roster});
}));
app.post('/api/groups/:id/device-keys', auth, asyncRoute(async(req,res)=>{
  if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
  const data=z.object({
    epoch:z.number().int().positive(),
    envelopes:z.array(z.object({deviceId:z.string().uuid(),ciphertext:z.string().min(20).max(20000)})).min(1).max(500)
  }).parse(req.body);
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id,key_epoch AS "keyEpoch" FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const admin=await client.query("SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2 AND role='admin'",[req.params.id,req.user.id]);
    if(!admin.rowCount){await client.query('ROLLBACK');return res.status(403).json({error:'Grup anahtarını yalnızca yönetici yenileyebilir.'});}
    const roster=await loadGroupDeviceRoster(client,req.params.id);
    if(roster.some(row=>!row.deviceId||!row.publicKey)){await client.query('ROLLBACK');return res.status(409).json({error:'Her grup üyesi etkin bir cihaz mesaj anahtarı kaydetmelidir.'});}
    const expected=new Map(roster.map(row=>[row.deviceId,row.userId]));
    const supplied=new Map(data.envelopes.map(item=>[item.deviceId,item.ciphertext]));
    if(data.epoch!==group.rows[0].keyEpoch+1||supplied.size!==expected.size||data.envelopes.length!==expected.size||[...expected.keys()].some(id=>!supplied.has(id))){
      await client.query('ROLLBACK');return res.status(409).json({error:'Cihaz zarfları veya anahtar dönemi güncel grup cihaz listesiyle eşleşmiyor.'});
    }
    if(!expected.has(req.deviceId)){await client.query('ROLLBACK');return res.status(403).json({error:'Bu cihaz grubun etkin cihaz listesinde değil.'});}
    for(const [deviceId,userId] of expected){
      await client.query('INSERT INTO group_device_key_envelopes(group_id,epoch,device_id,recipient_user_id,ciphertext) VALUES($1,$2,$3,$4,$5)',[req.params.id,data.epoch,deviceId,userId,supplied.get(deviceId)]);
    }
    await client.query('UPDATE chat_groups SET key_epoch=$2,key_rotation_required=FALSE WHERE id=$1',[req.params.id,data.epoch]);
    await client.query('COMMIT');
    res.json({ok:true,epoch:data.epoch});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}));
app.get('/api/groups/:id/device-keys/current', auth, asyncRoute(async(req,res)=>{
  if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
  const q=await db.query(`SELECT g.key_epoch AS "keyEpoch",
    (g.key_rotation_required OR EXISTS(
      SELECT 1 FROM group_members gm
      LEFT JOIN devices d ON d.user_id=gm.user_id AND d.revoked_at IS NULL AND d.pairing_token_hash IS NULL
      WHERE gm.group_id=g.id AND (d.id IS NULL OR d.message_public_key IS NULL OR NOT EXISTS(
        SELECT 1 FROM group_device_key_envelopes e WHERE e.group_id=g.id AND e.epoch=g.key_epoch AND e.device_id=d.id
      ))
    )) AS "rotationRequired",mine.ciphertext
    FROM chat_groups g
    JOIN group_members gm ON gm.group_id=g.id AND gm.user_id=$2
    LEFT JOIN group_device_key_envelopes mine ON mine.group_id=g.id AND mine.epoch=g.key_epoch AND mine.device_id=$3 AND mine.recipient_user_id=$2
    WHERE g.id=$1`,[req.params.id,req.user.id,req.deviceId]);
  if(!q.rowCount)return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'});
  res.json(q.rows[0]);
}));
app.get('/api/groups/:id/device-keys/:epoch', auth, asyncRoute(async(req,res)=>{
  if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
  const epoch=Number(req.params.epoch);
  if(!Number.isSafeInteger(epoch)||epoch<1)return res.status(400).json({error:'Anahtar dönemi geçersiz.'});
  const q=await db.query(`SELECT e.ciphertext FROM group_device_key_envelopes e
    JOIN group_members gm ON gm.group_id=e.group_id AND gm.user_id=e.recipient_user_id
    JOIN devices d ON d.id=e.device_id AND d.user_id=e.recipient_user_id AND d.revoked_at IS NULL
    WHERE e.group_id=$1 AND e.epoch=$2 AND e.device_id=$3 AND e.recipient_user_id=$4`,[req.params.id,epoch,req.deviceId,req.user.id]);
  if(!q.rowCount)return res.status(404).json({error:'Bu cihazın grup anahtarı zarfı bulunamadı.'});
  res.json({epoch,ciphertext:q.rows[0].ciphertext});
}));
app.post('/api/groups/:id/device-messages', auth, asyncRoute(async(req,res)=>{
  if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
  const data=z.object({envelopes:z.array(z.object({deviceId:z.string().uuid(),ciphertext:z.string().min(20).max(13000000)})).min(1).max(500)}).parse(req.body);
  const id=randomUUID(),client=await db.connect();
  let createdAt,keyEpoch,roster=[];
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id,key_epoch AS "keyEpoch",key_rotation_required AS "rotationRequired" FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    roster=await loadGroupDeviceRoster(client,req.params.id);
    if(!roster.some(row=>row.userId===req.user.id)){await client.query('ROLLBACK');return res.status(403).json({error:'Bu gruba mesaj gönderme yetkiniz yok.'});}
    if(roster.some(row=>!row.deviceId||!row.publicKey)){await client.query('ROLLBACK');return res.status(409).json({error:'Her grup üyesinin etkin cihaz mesaj anahtarı olmalıdır.'});}
    if(group.rows[0].rotationRequired){await client.query('ROLLBACK');return res.status(409).json({error:'Grup üyeliği veya cihaz listesi değişti. Önce grup anahtarı yenilenmeli.'});}
    const expected=new Map(roster.map(row=>[row.deviceId,row.userId]));
    const supplied=new Map(data.envelopes.map(item=>[item.deviceId,item.ciphertext]));
    if(supplied.size!==expected.size||data.envelopes.length!==expected.size||[...expected.keys()].some(deviceId=>!supplied.has(deviceId))){
      await client.query('ROLLBACK');return res.status(400).json({error:'Her etkin grup cihazı için tam olarak bir şifreli mesaj zarfı gereklidir.'});
    }
    if(!expected.has(req.deviceId)){await client.query('ROLLBACK');return res.status(403).json({error:'Bu cihaz grubun etkin cihaz listesinde değil.'});}
    const keyRows=await client.query('SELECT device_id FROM group_device_key_envelopes WHERE group_id=$1 AND epoch=$2 AND device_id=ANY($3::uuid[])',[req.params.id,group.rows[0].keyEpoch,[...expected.keys()]]);
    if(keyRows.rowCount!==expected.size){await client.query('ROLLBACK');return res.status(409).json({error:'Grup anahtarının tüm etkin cihazlara dağıtıldığı doğrulanamadı.'});}
    const inserted=await client.query('INSERT INTO group_messages(id,group_id,sender_id,key_epoch) VALUES($1,$2,$3,$4) RETURNING created_at',[id,req.params.id,req.user.id,group.rows[0].keyEpoch]);
    createdAt=inserted.rows[0].created_at;keyEpoch=group.rows[0].keyEpoch;
    for(const [deviceId,userId] of expected){
      await client.query('INSERT INTO group_device_message_envelopes(message_id,device_id,recipient_user_id,ciphertext) VALUES($1,$2,$3,$4)',[id,deviceId,userId,supplied.get(deviceId)]);
    }
    await client.query('COMMIT');
    const byDevice=new Map(roster.map(row=>[row.deviceId,row.userId]));
    for(const envelope of data.envelopes){
      sendToDevice(byDevice.get(envelope.deviceId),envelope.deviceId,{type:'group_device_message',groupId:req.params.id,id,from:req.user.username,ciphertext:envelope.ciphertext,createdAt,keyEpoch,deviceEnvelope:true});
    }
    res.status(201).json({id,createdAt,keyEpoch});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}));
app.get('/api/groups/:id/device-messages', auth, asyncRoute(async(req,res)=>{
  if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
  const q=await db.query(`SELECT gm.id,gm.sender_id AS "senderId",u.username AS sender,gm.created_at AS "createdAt",
      gm.key_epoch AS "keyEpoch",e.ciphertext,TRUE AS "deviceEnvelope",e.delivered_at AS "deliveredAt",e.read_at AS "readAt"
    FROM group_members mine JOIN group_messages gm ON gm.group_id=mine.group_id
    JOIN group_device_message_envelopes e ON e.message_id=gm.id AND e.device_id=$3 AND e.recipient_user_id=$2
    JOIN users u ON u.id=gm.sender_id
    WHERE mine.group_id=$1 AND mine.user_id=$2 ORDER BY gm.created_at ASC LIMIT 200`,[req.params.id,req.user.id,req.deviceId]);
  const member=await db.query('SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,req.user.id]);
  if(!member.rowCount)return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'});
  res.json({messages:q.rows});
}));
app.post('/api/groups/:id/device-read', auth, asyncRoute(async(req,res)=>{
  if(!req.deviceId)return res.status(400).json({error:'Bu oturum bir cihaza bağlı değil.'});
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const membership=await client.query('SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,req.user.id]);
    if(!membership.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'});}
    const updated=await client.query(`UPDATE group_device_message_envelopes e SET read_at=NOW()
      FROM group_messages m WHERE e.message_id=m.id AND m.group_id=$1 AND e.device_id=$3
        AND e.recipient_user_id=$2 AND m.sender_id<>$2 AND e.read_at IS NULL
      RETURNING m.id AS "messageId",m.sender_id AS "senderId",e.read_at AS "readAt"`,[req.params.id,req.user.id,req.deviceId]);
    await client.query('COMMIT');
    const grouped=new Map();
    for(const row of updated.rows){if(!grouped.has(row.senderId))grouped.set(row.senderId,[]);grouped.get(row.senderId).push({id:row.messageId,readAt:row.readAt});}
    for(const [senderId,messages] of grouped)sendToUser(senderId,{type:'group_read_receipt',groupId:req.params.id,by:req.user.username,messages});
    res.json({ok:true,readCount:updated.rowCount,messages:updated.rows.map(row=>({id:row.messageId,readAt:row.readAt}))});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}));

app.post('/api/groups/:id/read', auth, asyncRoute(async(req,res)=>{
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    const group=await client.query('SELECT id FROM chat_groups WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!group.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı.'});}
    const membership=await client.query('SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,req.user.id]);
    if(!membership.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'});}
    const updated=await client.query(`UPDATE group_message_envelopes e
      SET read_at=NOW()
      FROM group_messages m
      WHERE e.message_id=m.id AND m.group_id=$1 AND e.recipient_id=$2
        AND m.sender_id<>$2 AND e.read_at IS NULL
      RETURNING m.id AS "messageId",m.sender_id AS "senderId",e.read_at AS "readAt"`,[req.params.id,req.user.id]);
    await client.query('COMMIT');
    const grouped=new Map();
    for(const row of updated.rows){
      if(!grouped.has(row.senderId))grouped.set(row.senderId,[]);
      grouped.get(row.senderId).push({id:row.messageId,readAt:row.readAt});
    }
    for(const [senderId,messages] of grouped){
      sendToUser(senderId,{type:'group_read_receipt',groupId:req.params.id,by:req.user.username,messages});
    }
    res.json({ok:true,readCount:updated.rowCount,messages:updated.rows.map(r=>({id:r.messageId,readAt:r.readAt}))});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));

app.get('/api/groups/:id/messages', auth, asyncRoute(async(req,res)=>{
  if(await groupHasEnrolledDevices(db,req.params.id))return res.status(426).json({error:'Bu grup cihaz bazlı mesajlaşma kullanıyor.'});

  const q=await db.query(`SELECT gm.id,gm.sender_id AS "senderId",u.username AS sender,gm.created_at AS "createdAt",gm.key_epoch AS "keyEpoch",e.ciphertext,e.delivered_at AS "deliveredAt",e.read_at AS "readAt"
    FROM group_members mine JOIN group_messages gm ON gm.group_id=mine.group_id
    JOIN group_message_envelopes e ON e.message_id=gm.id AND e.recipient_id=$2
    JOIN users u ON u.id=gm.sender_id
    WHERE mine.group_id=$1 AND mine.user_id=$2 ORDER BY gm.created_at ASC LIMIT 200`,[req.params.id,req.user.id]);
  if(!q.rowCount){const m=await db.query('SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,req.user.id]);if(!m.rowCount)return res.status(404).json({error:'Grup bulunamadı veya üyeliğiniz yok.'})}
  res.json({messages:q.rows});
}));

// Public profile link: browser fallback that opens the installed mobile app.
app.get('/u/:username', asyncRoute(async (req, res) => {
  const username = usernameSchema.parse(req.params.username).toLowerCase();
  const q = await db.query('SELECT username FROM users WHERE username=$1', [username]);
  if (!q.rowCount) return res.status(404).type('html').send('<!doctype html><meta charset=\"utf-8\"><title>NOVA</title><h1>Kullanıcı bulunamadı</h1>');
  const safeName = q.rows[0].username;
  const deepLink = `nova://user/${encodeURIComponent(safeName)}`;
  res.set('Cache-Control', 'no-store');
  res.type('html').send(`<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>NOVA — @${safeName}</title><style>body{font:16px system-ui;background:#f5f6fa;color:#202438;display:grid;place-items:center;min-height:90vh;margin:0}.card{background:white;padding:28px;border-radius:18px;max-width:360px;text-align:center}a{display:inline-block;background:#5268ee;color:white;text-decoration:none;padding:14px 22px;border-radius:12px;font-weight:700}</style></head><body><main class=\"card\"><h1>NOVA</h1><p><b>@${safeName}</b> ile sohbet başlat</p><a href=\"${deepLink}\">NOVA uygulamasında aç</a><p>Uygulama yüklü değilse önce NOVA'yı yükleyin.</p></main><script>setTimeout(()=>{location.href=${JSON.stringify(deepLink)}},350)</script></body></html>`);
}));

app.use((error, _req, res, _next) => {
  if (error instanceof z.ZodError) return res.status(400).json({ error: 'Girilen bilgiler geçersiz.' });
  console.error(error);
  res.status(500).json({ error: 'Sunucu hatası.' });
});

await init();
async function purgeInactiveAccounts() {
  let deleted = 0;
  while (true) {
    const result = await db.query(`
      WITH expired AS (
        SELECT id FROM users
        WHERE last_activity_at < now()-interval '1 year'
        ORDER BY last_activity_at
        LIMIT 100
        FOR UPDATE SKIP LOCKED
      )
      DELETE FROM users u USING expired e
      WHERE u.id=e.id
      RETURNING u.id
    `);
    deleted += result.rowCount;
    if (result.rowCount < 100) break;
  }
  if (deleted) console.log(`NOVA: ${deleted} inactive account(s) permanently deleted.`);
}
await purgeInactiveAccounts().catch(error => console.error('NOVA inactive-account cleanup failed:', error));
const inactivityCleanupTimer = setInterval(() => {
  void purgeInactiveAccounts().catch(error => console.error('NOVA inactive-account cleanup failed:', error));
}, 60 * 60 * 1000);
inactivityCleanupTimer.unref();
const server = app.listen(PORT, () => console.log(`NOVA API ${PORT} portunda çalışıyor.`));
const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', async (req, socket, head) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const token = url.searchParams.get('token');
    if (url.pathname !== '/ws' || !token) return socket.destroy();
    const q = await db.query('SELECT s.user_id,s.device_id FROM sessions s LEFT JOIN devices d ON d.id=s.device_id WHERE s.token_hash=$1 AND s.expires_at>now() AND (s.device_id IS NULL OR d.revoked_at IS NULL)', [hash(token)]);
    if (!q.rowCount) return socket.destroy();
    wss.handleUpgrade(req, socket, head, ws => {
      ws.userId = q.rows[0].user_id;
      ws.deviceId = q.rows[0].device_id || 'legacy';
      if(q.rows[0].device_id)void db.query('UPDATE devices SET last_seen_at=now() WHERE id=$1',[q.rows[0].device_id]).catch(()=>{});
      wss.emit('connection', ws);
    });
  } catch { socket.destroy(); }
});
wss.on('connection', ws => {
  if(!sockets.has(ws.userId))sockets.set(ws.userId,new Map());
  const devices=sockets.get(ws.userId);const previous=devices.get(ws.deviceId);if(previous)previous.close();devices.set(ws.deviceId,ws);
  ws.on('message', async raw => {
    try {
      const message = JSON.parse(raw.toString());
      if (message.type === 'ack' && typeof message.id === 'string') {
        const envelope = await db.query(
          'UPDATE message_device_envelopes SET delivered_at=COALESCE(delivered_at,now()) WHERE message_id=$1 AND device_id=$2 AND recipient_user_id=$3 RETURNING message_id',
          [message.id,ws.deviceId,ws.userId]
        );
        let result={rowCount:0,rows:[]};
        if (envelope.rowCount) {
          const remaining=await db.query('SELECT count(*)::int AS count FROM message_device_envelopes WHERE message_id=$1 AND recipient_user_id=$2 AND delivered_at IS NULL',[message.id,ws.userId]);
          if(remaining.rows[0].count===0)result=await db.query('UPDATE messages SET delivered_at=COALESCE(delivered_at,now()) WHERE id=$1 AND recipient_id=$2 RETURNING id,sender_id,delivered_at',[message.id,ws.userId]);
        } else {
          result=await db.query("UPDATE messages SET delivered_at=COALESCE(delivered_at,now()) WHERE id=$1 AND recipient_id=$2 AND ciphertext<>'NOVA_DEVICE_ENVELOPES_V1' RETURNING id,sender_id,delivered_at",[message.id,ws.userId]);
        }
        if (result.rowCount) {
          const recipient = await db.query('SELECT username FROM users WHERE id=$1', [ws.userId]);
          sendToUser(result.rows[0].sender_id,{ type: 'delivery_receipt', by: recipient.rows[0]?.username || '', message: { id: result.rows[0].id, deliveredAt: result.rows[0].delivered_at } });
        }
      }
      if (message.type === 'typing' && typeof message.to === 'string') {
        const target = await db.query('SELECT id FROM users WHERE username=$1', [message.to.toLowerCase()]);
        if (target.rowCount && target.rows[0].id !== ws.userId) {
          const sender = await db.query('SELECT username FROM users WHERE id=$1', [ws.userId]);
          sendToUser(target.rows[0].id,{ type: 'typing', from: sender.rows[0]?.username || '', active: message.active === true });
        }
      }
      if (message.type === 'call_signal' && typeof message.to === 'string' && message.signal && typeof message.signal === 'object') {
        const rawSignal = JSON.stringify(message.signal);
        if (rawSignal.length > 64000) return;
        const signalType = message.signal.type;
        if (!['offer','answer','ice','hangup','decline','busy'].includes(signalType)) return;
        const target = await db.query('SELECT id, username FROM users WHERE username=$1', [message.to.toLowerCase()]);
        if (!target.rowCount || target.rows[0].id === ws.userId) return;
        const recipientDevices=sockets.get(target.rows[0].id);
        if (recipientDevices?.size) {
          sendToUser(target.rows[0].id,{ type: 'call_signal', from: (await db.query('SELECT username FROM users WHERE id=$1',[ws.userId])).rows[0]?.username || '', signal: message.signal });
        } else if (signalType === 'offer') {
          ws.send(JSON.stringify({ type: 'call_signal', from: target.rows[0].username, signal: { type: 'unavailable' } }));
        }
      }
      if (message.type === 'ping') ws.send(JSON.stringify({ type: 'pong' }));
    } catch { /* Geçersiz WS paketi yok sayılır. */ }
  });
  ws.on('close', () => { const devices=sockets.get(ws.userId);if(devices?.get(ws.deviceId)===ws)devices.delete(ws.deviceId);if(devices?.size===0)sockets.delete(ws.userId); });
});

async function shutdown() {
  server.close();
  for (const devices of sockets.values()) for(const socket of devices.values()) socket.close();
  await db.end();
  process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
