import express from "express";
import helmet from "helmet";
import compression from "compression";
import cors from "cors";
import rateLimit from "express-rate-limit";
import { Pool } from "pg";
import argon2 from "argon2";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { WebSocketServer, WebSocket } from "ws";
import { z } from "zod";
import { fileURLToPath } from "node:url";
import path from "node:path";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === "disable" ? false : { rejectUnauthorized: false } });
const PORT = Number(process.env.PORT || 3000);
const PUBLIC_URL = process.env.PUBLIC_URL || "";
const TOKEN_TTL_HOURS = 24 * 30;
const sockets = new Map();

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN ? process.env.ALLOWED_ORIGIN.split(",") : true }));
app.use(express.json({ limit: "64kb" }));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, "public")));

const usernameSchema = z.string().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/);
const passwordSchema = z.string().min(12).max(200);
const b64Schema = z.string().min(20).max(20000).regex(/^[A-Za-z0-9+/=_-]+$/);
const publicKeySchema = z.string().min(80).max(12000);
const hashToken = t => createHash("sha256").update(t).digest("hex");
const randomToken = () => randomBytes(32).toString("base64url");

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      recovery_hash TEXT NOT NULL,
      public_key TEXT NOT NULL,
      password_vault TEXT NOT NULL,
      recovery_vault TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS messages_recipient_idx ON messages(recipient_id, created_at);
    CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  `);
}
async function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Oturum gerekli." });
  const result = await pool.query(
    "SELECT u.id,u.username,u.public_key FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()",
    [hashToken(token)]
  );
  if (!result.rowCount) return res.status(401).json({ error: "Oturum geçersiz veya süresi dolmuş." });
  req.user = result.rows[0]; req.token = token; next();
}
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);

app.get("/api/health", asyncRoute(async (_req,res) => {
  await pool.query("SELECT 1");
  res.json({ ok: true, service: "nova-messenger", database: "connected" });
}));

app.post("/api/register", asyncRoute(async (req,res) => {
  const schema = z.object({
    username: usernameSchema, password: passwordSchema,
    recoveryKey: z.string().min(30).max(100),
    publicKey: publicKeySchema, passwordVault: b64Schema, recoveryVault: b64Schema
  });
  const data = schema.parse(req.body);
  const passwordHash = await argon2.hash(data.password, { type: argon2.argon2id });
  const recoveryHash = await argon2.hash(data.recoveryKey, { type: argon2.argon2id });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const u = await client.query(
      `INSERT INTO users(username,password_hash,recovery_hash,public_key,password_vault,recovery_vault)
       VALUES(lower($1),$2,$3,$4,$5,$6) RETURNING id,username,public_key,password_vault`,
      [data.username,passwordHash,recoveryHash,data.publicKey,data.passwordVault,data.recoveryVault]
    );
    const token = randomToken();
    await client.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+ interval '720 hours')", [hashToken(token),u.rows[0].id]);
    await client.query("COMMIT");
    res.status(201).json({ token, user: { id:u.rows[0].id, username:u.rows[0].username, publicKey:u.rows[0].public_key, passwordVault:u.rows[0].password_vault } });
  } catch(e) { await client.query("ROLLBACK"); if(e.code==="23505") return res.status(409).json({error:"Bu kullanıcı adı alınmış."}); throw e; }
  finally { client.release(); }
}));

app.post("/api/login", asyncRoute(async (req,res) => {
  const data = z.object({ username: usernameSchema, password: passwordSchema }).parse(req.body);
  const q = await pool.query("SELECT * FROM users WHERE username=lower($1)", [data.username]);
  if (!q.rowCount || !(await argon2.verify(q.rows[0].password_hash,data.password))) return res.status(401).json({error:"Kullanıcı adı veya şifre hatalı."});
  const u=q.rows[0], token=randomToken();
  await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '720 hours')",[hashToken(token),u.id]);
  res.json({token,user:{id:u.id,username:u.username,publicKey:u.public_key,passwordVault:u.password_vault}});
}));

app.get("/api/recovery-vault/:username", asyncRoute(async(req,res)=>{
  const name=usernameSchema.parse(req.params.username);
  const q=await pool.query("SELECT recovery_vault FROM users WHERE username=lower($1)",[name]);
  if(!q.rowCount) return res.status(404).json({error:"Kullanıcı bulunamadı."});
  res.json({recoveryVault:q.rows[0].recovery_vault});
}));

app.post("/api/recover", asyncRoute(async (req,res) => {
  const data = z.object({ username:usernameSchema, recoveryKey:z.string().min(30).max(100), newPassword:passwordSchema, newPasswordVault:b64Schema }).parse(req.body);
  const q=await pool.query("SELECT * FROM users WHERE username=lower($1)",[data.username]);
  if(!q.rowCount || !(await argon2.verify(q.rows[0].recovery_hash,data.recoveryKey))) return res.status(401).json({error:"Kurtarma anahtarı doğrulanamadı."});
  const passwordHash=await argon2.hash(data.newPassword,{type:argon2.argon2id});
  await pool.query("UPDATE users SET password_hash=$1,password_vault=$2 WHERE id=$3",[passwordHash,data.newPasswordVault,q.rows[0].id]);
  await pool.query("DELETE FROM sessions WHERE user_id=$1",[q.rows[0].id]);
  const token=randomToken();
  await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '720 hours')",[hashToken(token),q.rows[0].id]);
  res.json({token,user:{id:q.rows[0].id,username:q.rows[0].username,publicKey:q.rows[0].public_key,passwordVault:data.newPasswordVault}});
}));

app.post("/api/logout", auth, asyncRoute(async(req,res)=>{
  await pool.query("DELETE FROM sessions WHERE token_hash=$1",[hashToken(req.token)]);
  res.json({ok:true});
}));

app.get("/api/users/:username", auth, asyncRoute(async(req,res)=>{
  const name=usernameSchema.parse(req.params.username);
  const q=await pool.query("SELECT username,public_key FROM users WHERE username=lower($1)",[name]);
  if(!q.rowCount) return res.status(404).json({error:"Kullanıcı bulunamadı."});
  res.json(q.rows[0]);
}));

app.get("/api/me", auth, (req,res)=>res.json({id:req.user.id,username:req.user.username,publicKey:req.user.public_key,profileUrl:`${PUBLIC_URL}/u/${req.user.username}`}));

app.get("/api/messages/pending", auth, asyncRoute(async(req,res)=>{
  const q=await pool.query("SELECT m.id,u.username AS sender,ciphertext,m.created_at FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.recipient_id=$1 ORDER BY m.created_at ASC LIMIT 200",[req.user.id]);
  res.json({messages:q.rows});
}));

app.post("/api/messages", auth, asyncRoute(async(req,res)=>{
  const data=z.object({to:usernameSchema,ciphertext:b64Schema}).parse(req.body);
  const recipient=await pool.query("SELECT id FROM users WHERE username=lower($1)",[data.to]);
  if(!recipient.rowCount) return res.status(404).json({error:"Alıcı bulunamadı."});
  if(recipient.rows[0].id===req.user.id) return res.status(400).json({error:"Kendinize mesaj gönderemezsiniz."});
  const q=await pool.query("INSERT INTO messages(sender_id,recipient_id,ciphertext) VALUES($1,$2,$3) RETURNING id,created_at",[req.user.id,recipient.rows[0].id,data.ciphertext]);
  const packet={type:"message",id:q.rows[0].id,from:req.user.username,ciphertext:data.ciphertext,createdAt:q.rows[0].created_at};
  const peer=sockets.get(recipient.rows[0].id);
  if(peer?.readyState===WebSocket.OPEN) peer.send(JSON.stringify(packet));
  res.status(201).json({id:q.rows[0].id,createdAt:q.rows[0].created_at});
}));

app.delete("/api/messages/:id", auth, asyncRoute(async(req,res)=>{
  await pool.query("DELETE FROM messages WHERE id=$1 AND recipient_id=$2",[req.params.id,req.user.id]);
  res.json({ok:true});
}));

app.get("/u/:username", (req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.get("*", (req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));

app.use((err,_req,res,_next)=>{
  if(err instanceof z.ZodError) return res.status(400).json({error:"Geçersiz bilgi.",details:err.issues.map(x=>x.path.join("."))});
  console.error(err); res.status(500).json({error:"Sunucu hatası."});
});

await init();
const server=app.listen(PORT,()=>console.log(`NOVA listening on ${PORT}`));
const wss=new WebSocketServer({noServer:true});
server.on("upgrade",async(req,socket,head)=>{
  try{
    const url=new URL(req.url,"http://localhost");
    if(url.pathname!=="/ws") return socket.destroy();
    const token=url.searchParams.get("token");
    if(!token) return socket.destroy();
    const q=await pool.query("SELECT user_id FROM sessions WHERE token_hash=$1 AND expires_at>now()",[hashToken(token)]);
    if(!q.rowCount) return socket.destroy();
    wss.handleUpgrade(req,socket,head,ws=>{ws.userId=q.rows[0].user_id;wss.emit("connection",ws);});
  }catch{socket.destroy();}
});
wss.on("connection",ws=>{
  const old=sockets.get(ws.userId); if(old) old.close();
  sockets.set(ws.userId,ws);
  ws.on("message",async raw=>{
    try{
      const msg=JSON.parse(raw.toString());
      if(msg.type==="ack" && typeof msg.id==="string") await pool.query("DELETE FROM messages WHERE id=$1 AND recipient_id=$2",[msg.id,ws.userId]);
      if(msg.type==="ping") ws.send(JSON.stringify({type:"pong"}));
    }catch{}
  });
  ws.on("close",()=>{if(sockets.get(ws.userId)===ws)sockets.delete(ws.userId);});
});
