const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const app = express();
const dataDir = process.env.DATA_DIR || __dirname;
if (process.env.DATA_DIR) fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, 'users.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, user_id TEXT NOT NULL UNIQUE COLLATE NOCASE, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);`);
app.use(express.json({ limit: '10kb' }));
app.get('/health',(_req,res)=>{try{db.prepare('SELECT 1').get();res.json({status:'ok'});}catch{res.status(503).json({status:'unavailable'});}});
function cookie(req, key) { const c=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(key+'=')); return c ? decodeURIComponent(c.slice(key.length+1)) : ''; }
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const passhash = (password, salt) => crypto.scryptSync(password, salt, 64).toString('hex');
function userFor(req) { const token=cookie(req,'pathfinder_session'); if (!token) return null; return db.prepare('SELECT users.id, users.user_id AS userId FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?').get(digest(token),Date.now()) || null; }
function loginCookie(res, id) { const token=crypto.randomBytes(32).toString('base64url'); db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(digest(token),id,Date.now()+604800000); const secure=process.env.NODE_ENV==='production'?'; Secure':''; res.setHeader('Set-Cookie',`pathfinder_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secure}`); }
app.post('/api/register',(req,res)=>{const userId=String(req.body?.userId||'').trim(),password=String(req.body?.password||''); if(!/^[A-Za-z0-9_.-]{3,32}$/.test(userId))return res.status(400).json({error:'User ID must be 3–32 letters, numbers, dots, _ or -.'}); if(password.length<8||password.length>256)return res.status(400).json({error:'Password must be at least 8 characters.'}); const salt=crypto.randomBytes(16).toString('hex'); try {const r=db.prepare('INSERT INTO users(user_id,salt,password_hash) VALUES(?,?,?)').run(userId,salt,passhash(password,salt)); loginCookie(res,r.lastInsertRowid); res.status(201).json({userId});} catch(e) {if(String(e.code).includes('CONSTRAINT'))return res.status(409).json({error:'That user ID is already registered.'}); res.status(500).json({error:'Could not create account.'});}});
app.post('/api/login',(req,res)=>{const userId=String(req.body?.userId||'').trim(),password=String(req.body?.password||''),u=db.prepare('SELECT * FROM users WHERE user_id=? COLLATE NOCASE').get(userId); if(!u)return res.status(401).json({error:'Invalid user ID or password.'}); const actual=Buffer.from(passhash(password,u.salt),'hex'),expected=Buffer.from(u.password_hash,'hex'); if(actual.length!==expected.length||!crypto.timingSafeEqual(actual,expected))return res.status(401).json({error:'Invalid user ID or password.'}); loginCookie(res,u.id); res.json({userId:u.user_id});});
app.get('/api/me',(req,res)=>{const u=userFor(req); res.status(u?200:401).json(u||{error:'Not signed in'});});
app.post('/api/logout',(req,res)=>{const t=cookie(req,'pathfinder_session'); if(t)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(digest(t)); const secure=process.env.NODE_ENV==='production'?'; Secure':''; res.setHeader('Set-Cookie',`pathfinder_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`); res.json({ok:true});});
app.get(['/','/index.html'],(req,res)=>res.sendFile(path.join(__dirname,'outputs','index.html')));
app.use(express.static(path.join(__dirname,'outputs')));
const port=Number(process.env.PORT||3000);
app.listen(port,'0.0.0.0',()=>console.log(`Pathfinder listening on port ${port}`));
