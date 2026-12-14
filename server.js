require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const STARTING_COINS = 1000;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Set a strong JWT_SECRET (at least 32 characters) in .env");
  process.exit(1);
}
if (!ADMIN_EMAIL || ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 12 characters) in .env");
  process.exit(1);
}

const db = new Database(process.env.DB_FILE || "m4wins.sqlite");
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE,
 display_name TEXT NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'player' CHECK(role IN ('player','admin')),
 coins INTEGER NOT NULL DEFAULT 1000 CHECK(coins >= 0),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS rounds (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 game TEXT NOT NULL,
 choice TEXT NOT NULL,
 result TEXT NOT NULL,
 delta INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS coin_ledger (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL,
 reason TEXT NOT NULL,
 actor_user_id INTEGER REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const findUser = db.prepare("SELECT id,email,display_name,role,coins,created_at FROM users WHERE id=?");
const userByEmail = db.prepare("SELECT * FROM users WHERE email=?");
const createUser = db.prepare("INSERT INTO users(email,display_name,password_hash,role,coins) VALUES(?,?,?,'player',?)");
const addLedger = db.prepare("INSERT INTO coin_ledger(user_id,amount,reason,actor_user_id) VALUES(?,?,?,?)");

// Bootstrap the configured administrator once. Never expose public admin registration.
if (!userByEmail.get(ADMIN_EMAIL)) {
  const hash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
  const info = db.prepare("INSERT INTO users(email,display_name,password_hash,role,coins) VALUES(?,?,?,'admin',?)")
    .run(ADMIN_EMAIL, "M4 Administrator", hash, STARTING_COINS);
  addLedger.run(info.lastInsertRowid, STARTING_COINS, "Initial virtual demo balance", info.lastInsertRowid);
}

app.use(helmet());
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/", rateLimit({ windowMs: 60 * 1000, limit: 100, standardHeaders: "draft-7", legacyHeaders: false }));
app.use("/api/auth/", rateLimit({ windowMs: 15 * 60 * 1000, limit: 15, standardHeaders: "draft-7", legacyHeaders: false }));

function cleanUser(row) {
  return { id: row.id, email: row.email, displayName: row.display_name, role: row.role, coins: row.coins, createdAt: row.created_at };
}
function signToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: "12h", issuer: "m4-wins" });
}
function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: "m4-wins" });
    const row = findUser.get(Number(payload.sub));
    if (!row) return res.status(401).json({ error: "Account not found." });
    req.user = row;
    next();
  } catch {
    return res.status(401).json({ error: "Please sign in again." });
  }
}
function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Administrator access required." });
  next();
}
function validEmail(email) {
  return typeof email === "string" && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

app.get("/api/health", (req,res) => res.json({ ok: true, app: "M4 WINS", mode: "virtual-coins-only" }));

app.post("/api/auth/register", (req,res) => {
  const { email, password, displayName } = req.body || {};
  const normalized = String(email || "").trim().toLowerCase();
  const name = String(displayName || "").trim();
  if (!validEmail(normalized)) return res.status(400).json({ error: "Enter a valid email address." });
  if (name.length < 2 || name.length > 32) return res.status(400).json({ error: "Display name must be 2–32 characters." });
  if (typeof password !== "string" || password.length < 10 || password.length > 128)
    return res.status(400).json({ error: "Password must be 10–128 characters." });
  if (userByEmail.get(normalized)) return res.status(409).json({ error: "An account with that email already exists." });
  try {
    const hash = bcrypt.hashSync(password, 12);
    const info = createUser.run(normalized, name, hash, STARTING_COINS);
    addLedger.run(info.lastInsertRowid, STARTING_COINS, "Welcome virtual coins", info.lastInsertRowid);
    const user = findUser.get(info.lastInsertRowid);
    res.status(201).json({ token: signToken(user), user: cleanUser(user) });
  } catch (e) { res.status(500).json({ error: "Could not create account." }); }
});

app.post("/api/auth/login", (req,res) => {
  const normalized = String((req.body || {}).email || "").trim().toLowerCase();
  const password = (req.body || {}).password;
  const user = userByEmail.get(normalized);
  if (!user || typeof password !== "string" || !bcrypt.compareSync(password, user.password_hash))
    return res.status(401).json({ error: "Email or password is incorrect." });
  const publicUser = findUser.get(user.id);
  res.json({ token: signToken(publicUser), user: cleanUser(publicUser) });
});

app.get("/api/me", auth, (req,res) => res.json({ user: cleanUser(findUser.get(req.user.id)) }));

app.get("/api/history", auth, (req,res) => {
  const rows = db.prepare("SELECT id,game,choice,result,delta,created_at FROM rounds WHERE user_id=? ORDER BY id DESC LIMIT 50").all(req.user.id);
  res.json({ history: rows });
});

// Practice-only game: one round costs 10 virtual coins; a matching choice earns 15 virtual coins.
// Results are generated on the server and are not a forecast or a money game.
app.post("/api/game/colour/play", auth, (req,res) => {
  const choice = String((req.body || {}).choice || "").toUpperCase();
  if (!["GOLD","RED","GREEN"].includes(choice)) return res.status(400).json({ error: "Choose GOLD, RED or GREEN." });
  const tx = db.transaction(() => {
    const current = db.prepare("SELECT coins FROM users WHERE id=?").get(req.user.id);
    if (!current || current.coins < 10) throw new Error("NOT_ENOUGH_COINS");
    const outcome = ["GOLD","RED","GREEN"][crypto.randomInt(0,3)];
    const won = choice === outcome;
    const delta = won ? 5 : -10; // 10 VC practice entry; winner receives 15 VC total (net +5).
    db.prepare("UPDATE users SET coins=coins+? WHERE id=?").run(delta, req.user.id);
    db.prepare("INSERT INTO rounds(user_id,game,choice,result,delta) VALUES(?,'Colour Rush',?,?,?)").run(req.user.id, choice, outcome, delta);
    addLedger.run(req.user.id, delta, "Colour Rush practice round", null);
    return { outcome, won, delta, coins: db.prepare("SELECT coins FROM users WHERE id=?").get(req.user.id).coins };
  });
  try { res.json(tx()); }
  catch (e) { if (e.message === "NOT_ENOUGH_COINS") return res.status(400).json({ error: "Not enough virtual coins." }); res.status(500).json({ error: "Practice round failed." }); }
});

app.get("/api/admin/users", auth, adminOnly, (req,res) => {
  const users = db.prepare("SELECT id,email,display_name,role,coins,created_at FROM users ORDER BY id DESC LIMIT 200").all();
  res.json({ users: users.map(cleanUser) });
});
app.get("/api/admin/ledger", auth, adminOnly, (req,res) => {
  const rows = db.prepare(`SELECT l.id,l.user_id,u.email,l.amount,l.reason,l.created_at
    FROM coin_ledger l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 200`).all();
  res.json({ ledger: rows });
});
app.post("/api/admin/users/:id/coins", auth, adminOnly, (req,res) => {
  const id = Number(req.params.id), amount = Number((req.body || {}).amount);
  const reason = String((req.body || {}).reason || "Admin virtual coin adjustment").trim().slice(0,120);
  if (!Number.isSafeInteger(id) || !Number.isSafeInteger(amount) || amount === 0 || Math.abs(amount) > 100000)
    return res.status(400).json({ error: "Use a non-zero whole-number adjustment up to 100,000 VC." });
  const tx = db.transaction(() => {
    const target = db.prepare("SELECT id,coins FROM users WHERE id=?").get(id);
    if (!target) throw new Error("NO_USER");
    if (target.coins + amount < 0) throw new Error("NEGATIVE_BALANCE");
    db.prepare("UPDATE users SET coins=coins+? WHERE id=?").run(amount,id);
    addLedger.run(id,amount,reason,req.user.id);
    return findUser.get(id);
  });
  try { res.json({ user: cleanUser(tx()) }); }
  catch(e) {
    if(e.message==="NO_USER") return res.status(404).json({error:"User not found."});
    if(e.message==="NEGATIVE_BALANCE") return res.status(400).json({error:"Adjustment would make the balance negative."});
    res.status(500).json({error:"Adjustment failed."});
  }
});

app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT, () => console.log(`M4 WINS running at http://localhost:${PORT}`));
