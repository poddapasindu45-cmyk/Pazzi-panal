require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(helmet());
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));

const PORT = Number(process.env.PORT || 3000);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
if (ADMIN_TOKEN.length < 32) {
  console.error("Set ADMIN_TOKEN in .env to a random secret of at least 32 characters.");
  process.exit(1);
}

const dbFile = path.resolve(process.env.DATABASE_FILE || "./data/phantom.sqlite");
fs.mkdirSync(path.dirname(dbFile), { recursive: true });
const db = new Database(dbFile);
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS keys (
    id TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    key_hint TEXT NOT NULL,
    duration_days INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
  );
`);

const hashKey = value => crypto.createHash("sha256").update(value).digest("hex");
const makeKey = days => {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const part = n => Array.from(crypto.randomBytes(n), b => chars[b % chars.length]).join("");
  return `PHANTOM-${days}D-${part(5)}${part(3)}`;
};
function adminOnly(req, res, next) {
  const supplied = (req.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}
const isActive = row => !row.revoked_at && row.expires_at > Date.now();

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "PHANTOM license server" }));

// Admin endpoints: send Authorization: Bearer <ADMIN_TOKEN>.
app.get("/api/admin/keys", adminOnly, (_req, res) => {
  const rows = db.prepare("SELECT id, key_hint, duration_days, created_at, expires_at, revoked_at FROM keys ORDER BY created_at DESC").all();
  res.json(rows.map(r => ({ ...r, status: isActive(r) ? "active" : r.revoked_at ? "revoked" : "expired" })));
});

app.post("/api/admin/keys", adminOnly, (req, res) => {
  const days = Number(req.body.days);
  if (![1, 7, 30].includes(days)) return res.status(400).json({ error: "days must be 1, 7, or 30" });
  const key = makeKey(days);
  const now = Date.now();
  const id = crypto.randomUUID();
  db.prepare("INSERT INTO keys (id,key_hash,key_hint,duration_days,created_at,expires_at) VALUES (?,?,?,?,?,?)")
    .run(id, hashKey(key), key.slice(-4), days, now, now + days * 86400000);
  // The full key is returned only once and is not stored in plaintext.
  res.status(201).json({ id, key, days, created_at: now, expires_at: now + days * 86400000 });
});

app.post("/api/admin/keys/:id/revoke", adminOnly, (req, res) => {
  const result = db.prepare("UPDATE keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL").run(Date.now(), req.params.id);
  if (!result.changes) return res.status(404).json({ error: "Key not found or already revoked" });
  res.json({ ok: true });
});

// Validate a key for an app/service you own. Never use this as a game client modification.
app.post("/api/validate", (req, res) => {
  const key = typeof req.body.key === "string" ? req.body.key.trim() : "";
  if (!key || key.length > 80) return res.status(400).json({ valid: false, error: "Invalid key format" });
  const row = db.prepare("SELECT id, duration_days, expires_at, revoked_at FROM keys WHERE key_hash=?").get(hashKey(key));
  if (!row || !isActive(row)) return res.status(200).json({ valid: false });
  res.json({ valid: true, expires_at: row.expires_at, duration_days: row.duration_days });
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

app.listen(PORT, () => console.log(`PHANTOM license server listening on port ${PORT}`));
