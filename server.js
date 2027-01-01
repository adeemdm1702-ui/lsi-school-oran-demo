import express from "express";
import helmet from "helmet";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const { Pool } = pg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT || 10000);
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : undefined
}) : null;

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "32kb" }));
app.use(express.static(__dirname));

const requireDb = (req, res, next) => {
  if (!pool) return res.status(503).json({ error: "Database not configured yet." });
  next();
};
const auth = (req, res, next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  try { req.admin = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({ error: "Session invalide. Veuillez vous reconnecter." }); }
};
const requireRole = role => (req, res, next) => {
  if (req.admin?.role !== role) return res.status(403).json({ error: "Accès non autorisé." });
  next();
};
const demoRegistrations = [
  { id: 9001, first_name: "Amine", last_name: "Bensalem", phone: "0550 12 34 56", email: "amine.demo@example.test", course: "Anglais général", status: "new", created_at: "2026-12-20T10:00:00Z" },
  { id: 9002, first_name: "Sarah", last_name: "Khellaf", phone: "0661 22 33 44", email: "sarah.demo@example.test", course: "Marketing digital", status: "reviewing", created_at: "2026-12-19T11:30:00Z" },
  { id: 9003, first_name: "Yacine", last_name: "Merabet", phone: "0770 45 67 89", email: "yacine.demo@example.test", course: "Comptabilité & fiscalité", status: "accepted", created_at: "2026-12-18T09:15:00Z" }
];

async function initialize() {
  if (!pool) return console.warn("DATABASE_URL missing: API is in setup mode.");
  // Keep every LSI School table inside its own PostgreSQL schema.
  // Never create or modify tables in the shared public schema.
  await pool.query("CREATE SCHEMA IF NOT EXISTS lsi_school");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS lsi_school.registration_requests (
      id BIGSERIAL PRIMARY KEY,
      first_name VARCHAR(100) NOT NULL,
      last_name VARCHAR(100) NOT NULL,
      phone VARCHAR(40) NOT NULL,
      email VARCHAR(254),
      course VARCHAR(120) NOT NULL,
      status VARCHAR(30) NOT NULL DEFAULT 'new',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS registration_requests_created_at_idx
      ON lsi_school.registration_requests(created_at DESC)
  `);
}

app.get("/api/health", async (_req, res) => {
  try {
    if (pool) await pool.query("SELECT 1");
    res.json({ ok: true, database: pool ? "connected" : "not_configured" });
  } catch { res.status(503).json({ ok: false, database: "unavailable" }); }
});

app.post("/api/public/registrations", requireDb, async (req, res) => {
  const { first, last, phone, email = "", course } = req.body || {};
  if (![first, last, phone, course].every(v => typeof v === "string" && v.trim())) {
    return res.status(400).json({ error: "Veuillez remplir les champs obligatoires." });
  }
  if (first.length > 100 || last.length > 100 || phone.length > 40 || email.length > 254 || course.length > 120) {
    return res.status(400).json({ error: "Certaines informations sont trop longues." });
  }
  try {
    const result = await pool.query(
      "INSERT INTO lsi_school.registration_requests(first_name,last_name,phone,email,course) VALUES($1,$2,$3,$4,$5) RETURNING id,created_at",
      [first.trim(), last.trim(), phone.trim(), email.trim() || null, course.trim()]
    );
    res.status(201).json({ ok: true, requestId: result.rows[0].id, message: "Votre demande a bien été reçue." });
  } catch (error) {
    console.error("Registration insert failed:", error.message);
    res.status(500).json({ error: "Impossible d'enregistrer la demande pour le moment." });
  }
});

app.post("/api/admin/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD_HASH || !process.env.JWT_SECRET) {
    return res.status(503).json({ error: "L'accès administrateur n'est pas encore configuré." });
  }
  const demoEmail = process.env.DEMO_ADMIN_EMAIL || "";
  const demoPassword = process.env.DEMO_ADMIN_PASSWORD || "";
  if (demoEmail && demoPassword && typeof email === "string" && typeof password === "string"
      && email.toLowerCase() === demoEmail.toLowerCase() && password === demoPassword) {
    const token = jwt.sign({ role: "demo", email: demoEmail }, process.env.JWT_SECRET, { expiresIn: "8h" });
    return res.json({ token, admin: { email: demoEmail, role: "demo" } });
  }
  const validEmail = typeof email === "string" && process.env.ADMIN_EMAIL && email.toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase();
  const validPassword = typeof password === "string" && process.env.ADMIN_PASSWORD_HASH && await bcrypt.compare(password, process.env.ADMIN_PASSWORD_HASH);
  if (!validEmail || !validPassword) return res.status(401).json({ error: "Identifiants incorrects." });
  const token = jwt.sign({ role: "admin", email: process.env.ADMIN_EMAIL }, process.env.JWT_SECRET, { expiresIn: "8h" });
  res.json({ token, admin: { email: process.env.ADMIN_EMAIL, role: "admin" } });
});

app.get("/api/demo/registrations", auth, requireRole("demo"), (_req, res) => {
  res.json({ registrations: demoRegistrations });
});
app.patch("/api/demo/registrations/:id/status", auth, requireRole("demo"), (req, res) => {
  const allowed = ["new", "contacted", "reviewing", "accepted", "rejected"];
  if (!allowed.includes(req.body?.status)) return res.status(400).json({ error: "Statut invalide." });
  const item = demoRegistrations.find(x => x.id === Number(req.params.id));
  if (!item) return res.status(404).json({ error: "Demande démo introuvable." });
  item.status = req.body.status;
  res.json({ ok: true, demo: true });
});
app.get("/api/admin/registrations", requireDb, auth, requireRole("admin"), async (_req, res) => {
  const result = await pool.query(
    "SELECT id,first_name,last_name,phone,email,course,status,created_at FROM lsi_school.registration_requests ORDER BY created_at DESC LIMIT 500"
  );
  res.json({ registrations: result.rows });
});

app.patch("/api/admin/registrations/:id/status", requireDb, auth, requireRole("admin"), async (req, res) => {
  const allowed = ["new", "contacted", "reviewing", "accepted", "rejected"];
  const { status } = req.body || {};
  if (!allowed.includes(status)) return res.status(400).json({ error: "Statut invalide." });
  const result = await pool.query("UPDATE lsi_school.registration_requests SET status=$1 WHERE id=$2 RETURNING id", [status, req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: "Demande introuvable." });
  res.json({ ok: true });
});

app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));
initialize().then(() => app.listen(port, "0.0.0.0", () => console.log(`LSI School listening on ${port}`)))
  .catch(error => { console.error("Startup failed:", error); process.exit(1); });
