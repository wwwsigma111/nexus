import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import pkg from "pg";
import dotenv from "dotenv";

dotenv.config();
const { Pool } = pkg;

const app = express();
app.use(cors());
app.use(express.json());

// Connect to Railway PostgreSQL
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Helper: run SQL
async function query(sql, params) {
  const result = await pool.query(sql, params);
  return result.rows;
}

// Create tables if not exist
async function initDB() {
  await query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS leaderboard (
      user_id INTEGER REFERENCES users(id),
      score INTEGER DEFAULT 0
    );
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS saves (
      user_id INTEGER REFERENCES users(id),
      save_data TEXT
    );
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS unlocks (
      user_id INTEGER REFERENCES users(id),
      unlock_data TEXT
    );
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS bans (
      user_id INTEGER REFERENCES users(id),
      reason TEXT,
      banned_at TIMESTAMP DEFAULT NOW()
    );
  `);
}

initDB();

// ----------------------
// AUTH
// ----------------------

app.post("/signup", async (req, res) => {
  const { username, password } = req.body;

  const hash = await bcrypt.hash(password, 10);

  try {
    await query(
      "INSERT INTO users (username, password_hash) VALUES ($1, $2)",
      [username, hash]
    );
    res.json({ success: true });
  } catch {
    res.json({ success: false, error: "Username already exists" });
  }
});

app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const rows = await query(
    "SELECT * FROM users WHERE username = $1",
    [username]
  );

  if (rows.length === 0) return res.json({ success: false });

  const user = rows[0];
  const match = await bcrypt.compare(password, user.password_hash);

  if (!match) return res.json({ success: false });

  res.json({ success: true, user_id: user.id });
});

// ----------------------
// LEADERBOARD
// ----------------------

app.post("/leaderboard/update", async (req, res) => {
  const { user_id, score } = req.body;

  await query(
    `
    INSERT INTO leaderboard (user_id, score)
    VALUES ($1, $2)
    ON CONFLICT (user_id)
    DO UPDATE SET score = EXCLUDED.score;
    `,
    [user_id, score]
  );

  res.json({ success: true });
});

app.get("/leaderboard", async (req, res) => {
  const rows = await query(
    "SELECT users.username, leaderboard.score FROM leaderboard JOIN users ON leaderboard.user_id = users.id ORDER BY score DESC LIMIT 50"
  );
  res.json(rows);
});

// ----------------------
// RPG SAVE / LOAD
// ----------------------

app.post("/save", async (req, res) => {
  const { user_id, data } = req.body;

  await query(
    `
    INSERT INTO saves (user_id, save_data)
    VALUES ($1, $2)
    ON CONFLICT (user_id)
    DO UPDATE SET save_data = EXCLUDED.save_data;
    `,
    [user_id, data]
  );

  res.json({ success: true });
});

app.get("/load/:user_id", async (req, res) => {
  const rows = await query(
    "SELECT save_data FROM saves WHERE user_id = $1",
    [req.params.user_id]
  );
  res.json(rows[0] || {});
});

// ----------------------
// UNLOCKS
// ----------------------

app.post("/unlocks", async (req, res) => {
  const { user_id, data } = req.body;

  await query(
    `
    INSERT INTO unlocks (user_id, unlock_data)
    VALUES ($1, $2)
    ON CONFLICT (user_id)
    DO UPDATE SET unlock_data = EXCLUDED.unlock_data;
    `,
    [user_id, data]
  );

  res.json({ success: true });
});

app.get("/unlocks/:user_id", async (req, res) => {
  const rows = await query(
    "SELECT unlock_data FROM unlocks WHERE user_id = $1",
    [req.params.user_id]
  );
  res.json(rows[0] || {});
});

// ----------------------
// ADMIN: BAN SYSTEM
// ----------------------

app.post("/ban", async (req, res) => {
  const { user_id, reason } = req.body;

  await query(
    "INSERT INTO bans (user_id, reason) VALUES ($1, $2)",
    [user_id, reason]
  );

  res.json({ success: true });
});

app.get("/ban/:user_id", async (req, res) => {
  const rows = await query(
    "SELECT * FROM bans WHERE user_id = $1",
    [req.params.user_id]
  );
  res.json(rows[0] || {});
});

// ----------------------

app.get("/", (req, res) => {
  res.send("Neon Nexus Backend Running");
});

app.listen(process.env.PORT || 3000, () =>
  console.log("Server running")
);
