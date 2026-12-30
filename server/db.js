const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');

const dbPath = process.env.DB_PATH || path.join(__dirname, 'sovabia.db');
const db = new Database(dbPath);

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ---------- SCHEMA ----------
db.exec(`
CREATE TABLE IF NOT EXISTS rooms (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  part TEXT NOT NULL,
  number INTEGER NOT NULL,
  price INTEGER NOT NULL,
  password_hash TEXT NOT NULL,
  resident_id TEXT,
  resident_name TEXT,
  resident_phone TEXT,
  UNIQUE(part, number)
);

CREATE TABLE IF NOT EXISTS residents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  part TEXT NOT NULL,
  room INTEGER NOT NULL,
  rent_due INTEGER NOT NULL,
  next_due_date TEXT,
  lease_start TEXT,
  lease_end TEXT,
  lease_set_by TEXT,
  status TEXT DEFAULT 'active',
  email TEXT,
  emergency_contact TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  resident_id TEXT NOT NULL,
  amount INTEGER NOT NULL,
  method TEXT,
  ref TEXT,
  date TEXT
);

CREATE TABLE IF NOT EXISTS maintenance (
  id TEXT PRIMARY KEY,
  resident_id TEXT NOT NULL,
  category TEXT,
  description TEXT,
  status TEXT DEFAULT 'Pending',
  sent_by TEXT DEFAULT 'Tenant',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS bookings (
  id TEXT PRIMARY KEY,
  part TEXT, room INTEGER, price INTEGER,
  name TEXT, phone TEXT, email TEXT,
  move_in TEXT, note TEXT,
  status TEXT DEFAULT 'Pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS moveout_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  resident_id TEXT NOT NULL,
  type TEXT, date TEXT, note TEXT,
  status TEXT DEFAULT 'Pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  resident_id TEXT,
  part TEXT,
  title TEXT, body TEXT,
  posted_by TEXT DEFAULT 'Landlord',
  date TEXT,
  read INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  resident_id TEXT NOT NULL,
  title TEXT, file TEXT,
  uploaded_by TEXT DEFAULT 'Landlord',
  date TEXT
);

CREATE TABLE IF NOT EXISTS staff (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT, role TEXT, part TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);
`);

// ---------- SEED ROOMS + UNIQUE PASSWORDS ----------
const parts = ['A', 'B', 'C'];
const ROOMS_PER_PART = 50;

function passwordFor(part, room) {
  const base = part === 'A' ? 100000 : part === 'B' ? 200000 : 300000;
  return String(base + room); // 100001..300050
}
function priceFor(part, room) {
  const base = 350000;
  const partBoost = part === 'A' ? 0 : part === 'B' ? 15000 : 30000;
  const roomStep = (room - 1) * 2500;
  return base + partBoost + roomStep;
}

const countRooms = db.prepare('SELECT COUNT(*) AS c FROM rooms').get().c;
if (countRooms === 0) {
  const insert = db.prepare(`
    INSERT INTO rooms (part, number, price, password_hash)
    VALUES (?, ?, ?, ?)
  `);
  const tx = db.transaction(() => {
    for (const p of parts) {
      for (let i = 1; i <= ROOMS_PER_PART; i++) {
        const pin = passwordFor(p, i);
        const hash = bcrypt.hashSync(pin, 8);
        insert.run(p, i, priceFor(p, i), hash);
      }
    }
  });
  tx();
  console.log('✅ Seeded 150 rooms with unique passwords.');
}

// ---------- DEFAULT LANDLORD PIN ----------
const pinRow = db.prepare(`SELECT value FROM settings WHERE key = 'landlord_pin'`).get();
if (!pinRow) {
  db.prepare(`INSERT INTO settings (key, value) VALUES ('landlord_pin', ?)`)
    .run(bcrypt.hashSync('1234', 10));
  console.log('✅ Default landlord PIN = 1234');
}

module.exports = db;