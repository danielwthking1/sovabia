const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'sovabia-dev-secret-change-me';

app.use(cors());
app.use(express.json());

// Serve the three portals as static files
app.use(express.static(path.join(__dirname, '..', 'public')));

// ---------- HELPERS ----------
function sign(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
}
function auth(role) {
  return (req, res, next) => {
    const h = req.headers.authorization || '';
    const token = h.startsWith('Bearer ') ? h.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'No token' });
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      if (role && decoded.role !== role) return res.status(403).json({ error: 'Forbidden' });
      req.user = decoded;
      next();
    } catch {
      res.status(401).json({ error: 'Invalid token' });
    }
  };
}

// ============================================================
// LANDLORD AUTH
// ============================================================
app.post('/api/auth/landlord', (req, res) => {
  const { pin } = req.body;
  const row = db.prepare(`SELECT value FROM settings WHERE key='landlord_pin'`).get();
  if (!row || !bcrypt.compareSync(String(pin || ''), row.value)) {
    return res.status(401).json({ error: 'Invalid PIN' });
  }
  res.json({ token: sign({ role: 'landlord' }) });
});

// ============================================================
// RESIDENT AUTH (Room Number + Unique Password)
// ============================================================
app.post('/api/auth/resident/login', (req, res) => {
  const { roomCode, password } = req.body;
  const m = String(roomCode || '').toUpperCase().match(/^([ABC])(\d{1,2})$/);
  if (!m) return res.status(400).json({ error: 'Invalid room code' });
  const part = m[1], num = Number(m[2]);
  const room = db.prepare(`SELECT * FROM rooms WHERE part=? AND number=?`).get(part, num);
  if (!room) return res.status(404).json({ error: 'Room not found' });

  if (!bcrypt.compareSync(String(password || ''), room.password_hash)) {
    return res.status(401).json({ error: 'Incorrect password' });
  }

  // If room has a resident already, sign them in
  if (room.resident_id) {
    const resident = db.prepare(`SELECT * FROM residents WHERE id=?`).get(room.resident_id);
    if (!resident) return res.status(500).json({ error: 'Resident missing' });
    const token = sign({ role: 'resident', residentId: resident.id, part, room: num });
    return res.json({ token, resident });
  }

  // Room is free → caller must complete registration separately
  return res.json({ needsRegistration: true, part, room: num, price: room.price });
});

app.post('/api/auth/resident/register', (req, res) => {
  const { name, phone, roomCode, password } = req.body;
  if (!name || !phone) return res.status(400).json({ error: 'Name and phone required' });
  const m = String(roomCode || '').toUpperCase().match(/^([ABC])(\d{1,2})$/);
  if (!m) return res.status(400).json({ error: 'Invalid room code' });
  const part = m[1], num = Number(m[2]);
  const room = db.prepare(`SELECT * FROM rooms WHERE part=? AND number=?`).get(part, num);
  if (!room) return res.status(404).json({ error: 'Room not found' });
  if (!bcrypt.compareSync(String(password || ''), room.password_hash)) {
    return res.status(401).json({ error: 'Incorrect password' });
  }
  if (room.resident_id) return res.status(409).json({ error: 'Room is already rented' });

  const dup = db.prepare(`SELECT id FROM residents WHERE phone=?`).get(phone);
  if (dup) return res.status(409).json({ error: 'Phone already registered' });

  const id = 'res_' + Date.now();
  db.prepare(`
    INSERT INTO residents (id, name, phone, part, room, rent_due, next_due_date, lease_start, lease_end, lease_set_by, status)
    VALUES (?, ?, ?, ?, ?, ?, '2026-01-01', 'Pending Landlord', 'Pending Landlord', 'Caretaker / Landlord', 'active')
  `).run(id, name, phone, part, num, room.price);

  db.prepare(`
    UPDATE rooms SET resident_id=?, resident_name=?, resident_phone=? WHERE part=? AND number=?
  `).run(id, name, phone, part, num);

  const resident = db.prepare(`SELECT * FROM residents WHERE id=?`).get(id);
  const token = sign({ role: 'resident', residentId: id, part, room: num });
  res.json({ token, resident });
});

// ============================================================
// PUBLIC: ROOMS LIST (used by all portals)
// ============================================================
app.get('/api/rooms', (req, res) => {
  const part = String(req.query.part || '').toUpperCase();
  let rows;
  if (part && ['A','B','C'].includes(part)) {
    rows = db.prepare(`SELECT part, number, price, resident_id, resident_name, resident_phone FROM rooms WHERE part=? ORDER BY number`).all(part);
  } else {
    rows = db.prepare(`SELECT part, number, price, resident_id, resident_name, resident_phone FROM rooms ORDER BY part, number`).all();
  }
  const grouped = { A: [], B: [], C: [] };
  rows.forEach(r => grouped[r.part].push({
    number: r.number,
    price: r.price,
    resident: r.resident_name,
    phone: r.resident_phone,
    residentId: r.resident_id
  }));
  res.json(grouped);
});

// Expose room password to landlord/caretaker (used in room modal)
app.get('/api/rooms/:part/:number/password', auth(), (req, res) => {
  const { part, number } = req.params;
  const room = db.prepare(`SELECT * FROM rooms WHERE part=? AND number=?`).get(part.toUpperCase(), Number(number));
  if (!room) return res.status(404).json({ error: 'Not found' });
  // We can't recover plaintext from bcrypt hash — so return the deterministic known PIN
  const base = part.toUpperCase() === 'A' ? 100000 : part.toUpperCase() === 'B' ? 200000 : 300000;
  res.json({ password: String(base + Number(number)) });
});

// ============================================================
// RESIDENT ENDPOINTS (auth required)
// ============================================================
app.get('/api/resident/me', auth('resident'), (req, res) => {
  const resident = db.prepare(`SELECT * FROM residents WHERE id=?`).get(req.user.residentId);
  const payments = db.prepare(`SELECT * FROM payments WHERE resident_id=? ORDER BY id DESC`).all(req.user.residentId);
  const maintenance = db.prepare(`SELECT * FROM maintenance WHERE resident_id=? ORDER BY created_at DESC`).all(req.user.residentId);
  const notices = db.prepare(`SELECT * FROM notices WHERE resident_id=? OR part=? ORDER BY id DESC`).all(req.user.residentId, resident.part);
  const documents = db.prepare(`SELECT * FROM documents WHERE resident_id=? ORDER BY id DESC`).all(req.user.residentId);
  const moveOutRequests = db.prepare(`SELECT * FROM moveout_requests WHERE resident_id=? ORDER BY id DESC`).all(req.user.residentId);
  res.json({ resident, payments, maintenance, notices, documents, moveOutRequests });
});

app.post('/api/resident/payments', auth('resident'), (req, res) => {
  const resident = db.prepare(`SELECT * FROM residents WHERE id=?`).get(req.user.residentId);
  const amount = req.body.amount || resident.rent_due;
  const ref = 'PAY-' + Date.now().toString().slice(-6);
  db.prepare(`INSERT INTO payments (resident_id, amount, method, ref, date) VALUES (?, ?, ?, ?, ?)`)
    .run(resident.id, amount, 'Card / Transfer', ref, new Date().toISOString().slice(0,10));
  res.json({ ok: true, ref });
});

app.post('/api/resident/maintenance', auth('resident'), (req, res) => {
  const { category, description } = req.body;
  const id = 'MR-' + Date.now().toString().slice(-5);
  db.prepare(`INSERT INTO maintenance (id, resident_id, category, description) VALUES (?, ?, ?, ?)`)
    .run(id, req.user.residentId, category || 'Other', description || '');
  res.json({ ok: true, id });
});

app.post('/api/resident/moveout', auth('resident'), (req, res) => {
  const { type, date, note } = req.body;
  db.prepare(`INSERT INTO moveout_requests (resident_id, type, date, note) VALUES (?, ?, ?, ?)`)
    .run(req.user.residentId, type, date, note || '');
  res.json({ ok: true });
});

// ============================================================
// STAFF ENDPOINTS (landlord or caretaker)
// ============================================================
app.get('/api/residents', auth(), (req, res) => {
  const rows = db.prepare(`SELECT * FROM residents ORDER BY created_at DESC`).all();
  res.json(rows);
});

app.post('/api/rooms/:part/:number/status', auth(), (req, res) => {
  const { part, number } = req.params;
  const { status, name, phone } = req.body;
  const p = part.toUpperCase(), n = Number(number);
  const room = db.prepare(`SELECT * FROM rooms WHERE part=? AND number=?`).get(p, n);
  if (!room) return res.status(404).json({ error: 'Room not found' });

  if (status === 'Available') {
    if (room.resident_id) db.prepare(`DELETE FROM residents WHERE id=?`).run(room.resident_id);
    db.prepare(`UPDATE rooms SET resident_id=NULL, resident_name=NULL, resident_phone=NULL WHERE part=? AND number=?`).run(p, n);
    return res.json({ ok: true });
  }
  if (status === 'Rented') {
    if (!name || !phone) return res.status(400).json({ error: 'Name and phone required' });
    const id = 'res_' + Date.now();
    db.prepare(`
      INSERT INTO residents (id, name, phone, part, room, rent_due, next_due_date, lease_start, lease_end, lease_set_by, status)
      VALUES (?, ?, ?, ?, ?, ?, '2026-01-01', 'Pending Landlord', 'Pending Landlord', 'Caretaker / Landlord', 'active')
    `).run(id, name, phone, p, n, room.price);
    db.prepare(`UPDATE rooms SET resident_id=?, resident_name=?, resident_phone=? WHERE part=? AND number=?`).run(id, name, phone, p, n);
    return res.json({ ok: true, residentId: id });
  }
  res.status(400).json({ error: 'Invalid status' });
});

// Approvals
app.get('/api/approvals', auth(), (req, res) => {
  const bookings = db.prepare(`SELECT * FROM bookings WHERE status='Pending'`).all();
  const moveouts = db.prepare(`
    SELECT m.*, r.name AS resident_name, r.part AS part, r.room AS room
    FROM moveout_requests m JOIN residents r ON m.resident_id = r.id
    WHERE m.status='Pending'
  `).all();
  const maint = db.prepare(`
    SELECT m.*, r.name AS resident_name, r.part AS part, r.room AS room
    FROM maintenance m JOIN residents r ON m.resident_id = r.id
    WHERE m.status != 'Resolved'
  `).all();
  res.json({ bookings, moveouts, maint });
});

app.post('/api/approvals/booking/:id', auth(), (req, res) => {
  const { action } = req.body; // 'Approved' | 'Declined'
  db.prepare(`UPDATE bookings SET status=? WHERE id=?`).run(action, req.params.id);
  res.json({ ok: true });
});

app.post('/api/approvals/moveout/:id', auth(), (req, res) => {
  const { action } = req.body;
  const reqRow = db.prepare(`SELECT * FROM moveout_requests WHERE id=?`).get(req.params.id);
  if (!reqRow) return res.status(404).json({ error: 'Not found' });
  db.prepare(`UPDATE moveout_requests SET status=? WHERE id=?`).run(action, req.params.id);

  if (action === 'Approved' && reqRow.type === 'Renewal') {
    // extend lease_end +12 months
    const resident = db.prepare(`SELECT * FROM residents WHERE id=?`).get(reqRow.resident_id);
    const curEnd = resident.lease_end && /^\d{4}-\d{2}-\d{2}$/.test(resident.lease_end)
      ? new Date(resident.lease_end)
      : new Date();
    curEnd.setMonth(curEnd.getMonth() + 12);
    db.prepare(`UPDATE residents SET lease_end=? WHERE id=?`).run(curEnd.toISOString().slice(0,10), resident.id);
  }
  if (action === 'Approved' && reqRow.type === 'Move Out') {
    const resident = db.prepare(`SELECT * FROM residents WHERE id=?`).get(reqRow.resident_id);
    db.prepare(`UPDATE rooms SET resident_id=NULL, resident_name=NULL, resident_phone=NULL WHERE part=? AND number=?`)
      .run(resident.part, resident.room);
    db.prepare(`UPDATE residents SET status='moved-out' WHERE id=?`).run(resident.id);
  }
  res.json({ ok: true });
});

app.post('/api/approvals/maintenance/:id', auth(), (req, res) => {
  const { status } = req.body; // 'In Progress' | 'Resolved'
  db.prepare(`UPDATE maintenance SET status=? WHERE id=?`).run(status, req.params.id);
  res.json({ ok: true });
});

// Lease edit
app.post('/api/residents/:id/lease', auth(), (req, res) => {
  const { leaseStart, leaseEnd, rentDue } = req.body;
  const r = db.prepare(`SELECT * FROM residents WHERE id=?`).get(req.params.id);
  if (!r) return res.status(404).json({ error: 'Not found' });
  db.prepare(`UPDATE residents SET lease_start=?, lease_end=?, rent_due=? WHERE id=?`)
    .run(leaseStart, leaseEnd, rentDue, r.id);
  db.prepare(`UPDATE rooms SET price=? WHERE part=? AND number=?`)
    .run(rentDue, r.part, r.room);
  res.json({ ok: true });
});

// Tenant status
app.post('/api/residents/:id/status', auth(), (req, res) => {
  db.prepare(`UPDATE residents SET status=? WHERE id=?`).run(req.body.status, req.params.id);
  res.json({ ok: true });
});

// Notices
app.post('/api/notices', auth(), (req, res) => {
  const { target, title, body, postedBy } = req.body;
  const date = new Date().toISOString().slice(0,10);
  if (target === 'all') {
    db.prepare(`SELECT id FROM residents`).all().forEach(r => {
      db.prepare(`INSERT INTO notices (resident_id, part, title, body, posted_by, date) VALUES (?, NULL, ?, ?, ?, ?)`)
        .run(r.id, title, body, postedBy || 'Landlord', date);
    });
  } else {
    db.prepare(`SELECT id FROM residents WHERE part=?`).all(target).forEach(r => {
      db.prepare(`INSERT INTO notices (resident_id, part, title, body, posted_by, date) VALUES (?, ?, ?, ?, ?, ?)`)
        .run(r.id, target, title, body, postedBy || 'Landlord', date);
    });
  }
  res.json({ ok: true });
});

// Documents
app.post('/api/documents', auth(), (req, res) => {
  const { residentId, title, file, uploadedBy } = req.body;
  db.prepare(`INSERT INTO documents (resident_id, title, file, uploaded_by, date) VALUES (?, ?, ?, ?, ?)`)
    .run(residentId, title, file, uploadedBy || 'Landlord', new Date().toISOString().slice(0,10));
  res.json({ ok: true });
});

// ============================================================
// BOOKINGS (created by residents, approved by staff)
// ============================================================
app.post('/api/bookings', (req, res) => {
  const { part, room, price, name, phone, email, moveIn, note } = req.body;
  const id = 'bk_' + Date.now();
  db.prepare(`
    INSERT INTO bookings (id, part, room, price, name, phone, email, move_in, note)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, part, room, price, name, phone, email || '', moveIn, note || '');
  res.json({ ok: true, id });
});

// ============================================================
// HEALTH
// ============================================================
app.get('/api/health', (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

// ============================================================
// START
// ============================================================
app.listen(PORT, () => {
  console.log(`🚀 Sovabia backend running at http://localhost:${PORT}`);
  console.log(`   Portals: http://localhost:${PORT}/landlord.html`);
  console.log(`            http://localhost:${PORT}/caretaker.html`);
  console.log(`            http://localhost:${PORT}/tenant.html`);
});