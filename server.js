'use strict';
// ═══════════════════════════════════════════════════════════
//  EMEKA FOODS & LOUNGE — REST API  (Node.js + Express + SQLite)
// ═══════════════════════════════════════════════════════════

const express = require('express');
const Database = require('better-sqlite3');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const cors     = require('cors');
const path     = require('path');

const app        = express();
const PORT       = 3001;
const JWT_SECRET = 'emeka-foods-secret-jwt-2026-xk9q';

// ── Database ─────────────────────────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'emeka.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    email         TEXT    UNIQUE NOT NULL,
    phone         TEXT,
    password_hash TEXT    NOT NULL,
    created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS orders (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL,
    order_type       TEXT    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'pending',
    total            INTEGER NOT NULL,
    payment_method   TEXT    NOT NULL,
    payment_status   TEXT    NOT NULL DEFAULT 'pending',
    delivery_address TEXT,
    notes            TEXT,
    created_at       DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS order_items (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id   INTEGER NOT NULL,
    item_id    INTEGER NOT NULL,
    item_name  TEXT    NOT NULL,
    item_price INTEGER NOT NULL,
    quantity   INTEGER NOT NULL,
    FOREIGN KEY (order_id) REFERENCES orders(id)
  );
`);

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(cors({ origin: '*' }));
app.use(express.json());
app.use(express.static(path.join(__dirname)));   // serve frontend files

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Please log in to continue.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ── Auth: Register ────────────────────────────────────────────────────────────
app.post('/api/auth/register', (req, res) => {
  const { name, email, phone, password } = req.body || {};

  if (!name || !email || !password)
    return res.status(400).json({ error: 'Full name, email and password are required.' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });

  const normalEmail = email.trim().toLowerCase();
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(normalEmail))
    return res.status(409).json({ error: 'An account with that email already exists.' });

  const hash = bcrypt.hashSync(password, 12);
  const { lastInsertRowid: id } = db.prepare(
    'INSERT INTO users (name, email, phone, password_hash) VALUES (?,?,?,?)'
  ).run(name.trim(), normalEmail, phone?.trim() || null, hash);

  const user  = { id, name: name.trim(), email: normalEmail, phone: phone?.trim() || null };
  const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
  res.status(201).json({ token, user });
});

// ── Auth: Login ───────────────────────────────────────────────────────────────
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const row = db.prepare('SELECT * FROM users WHERE email = ?').get((email || '').trim().toLowerCase());

  if (!row || !bcrypt.compareSync(password || '', row.password_hash))
    return res.status(401).json({ error: 'Incorrect email or password.' });

  const user  = { id: row.id, name: row.name, email: row.email, phone: row.phone };
  const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user });
});

// ── Auth: Me ──────────────────────────────────────────────────────────────────
app.get('/api/auth/me', requireAuth, (req, res) => {
  const user = db.prepare('SELECT id, name, email, phone, created_at FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ user });
});

// ── Orders: Create ────────────────────────────────────────────────────────────
app.post('/api/orders', requireAuth, (req, res) => {
  const { order_type, items, payment_method, delivery_address, notes } = req.body || {};

  if (!items?.length)
    return res.status(400).json({ error: 'Your order has no items.' });
  if (!['dine-in', 'takeaway', 'delivery'].includes(order_type))
    return res.status(400).json({ error: 'Invalid order type.' });
  if (!['card', 'bank-transfer'].includes(payment_method))
    return res.status(400).json({ error: 'Invalid payment method.' });
  if (order_type === 'delivery' && !delivery_address?.trim())
    return res.status(400).json({ error: 'A delivery address is required.' });

  const total        = items.reduce((s, i) => s + (i.price * i.quantity), 0);
  const payStatus    = payment_method === 'card'  ? 'paid'             : 'pending';
  const orderStatus  = payment_method === 'card'  ? 'confirmed'        : 'awaiting payment';

  const placeOrder = db.transaction(() => {
    const { lastInsertRowid: orderId } = db.prepare(`
      INSERT INTO orders (user_id, order_type, status, total, payment_method, payment_status, delivery_address, notes)
      VALUES (?,?,?,?,?,?,?,?)
    `).run(req.user.id, order_type, orderStatus, total, payment_method, payStatus,
           delivery_address?.trim() || null, notes?.trim() || null);

    const insertItem = db.prepare(`
      INSERT INTO order_items (order_id, item_id, item_name, item_price, quantity)
      VALUES (?,?,?,?,?)
    `);
    items.forEach(i => insertItem.run(orderId, i.id, i.name, i.price, i.quantity));
    return orderId;
  });

  const orderId = placeOrder();
  res.status(201).json({ success: true, orderId, total, status: orderStatus, paymentStatus: payStatus });
});

// ── Orders: List ──────────────────────────────────────────────────────────────
app.get('/api/orders', requireAuth, (req, res) => {
  const orders = db.prepare(
    'SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC'
  ).all(req.user.id);

  const full = orders.map(o => ({
    ...o,
    items: db.prepare('SELECT * FROM order_items WHERE order_id = ?').all(o.id)
  }));
  res.json({ orders: full });
});

// ── Orders: Single ────────────────────────────────────────────────────────────
app.get('/api/orders/:id', requireAuth, (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?')
                  .get(Number(req.params.id), req.user.id);
  if (!order) return res.status(404).json({ error: 'Order not found.' });
  res.json({ order: { ...order, items: db.prepare('SELECT * FROM order_items WHERE order_id = ?').all(order.id) } });
});

// ── Start Server ──────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log('\n╔══════════════════════════════════════════╗');
  console.log('║  🍲  EMEKA FOODS API  —  READY           ║');
  console.log(`║  → http://localhost:${PORT}/api             ║`);
  console.log('╚══════════════════════════════════════════╝\n');
});
