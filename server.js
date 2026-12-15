require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'PUBLIC')));

const uploadDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname.replace(/\s+/g, '_')),
});
const upload = multer({ storage, limits: { fileSize: 5 * 1024 * 1024 } });

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

function isSuperAdmin(user) {
  if (process.env.ADMIN_EMAIL) {
    return (user.email || '').toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase().trim();
  }
  return Number(user.userId) === 1;
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access denied. Login zaroori hai.' });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid ya expired token.' });
    req.user = user;
    req.isSuperAdmin = isSuperAdmin(user);
    next();
  });
}

// Super Admin YA Group Creator dono ko group manage karne ki permission
async function canManageGroup(groupId, user) {
  if (isSuperAdmin(user)) return { exists: true, allowed: true };
  const res = await pool.query('SELECT created_by FROM expense_groups WHERE group_id = $1', [groupId]);
  if (res.rows.length === 0) return { exists: false, allowed: false };
  return { exists: true, allowed: Number(res.rows[0].created_by) === Number(user.userId) };
}

// --- 1. Signup & Login ---
app.post('/api/auth/signup', async (req, res) => {
  const { full_name, email, password } = req.body;
  if (!full_name || !email || !password || password.length < 6) {
    return res.status(400).json({ error: 'Naam, email aur kam se kam 6 character ka password chahiye.' });
  }
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (full_name, email, password_hash) VALUES ($1, $2, $3) RETURNING user_id, full_name, email',
      [full_name.trim(), email.toLowerCase().trim(), hashedPassword]
    );
    const user = result.rows[0];
    const superAdmin = isSuperAdmin({ userId: user.user_id, email: user.email });
    const token = jwt.sign(
      { userId: user.user_id, email: user.email, fullName: user.full_name },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.status(201).json({ token, user: { ...user, isSuperAdmin: superAdmin } });
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Ye email pehle se registered hai.' });
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase().trim()]);
    if (result.rows.length === 0) return res.status(400).json({ error: 'Email ya password galat hai.' });

    const user = result.rows[0];
    const isMatch = await bcrypt.compare(password, user.password_hash || '');
    await pool.query('UPDATE users SET last_login = NOW() WHERE user_id = $1', [user.user_id]);
    if (!isMatch) return res.status(400).json({ error: 'Email ya password galat hai.' });

    const superAdmin = isSuperAdmin({ userId: user.user_id, email: user.email });
    const token = jwt.sign(
      { userId: user.user_id, email: user.email, fullName: user.full_name },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.json({
      token,
      user: { user_id: user.user_id, full_name: user.full_name, email: user.email, isSuperAdmin: superAdmin },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
// Change Password (Logged-in User)
app.post('/api/auth/change-password', authenticateToken, async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  if (!currentPassword || !newPassword) {
    return res.status(400).json({ error: 'Purana aur naya dono password bharna zaroori hai.' });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ error: 'Naya password kam se kam 6 characters ka hona chahiye.' });
  }

  try {
    const result = await pool.query('SELECT password_hash FROM users WHERE user_id = $1', [req.user.userId]);
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'User nahi mila.' });
    }

    const isMatch = await bcrypt.compare(currentPassword, result.rows[0].password_hash);
    if (!isMatch) {
      return res.status(401).json({ error: 'Purana (current) password galat hai.' });
    }

    const newHash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE users SET password_hash = $1 WHERE user_id = $2', [newHash, req.user.userId]);

    res.json({ message: 'Password successfully change ho gaya!' });
  } catch (err) {
    console.error('Change password error:', err);
    res.status(500).json({ error: 'Password change karte waqt server error aaya.' });
  }
});

// --- 2. Groups & Permissions ---
app.get('/api/init', authenticateToken, async (req, res) => {
  try {
    const groups = req.isSuperAdmin
      ? await pool.query('SELECT * FROM expense_groups ORDER BY group_id')
      : await pool.query(
          `SELECT g.* FROM expense_groups g
           JOIN group_members gm ON g.group_id = gm.group_id
           WHERE gm.user_id = $1
           ORDER BY g.group_id`,
          [req.user.userId]
        );
    res.json({
      groups: groups.rows,
      isSuperAdmin: req.isSuperAdmin,
      currentUserId: req.user.userId,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Get All Users Who Have Logged In (ONLY SUPER ADMIN)
app.get('/api/users', authenticateToken, async (req, res) => {
  if (!req.isSuperAdmin) {
    return res.status(403).json({ error: 'Access Denied: Sirf Super Admin hi users list dekh sakta hai.' });
  }
  try {
    const result = await pool.query(
      `SELECT user_id, full_name, email, last_login
       FROM users
       WHERE last_login IS NOT NULL
       ORDER BY last_login DESC, user_id ASC`
    );
    res.json({ users: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/groups', authenticateToken, async (req, res) => {
  const { group_name } = req.body;
  if (!group_name || !group_name.trim()) return res.status(400).json({ error: 'Group name zaroori hai.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query(
      'INSERT INTO expense_groups (group_name, created_by) VALUES ($1, $2) RETURNING *',
      [group_name.trim(), req.user.userId]
    );
    const group = result.rows[0];
    await client.query('INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)', [
      group.group_id,
      req.user.userId,
    ]);
    await client.query('COMMIT');
    res.status(201).json(group);
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.get('/api/groups/:groupId/members', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.user_id, u.full_name, u.email
       FROM users u
       JOIN group_members gm ON u.user_id = gm.user_id
       WHERE gm.group_id = $1
       ORDER BY u.user_id`,
      [req.params.groupId]
    );
    res.json({ members: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Add Member (Super Admin OR Group Creator)
app.post('/api/groups/:groupId/members', authenticateToken, async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email daalna zaroori hai.' });

  try {
    const perm = await canManageGroup(req.params.groupId, req.user);
    if (!perm.exists) return res.status(404).json({ error: 'Group nahi mila.' });
    if (!perm.allowed) return res.status(403).json({ error: 'Sirf Super Admin ya Group Creator hi member add kar sakta hai.' });

    const userRes = await pool.query('SELECT user_id, full_name FROM users WHERE email = $1', [
      email.toLowerCase().trim(),
    ]);
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'Is email se koi user registered nahi hai.' });
    }
    const targetUser = userRes.rows[0];
    await pool.query(
      'INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
      [req.params.groupId, targetUser.user_id]
    );
    res.status(201).json({ message: `${targetUser.full_name} ko group mein add kar diya gaya!` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Remove Member (Super Admin OR Group Creator)
app.delete('/api/groups/:groupId/members/:memberId', authenticateToken, async (req, res) => {
  try {
    const perm = await canManageGroup(req.params.groupId, req.user);
    if (!perm.exists) return res.status(404).json({ error: 'Group nahi mila.' });
    if (!perm.allowed) return res.status(403).json({ error: 'Sirf Super Admin ya Group Creator hi member hata sakta hai.' });

    await pool.query('DELETE FROM group_members WHERE group_id = $1 AND user_id = $2', [
      req.params.groupId,
      req.params.memberId,
    ]);
    res.json({ message: 'Member ko group se hata diya gaya!' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Set Monthly Budget (Super Admin OR Group Creator)
app.put('/api/groups/:groupId/budget', authenticateToken, async (req, res) => {
  const { monthly_budget } = req.body;
  if (monthly_budget === undefined || monthly_budget < 0) {
    return res.status(400).json({ error: 'Valid budget amount daalo.' });
  }
  try {
    const perm = await canManageGroup(req.params.groupId, req.user);
    if (!perm.exists) return res.status(404).json({ error: 'Group nahi mila.' });
    if (!perm.allowed) return res.status(403).json({ error: 'Sirf Super Admin ya Group Creator hi budget set kar sakta hai.' });

    await pool.query('UPDATE expense_groups SET monthly_budget = $1 WHERE group_id = $2', [
      monthly_budget,
      req.params.groupId,
    ]);
    res.json({ message: 'Monthly budget updated!' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Edit Group Name (Super Admin OR Group Creator)
app.put('/api/groups/:groupId', authenticateToken, async (req, res) => {
  const { group_name } = req.body;
  if (!group_name || !group_name.trim()) {
    return res.status(400).json({ error: 'Naya group name zaroori hai.' });
  }
  try {
    const perm = await canManageGroup(req.params.groupId, req.user);
    if (!perm.exists) return res.status(404).json({ error: 'Group nahi mila.' });
    if (!perm.allowed) return res.status(403).json({ error: 'Sirf Super Admin ya Group Creator hi group edit kar sakta hai.' });

    const result = await pool.query(
      'UPDATE expense_groups SET group_name = $1 WHERE group_id = $2 RETURNING *',
      [group_name.trim(), req.params.groupId]
    );
    res.json({ message: 'Group name updated!', group: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Delete Group (Super Admin OR Group Creator)
app.delete('/api/groups/:groupId', authenticateToken, async (req, res) => {
  try {
    const perm = await canManageGroup(req.params.groupId, req.user);
    if (!perm.exists) return res.status(404).json({ error: 'Group nahi mila.' });
    if (!perm.allowed) return res.status(403).json({ error: 'Sirf Super Admin ya Group Creator hi group delete kar sakta hai.' });

    await pool.query('DELETE FROM expense_groups WHERE group_id = $1', [req.params.groupId]);
    res.json({ message: 'Group deleted!' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- 3. Add, View, Edit & Delete Expenses ---
app.post('/api/expenses', authenticateToken, upload.single('receipt'), async (req, res) => {
  const { group_id, paid_by, title, category = 'General', amount, split_type = 'equal' } = req.body;
  let split_user_ids = [];
  let custom_splits = [];

  try {
    split_user_ids = JSON.parse(req.body.split_user_ids || '[]');
    custom_splits = JSON.parse(req.body.custom_splits || '[]');
  } catch {
    return res.status(400).json({ error: 'Invalid split data.' });
  }

  const numericAmount = Number(amount);
  if (!group_id || !paid_by || !title || !numericAmount || numericAmount <= 0) {
    return res.status(400).json({ error: 'Saari fields sahi se bharo.' });
  }

  let finalSplits = [];
  if (split_type === 'custom') {
    if (!Array.isArray(custom_splits) || custom_splits.length === 0) {
      return res.status(400).json({ error: 'Custom split amounts daalo.' });
    }
    const sum = custom_splits.reduce((acc, s) => acc + Number(s.share_amount || 0), 0);
    if (Math.abs(sum - numericAmount) > 0.05) {
      return res.status(400).json({
        error: `Custom split ka total (₹${sum.toFixed(2)}) expense amount (₹${numericAmount.toFixed(2)}) ke barabar hona chahiye.`,
      });
    }
    finalSplits = custom_splits
      .filter((s) => Number(s.share_amount) > 0)
      .map((s) => ({ user_id: Number(s.user_id), share_amount: Number(Number(s.share_amount).toFixed(2)) }));
  } else {
    if (!Array.isArray(split_user_ids) || split_user_ids.length === 0) {
      return res.status(400).json({ error: 'Kam se kam ek member select karo.' });
    }
    const share = Number((numericAmount / split_user_ids.length).toFixed(2));
    finalSplits = split_user_ids.map((uid) => ({ user_id: Number(uid), share_amount: share }));
  }

  const receipt_url = req.file ? `/uploads/${req.file.filename}` : null;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const expRes = await client.query(
      'INSERT INTO expenses (group_id, paid_by, created_by, title, category, amount, receipt_url) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *',
      [group_id, paid_by, req.user.userId, title.trim(), category, numericAmount, receipt_url]
    );
    const expenseId = expRes.rows[0].expense_id;

    for (const s of finalSplits) {
      await client.query(
        'INSERT INTO expense_splits (expense_id, user_id, share_amount) VALUES ($1, $2, $3)',
        [expenseId, s.user_id, s.share_amount]
      );
    }
    await client.query('COMMIT');
    res.status(201).json({ message: 'Expense added!', expense: expRes.rows[0] });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.get('/api/groups/:groupId/expenses', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT e.expense_id, e.title, e.category, e.amount, e.receipt_url, e.created_at, e.created_by, u.full_name AS paid_by_name
       FROM expenses e
       JOIN users u ON e.paid_by = u.user_id
       WHERE e.group_id = $1
       ORDER BY e.created_at DESC`,
      [req.params.groupId]
    );
    res.json({ expenses: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Edit Expense (Super Admin OR jisne expense add kiya hai)
app.put('/api/expenses/:expenseId', authenticateToken, async (req, res) => {
  const { title, category, amount } = req.body;
  const numericAmount = Number(amount);
  if (!title || !title.trim() || !numericAmount || numericAmount <= 0) {
    return res.status(400).json({ error: 'Valid title aur positive amount daalo.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const oldRes = await client.query(
      'SELECT amount, created_by, paid_by FROM expenses WHERE expense_id = $1',
      [req.params.expenseId]
    );
    if (oldRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Expense nahi mila.' });
    }
    const expRow = oldRes.rows[0];
    const ownerId = expRow.created_by || expRow.paid_by;
    if (!req.isSuperAdmin && Number(ownerId) !== Number(req.user.userId)) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Aap sirf apna add kiya hua expense edit kar sakte hain.' });
    }

    const oldAmount = Number(expRow.amount);
    await client.query(
      'UPDATE expenses SET title = $1, category = $2, amount = $3 WHERE expense_id = $4',
      [title.trim(), category || 'General', numericAmount, req.params.expenseId]
    );

    if (oldAmount > 0 && oldAmount !== numericAmount) {
      const ratio = numericAmount / oldAmount;
      await client.query(
        'UPDATE expense_splits SET share_amount = ROUND((share_amount * $1)::numeric, 2) WHERE expense_id = $2',
        [ratio, req.params.expenseId]
      );
    }

    await client.query('COMMIT');
    res.json({ message: 'Expense updated!' });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// Delete Expense (Super Admin OR jisne expense add kiya hai)
app.delete('/api/expenses/:expenseId', authenticateToken, async (req, res) => {
  try {
    const expRes = await pool.query(
      'SELECT created_by, paid_by FROM expenses WHERE expense_id = $1',
      [req.params.expenseId]
    );
    if (expRes.rows.length === 0) return res.status(404).json({ error: 'Expense nahi mila.' });
    const expRow = expRes.rows[0];
    const ownerId = expRow.created_by || expRow.paid_by;
    if (!req.isSuperAdmin && Number(ownerId) !== Number(req.user.userId)) {
      return res.status(403).json({ error: 'Aap sirf apna add kiya hua expense delete kar sakte hain.' });
    }

    await pool.query('DELETE FROM expenses WHERE expense_id = $1', [req.params.expenseId]);
    res.json({ message: 'Expense deleted!' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- 4. Settlements & Mark as Paid ---
app.post('/api/settlements', authenticateToken, async (req, res) => {
  const { group_id, payer_id, payee_id, amount } = req.body;
  try {
    await pool.query(
      'INSERT INTO settlements (group_id, payer_id, payee_id, amount) VALUES ($1, $2, $3, $4)',
      [group_id, payer_id, payee_id, amount]
    );
    res.status(201).json({ message: 'Marked as Paid!' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/groups/:groupId/settlements', authenticateToken, async (req, res) => {
  const { groupId } = req.params;
  try {
    const usersRes = await pool.query(
      `SELECT u.user_id, u.full_name
       FROM users u
       JOIN group_members gm ON u.user_id = gm.user_id
       WHERE gm.group_id = $1`,
      [groupId]
    );
    const userMap = {};
    const balances = {};

    usersRes.rows.forEach((u) => {
      userMap[u.user_id] = u.full_name;
      balances[u.user_id] = 0;
    });

    const paidRes = await pool.query(
      'SELECT paid_by, SUM(amount) as total_paid FROM expenses WHERE group_id = $1 GROUP BY paid_by',
      [groupId]
    );
    paidRes.rows.forEach((r) => {
      if (balances[r.paid_by] !== undefined) balances[r.paid_by] += Number(r.total_paid);
    });

    const owedRes = await pool.query(
      `SELECT es.user_id, SUM(es.share_amount) as total_owed
       FROM expense_splits es
       JOIN expenses e ON es.expense_id = e.expense_id
       WHERE e.group_id = $1
       GROUP BY es.user_id`,
      [groupId]
    );
    owedRes.rows.forEach((r) => {
      if (balances[r.user_id] !== undefined) balances[r.user_id] -= Number(r.total_owed);
    });

    const settledRes = await pool.query(
      'SELECT payer_id, payee_id, amount FROM settlements WHERE group_id = $1',
      [groupId]
    );
    settledRes.rows.forEach((s) => {
      if (balances[s.payer_id] !== undefined) balances[s.payer_id] += Number(s.amount);
      if (balances[s.payee_id] !== undefined) balances[s.payee_id] -= Number(s.amount);
    });

    const debtors = [];
    const creditors = [];
    Object.entries(balances).forEach(([uid, bal]) => {
      const rounded = Math.round(bal * 100) / 100;
      if (rounded < -0.01) debtors.push({ uid: Number(uid), amount: -rounded });
      if (rounded > 0.01) creditors.push({ uid: Number(uid), amount: rounded });
    });

    const settlements = [];
    let i = 0, j = 0;
    while (i < debtors.length && j < creditors.length) {
      const payAmount = Math.min(debtors[i].amount, creditors[j].amount);
      settlements.push({
        fromId: debtors[i].uid,
        from: userMap[debtors[i].uid],
        toId: creditors[j].uid,
        to: userMap[creditors[j].uid],
amount: payAmount.toFixed(2),
      });
      debtors[i].amount -= payAmount;
      creditors[j].amount -= payAmount;
      if (debtors[i].amount < 0.01) i++;
      if (creditors[j].amount < 0.01) j++;
    }

    res.json({ settlements });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- 5. Analytics + Monthly Budget Status ---
app.get('/api/groups/:groupId/analytics', authenticateToken, async (req, res) => {
  const { groupId } = req.params;
  try {
    const catRes = await pool.query(
      `SELECT COALESCE(category, 'General') AS category, SUM(amount) AS total
       FROM expenses WHERE group_id = $1 GROUP BY category`,
      [groupId]
    );

    const budgetRes = await pool.query(
      'SELECT monthly_budget FROM expense_groups WHERE group_id = $1',
      [groupId]
    );
    const monthlyBudget = Number(budgetRes.rows[0]?.monthly_budget || 0);

    const monthSpentRes = await pool.query(
      `SELECT COALESCE(SUM(amount), 0) AS spent
       FROM expenses
       WHERE group_id = $1
         AND DATE_TRUNC('month', created_at) = DATE_TRUNC('month', CURRENT_DATE)`,
      [groupId]
    );
    const currentMonthSpent = Number(monthSpentRes.rows[0]?.spent || 0);

    res.json({ analytics: catRes.rows, monthlyBudget, currentMonthSpent });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Serve Frontend Index Page on Root
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'PUBLIC', 'index.html'));
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));