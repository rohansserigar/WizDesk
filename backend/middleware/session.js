const jwt = require('jsonwebtoken');
const { pool } = require('../db');
const { sessionName } = require('../services/accounts');

async function requireSession(req, res, next) {
  res.set('Cache-Control', 'no-store');
  const token = req.headers.cookie?.split(';').map(value => value.trim())
    .find(value => value.startsWith(sessionName + '='))?.slice(sessionName.length + 1);
  let session;
  try {
    session = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return res.status(401).json({ error: 'Please sign in again to access your team.' });
  }
  try {
    const { rows: [user] } = await pool.query(
      `SELECT u.id, u.role, u.team_code, t.category FROM users u
       JOIN teams t ON t.team_code = u.team_code
       WHERE u.id = $1 AND u.status = 'approved'
         AND (u.role = 'member' OR (u.role = 'leader' AND t.leader_id = u.id))`,
      [session.userId]
    );
    if (!user) return res.status(403).json({ error: 'Your account does not have access to this team.' });
    req.account = user;
    next();
  } catch {
    res.status(500).json({ error: 'Could not check team access. Please try again.' });
  }
}

function requireLeader(req, res, next) {
  if (req.account.role !== 'leader') return res.status(403).json({ error: 'Only the team leader can do that.' });
  next();
}

function teamParam(req, res, next, code) {
  if (code !== req.account.team_code) return res.status(403).json({ error: 'This team is outside your account.' });
  next();
}

const validId = id => /^\d{1,10}$/.test(String(id)) && Number(id) > 0 && Number(id) <= 2147483647;

module.exports = { requireSession, requireLeader, teamParam, validId };
