const express = require('express');
const { randomBytes } = require('node:crypto');
const rateLimit = require('express-rate-limit');
const { OAuth2Client } = require('google-auth-library');
const { pool } = require('../db');
const { generateTeamCode, loginResponse } = require('../services/accounts');
const { label, skills, PlanningInputError } = require('../services/planning-fields');

const router = express.Router();
const google = new OAuth2Client();
const nonceCookie = 'wizdesk_google_nonce';
const cookieOptions = {
  httpOnly: true,
  sameSite: 'strict',
  path: '/api/auth/google',
};

router.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (!process.env.GOOGLE_CLIENT_ID?.trim()) {
    return res.status(503).json({ error: 'Google sign-in is not configured. You can still use password sign-in.' });
  }
  next();
});

router.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 50,
  message: { error: 'Too many Google sign-in requests. Please try again later.' },
}));

router.use((req, res, next) => {
  if (!req.is('application/json')) {
    return res.status(415).json({ error: 'Send Google sign-in requests as JSON.' });
  }
  next();
});

const cookieSettings = req => ({
  ...cookieOptions,
  secure: req.secure || process.env.NODE_ENV === 'production',
});

router.post('/challenge', (req, res) => {
  const nonce = randomBytes(32).toString('hex');
  res.cookie(nonceCookie, nonce, { ...cookieSettings(req), maxAge: 10 * 60 * 1000 });
  res.json({ clientId: process.env.GOOGLE_CLIENT_ID.trim(), nonce });
});

async function verifyGoogle(req, res, next) {
  const { credential } = req.body || {};
  const nonce = req.headers.cookie?.match(/(?:^|;\s*)wizdesk_google_nonce=([a-f0-9]{64})(?:;|$)/)?.[1];
  if (!nonce || typeof credential !== 'string' || credential.length > 10000) {
    return res.status(401).json({ error: 'Please start Google sign-in again.' });
  }
  try {
    const ticket = await google.verifyIdToken({
      idToken: credential,
      audience: process.env.GOOGLE_CLIENT_ID.trim(),
    });
    const identity = ticket.getPayload();
    if (!identity || typeof identity.sub !== 'string' || !identity.sub || identity.nonce !== nonce) {
      return res.status(401).json({ error: 'Google sign-in has expired or is invalid. Please try again.' });
    }
    req.googleIdentity = identity;
  } catch {
    return res.status(401).json({ error: 'Google sign-in has expired or is invalid. Please try again.' });
  }
  next();
}

const validRole = role => role === 'leader' || role === 'member';
const normalizeTeamCode = code => typeof code === 'string' ? code.trim().toUpperCase() : '';

router.post('/login', verifyGoogle, async (req, res) => {
  const { role } = req.body;
  const teamCode = normalizeTeamCode(req.body.teamCode);
  if (!validRole(role) || !teamCode || teamCode.length > 10) {
    return res.status(400).json({ error: 'Enter a valid team code and account role.' });
  }

  try {
    const { rows: [user] } = await pool.query(
      `SELECT u.id, u.email, u.name, u.team_code, u.role, u.status
       FROM users u JOIN teams t ON t.team_code = u.team_code
       WHERE u.google_subject = $1 AND u.team_code = $2 AND u.role = $3
         AND (u.role = 'member' OR t.leader_id = u.id)`,
      [req.googleIdentity.sub, teamCode, role]
    );
    if (!user) {
      return res.status(403).json({ error: 'This Google account is not registered for this team and role. Existing password accounts can sign in with a password.' });
    }
    if (user.role === 'member' && user.status !== 'approved') {
      return res.status(403).json({
        error: user.status === 'rejected'
          ? 'Your membership request was rejected. Please contact your team leader.'
          : 'Your membership is pending approval from the team leader.',
      });
    }
    const response = loginResponse(user, req, res);
    res.clearCookie(nonceCookie, cookieSettings(req));
    res.json(response);
  } catch (error) {
    console.error('Google login failed', error.code || error.name);
    res.status(500).json({ error: 'Could not sign in with Google. Please try again.' });
  }
});

async function registerAccount({ role, teamCode, teamName, subject, email, name, category, preferredRole, memberSkills }) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const existing = await client.query(
      'SELECT id FROM users WHERE google_subject = $1 OR LOWER(email) = $2',
      [subject, email]
    );
    if (existing.rows.length) {
      await client.query('ROLLBACK');
      return { conflict: true };
    }
    if (role === 'member') {
      const team = await client.query('SELECT id FROM teams WHERE team_code = $1 FOR KEY SHARE', [teamCode]);
      if (!team.rows.length) {
        await client.query('ROLLBACK');
        return { invalidTeam: true };
      }
    }

    const { rows: [user] } = await client.query(
      `INSERT INTO users (email, name, role, team_code, status, google_subject, preferred_role, skills)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
      [email, name, role, teamCode, role === 'leader' ? 'approved' : 'pending', subject, preferredRole, memberSkills]
    );
    if (role === 'leader') {
      await client.query(
        'INSERT INTO teams (team_code, team_name, leader_id, category) VALUES ($1, $2, $3, $4)',
        [teamCode, teamName, user.id, category]
      );
    }
    await client.query('COMMIT');
    return {};
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

router.post('/register', verifyGoogle, async (req, res) => {
  const { role } = req.body;
  const teamCode = normalizeTeamCode(req.body.teamCode);
  const teamName = typeof req.body.teamName === 'string' ? req.body.teamName.trim() : '';
  const identity = req.googleIdentity;
  const email = typeof identity.email === 'string' ? identity.email.trim().toLowerCase() : '';
  const name = (typeof identity.name === 'string' && identity.name.trim() || email).slice(0, 255);
  if (identity.email_verified !== true || !email || email.length > 255) {
    return res.status(400).json({ error: 'Google registration requires a verified email address.' });
  }
  if (!validRole(role) || (role === 'leader' ? !teamName || teamName.length > 255 : !teamCode || teamCode.length > 10)) {
    return res.status(400).json({ error: role === 'leader' ? 'Enter a team name of up to 255 characters.' : 'Enter a valid team code.' });
  }

  try {
    const category = role === 'leader' ? label(req.body.category) || 'Other' : null;
    const preferredRole = role === 'member' ? label(req.body.preferredRole) : null;
    const memberSkills = role === 'member' ? skills(req.body.skills) : [];
    for (let attempt = 0; attempt < 3; attempt++) {
      const code = role === 'leader' ? generateTeamCode() : teamCode;
      try {
        const result = await registerAccount({
          role, teamCode: code, teamName, subject: identity.sub, email, name, category, preferredRole, memberSkills,
        });
        if (result.conflict) break;
        if (result.invalidTeam) return res.status(400).json({ error: 'Invalid team code.' });
        res.clearCookie(nonceCookie, cookieSettings(req));
        return res.status(201).json(role === 'leader' ? { teamCode: code } : { status: 'pending' });
      } catch (error) {
        if (error.code !== '23505') throw error;
        if (role !== 'leader' || error.constraint !== 'teams_team_code_key') break;
        if (attempt === 2) throw error;
      }
    }
    return res.status(409).json({ error: 'An account already exists for this Google account or email. Use your original sign-in method.' });
  } catch (error) {
    if (error instanceof PlanningInputError) return res.status(400).json({ error: error.message });
    console.error('Google registration failed', error.code || error.name);
    return res.status(500).json({ error: 'Could not register with Google. Please try again.' });
  }
});

module.exports = router;
