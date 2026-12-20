const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../db');
const { sessionName, sessionCookie } = require('../services/accounts');
const { requireSession, requireLeader } = require('../middleware/session');
const { label, skills, PlanningInputError } = require('../services/planning-fields');
const { AssignmentError, suggestAssignment } = require('../services/gemini-assignment');

const router = express.Router();
router.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (req.method !== 'GET' && !req.is('application/json')) {
    return res.status(415).json({ error: 'Send a JSON request.' });
  }
  next();
});

router.post('/logout', (req, res) => {
  res.clearCookie(sessionName, sessionCookie(req));
  res.clearCookie('wizdesk_planning_session', { ...sessionCookie(req), path: '/api/planning' });
  res.json({});
});

function handle(operation) {
  return async (req, res, next) => {
    try {
      await operation(req, res, next);
    } catch (error) {
      if (error instanceof PlanningInputError) return res.status(400).json({ error: error.message });
      if (error instanceof AssignmentError) return res.status(error.status).json({ error: error.message + ' You can still assign manually.' });
      res.status(500).json({ error: 'The planning request could not be completed. Please try again.' });
    }
  };
}

router.use(requireSession, requireLeader, (req, res, next) => {
  req.planningTeam = { ...req.account, leader_id: req.account.id };
  next();
});

router.get('/', handle(async (req, res) => {
  const { team_code: code, category } = req.planningTeam;
  const { rows } = await pool.query(
    "SELECT id, preferred_role, team_role, skills FROM users WHERE team_code = $1 AND role = 'member'",
    [code]
  );
  res.json({ category, profiles: rows });
}));

router.put('/category', handle(async (req, res) => {
  const category = label(req.body.category) || 'Other';
  await pool.query('UPDATE teams SET category = $1 WHERE team_code = $2', [category, req.planningTeam.team_code]);
  res.json({ category });
}));

router.put('/members/:id', handle(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || id > 2147483647) return res.status(400).json({ error: 'Invalid member.' });
  const teamRole = label(req.body.teamRole);
  const memberSkills = skills(req.body.skills);
  const approve = req.body.approve === true;
  const { rows: [member] } = await pool.query(
    `UPDATE users SET team_role = $1, skills = $2, updated_at = NOW(),
       status = CASE WHEN $3 THEN 'approved' ELSE status END,
       approved_by = CASE WHEN $3 THEN $4 ELSE approved_by END,
       approved_at = CASE WHEN $3 THEN NOW() ELSE approved_at END,
       rejected_by = CASE WHEN $3 THEN NULL ELSE rejected_by END,
       rejected_at = CASE WHEN $3 THEN NULL ELSE rejected_at END
     WHERE id = $5 AND team_code = $6 AND role = 'member'
       AND (($3 AND status IN ('pending', 'rejected')) OR (NOT $3 AND status = 'approved'))
     RETURNING id, team_role, skills, status`,
    [teamRole, memberSkills, approve, req.planningTeam.leader_id, id, req.planningTeam.team_code]
  );
  if (!member) return res.status(404).json({ error: 'This member is no longer available for that action.' });
  res.json(member);
}));

const limitSuggestions = rateLimit({
  windowMs: 60_000,
  limit: 12,
  keyGenerator: req => String(req.planningTeam.leader_id),
  message: { error: 'Too many suggestion requests. Try again in a minute or assign manually.' },
});

router.post('/suggest', limitSuggestions, handle(async (req, res) => {
  const { team_code: code, category } = req.planningTeam;
  const text = (value, limit) => typeof value === 'string' ? value.trim().slice(0, limit) : '';
  const task = {
    category,
    title: text(req.body.title, 255),
    subtaskTitle: text(req.body.subtaskTitle, 255),
    description: text(req.body.description, 2000),
    subtaskDescription: text(req.body.subtaskDescription, 2000),
    type: label(req.body.taskType),
    requiredSkills: skills(req.body.requiredSkills),
  };
  if (!task.subtaskTitle) return res.status(400).json({ error: 'Enter the subtask title before requesting suggestions.' });
  const { rows: members } = await pool.query(
    `SELECT u.id, u.team_role, u.preferred_role, u.skills,
       (SELECT COUNT(*)::int FROM subtasks s JOIN tasks t ON t.id = s.task_id
        WHERE s.assigned_to = u.id AND t.team_code = u.team_code
          AND s.status IS DISTINCT FROM 'completed' AND s.progress IS DISTINCT FROM 'completed') AS active_subtasks
     FROM users u WHERE u.team_code = $1 AND u.role = 'member' AND u.status = 'approved'
       AND (u.team_role IS NOT NULL OR u.preferred_role IS NOT NULL OR cardinality(u.skills) > 0)
     ORDER BY active_subtasks, u.id`,
    [code]
  );
  if (!members.length) {
    return res.json({ suggestions: [], message: 'No approved members have roles or skills to match. You can still assign manually.' });
  }
  let suggestions;
  try {
    suggestions = await suggestAssignment(task, members);
  } catch (error) {
    if (error instanceof AssignmentError) throw error;
    throw new AssignmentError(502, 'Gemini could not provide suggestions.');
  }
  const { rows: eligible } = await pool.query(
    "SELECT id FROM users WHERE id = ANY($1::int[]) AND team_code = $2 AND role = 'member' AND status = 'approved'",
    [suggestions.map(item => item.memberId), code]
  );
  const ids = new Set(eligible.map(member => member.id));
  suggestions = suggestions.filter(item => ids.has(item.memberId));
  res.json({
    suggestions,
    ...(!suggestions.length && { message: 'No suitable approved members matched. You can still assign manually.' }),
  });
}));

module.exports = router;
