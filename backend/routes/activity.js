const express = require('express');
const { pool } = require('../db');
const { requireSession, validId } = require('../middleware/session');

const router = express.Router();
router.use(requireSession);
router.use((req, res, next) => {
  if (req.method !== 'GET' && !req.is('application/json')) return res.status(415).json({ error: 'Send a JSON request.' });
  next();
});

function handle(operation) {
  return async (req, res) => {
    try {
      await operation(req, res);
    } catch {
      res.status(500).json({ error: 'Could not refresh team activity. Please try again.' });
    }
  };
}

const eligibleWork = `
  t.team_code = $2 AND s.work_version > 0
  AND wizdesk_new_work(s.assigned_to, s.status, s.progress)
  AND (s.assigned_to IS NULL OR s.assigned_to = $1)
`;

async function listNotifications(account, before = null) {
  const { rows } = await pool.query(
    `SELECT id::text, message, created_at, read_at FROM dashboard_notifications
     WHERE recipient_id = $1 AND team_code = $2 AND ($3::bigint IS NULL OR id < $3)
     ORDER BY dashboard_notifications.id DESC LIMIT 31`,
    [account.id, account.team_code, before]
  );
  const notifications = rows.slice(0, 30);
  return { notifications, before: rows.length > 30 ? notifications.at(-1).id : null };
}

router.get('/', handle(async (req, res) => {
  const account = req.account;
  const [page, { rows: [counts] }] = await Promise.all([
    listNotifications(account),
    pool.query(
      `SELECT (SELECT COUNT(*)::int FROM dashboard_notifications
               WHERE recipient_id = $1 AND team_code = $2 AND read_at IS NULL) AS unread_count,
        (SELECT COUNT(*)::int FROM subtasks s JOIN tasks t ON t.id = s.task_id
         LEFT JOIN subtask_views v ON v.subtask_id = s.id AND v.member_id = $1
         WHERE $3 = 'member' AND ${eligibleWork} AND COALESCE(v.work_version, 0) < s.work_version) AS new_work_count`,
      [account.id, account.team_code, account.role]
    ),
  ]);
  res.json({ ...page, unreadCount: counts.unread_count, newWorkCount: counts.new_work_count });
}));

const validNotificationId = value => typeof value === 'string' && /^[1-9]\d{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;

router.get('/notifications', handle(async (req, res) => {
  if (!validNotificationId(req.query.before)) return res.status(400).json({ error: 'Invalid notification cursor.' });
  res.json(await listNotifications(req.account, req.query.before));
}));

router.post('/notifications/read', handle(async (req, res) => {
  const { id } = req.body || {};
  if (id !== undefined && !validNotificationId(id)) return res.status(400).json({ error: 'Invalid notification.' });
  const { rows: [result] } = await pool.query(
    `WITH changed AS (
       UPDATE dashboard_notifications SET read_at = NOW()
       WHERE recipient_id = $1 AND team_code = $2 AND read_at IS NULL AND ($3::bigint IS NULL OR id = $3)
       RETURNING id
     )
     SELECT (SELECT COUNT(*)::int FROM changed) AS read,
       EXISTS (SELECT 1 FROM dashboard_notifications WHERE recipient_id = $1 AND team_code = $2 AND id = $3) AS found`,
    [req.account.id, req.account.team_code, id ?? null]
  );
  if (id !== undefined && !result.found) return res.status(404).json({ error: 'Notification not found.' });
  res.json({ read: result.read });
}));

router.post('/view', handle(async (req, res) => {
  if (req.account.role !== 'member') return res.status(403).json({ error: 'Only members have a New Tasks count.' });
  const { id, kind } = req.body || {};
  if (!validId(id) || !['task', 'subtask'].includes(kind)) return res.status(400).json({ error: 'Invalid work item.' });
  await pool.query(
    `INSERT INTO subtask_views (member_id, subtask_id, work_version)
     SELECT $1, s.id, s.work_version FROM subtasks s JOIN tasks t ON t.id = s.task_id
     WHERE ${eligibleWork} AND (CASE WHEN $3 = 'task' THEN t.id ELSE s.id END) = $4
     ON CONFLICT (member_id, subtask_id) DO UPDATE
       SET work_version = GREATEST(subtask_views.work_version, EXCLUDED.work_version)`,
    [req.account.id, req.account.team_code, kind, Number(id)]
  );
  res.json({});
}));

module.exports = router;
