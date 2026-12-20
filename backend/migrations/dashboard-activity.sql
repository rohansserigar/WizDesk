ALTER TABLE subtasks ADD COLUMN IF NOT EXISTS work_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS completion_version BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS subtask_views (
  member_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subtask_id INTEGER NOT NULL REFERENCES subtasks(id) ON DELETE CASCADE,
  work_version BIGINT NOT NULL,
  PRIMARY KEY (member_id, subtask_id)
);

CREATE TABLE IF NOT EXISTS dashboard_notifications (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  team_code VARCHAR(10) NOT NULL,
  event_key TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  read_at TIMESTAMPTZ,
  UNIQUE (recipient_id, event_key)
);

CREATE INDEX IF NOT EXISTS dashboard_notifications_recipient_recent
  ON dashboard_notifications (recipient_id, team_code, id DESC);
CREATE INDEX IF NOT EXISTS dashboard_notifications_recipient_unread
  ON dashboard_notifications (recipient_id, team_code) WHERE read_at IS NULL;

CREATE OR REPLACE FUNCTION wizdesk_new_work(assignee INTEGER, work_status TEXT, work_progress TEXT)
RETURNS BOOLEAN LANGUAGE sql IMMUTABLE AS $$
  SELECT COALESCE(work_status <> 'completed' AND work_progress IS DISTINCT FROM 'completed'
    AND ((assignee IS NULL AND work_status = 'available')
      OR (assignee IS NOT NULL AND work_progress IN ('assigned', 'not_started'))), FALSE);
$$;

CREATE OR REPLACE FUNCTION wizdesk_version_subtask()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.work_version := CASE WHEN wizdesk_new_work(NEW.assigned_to, NEW.status, NEW.progress) THEN 1 ELSE 0 END;
  ELSE
    NEW.work_version := OLD.work_version;
    IF wizdesk_new_work(NEW.assigned_to, NEW.status, NEW.progress) AND (
      OLD.assigned_to IS DISTINCT FROM NEW.assigned_to OR NOT wizdesk_new_work(OLD.assigned_to, OLD.status, OLD.progress)
    ) THEN
      NEW.work_version := OLD.work_version + 1;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION wizdesk_notify_subtask()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  publish_work BOOLEAN;
  parent_task RECORD;
  leader INTEGER;
  completed_version BIGINT;
BEGIN
  IF TG_OP = 'INSERT' THEN
    publish_work := NEW.work_version > 0;
  ELSE
    publish_work := NEW.work_version > OLD.work_version;
  END IF;

  IF publish_work THEN
    INSERT INTO dashboard_notifications (recipient_id, team_code, event_key, message)
    SELECT u.id, t.team_code, 'work:' || NEW.id || ':' || NEW.work_version,
      CASE WHEN NEW.assigned_to IS NULL THEN 'New team subtask: ' ELSE 'Subtask assigned to you: ' END
        || NEW.title || ' (' || t.title || ')'
    FROM tasks t JOIN users u ON u.team_code = t.team_code
    WHERE t.id = NEW.task_id AND u.role = 'member' AND u.status = 'approved'
      AND (NEW.assigned_to IS NULL OR u.id = NEW.assigned_to)
    ON CONFLICT (recipient_id, event_key) DO NOTHING;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.status IS DISTINCT FROM 'completed' AND NEW.status = 'completed' THEN
      -- Serialize sibling completions before checking whether this was the last subtask.
      SELECT t.title, t.team_code INTO parent_task FROM tasks t WHERE t.id = NEW.task_id FOR NO KEY UPDATE;
      SELECT u.id INTO leader FROM teams tm JOIN users u ON u.id = tm.leader_id
      WHERE tm.team_code = parent_task.team_code AND u.team_code = tm.team_code AND u.role = 'leader' AND u.status = 'approved';
      IF leader IS NOT NULL THEN
        INSERT INTO dashboard_notifications (recipient_id, team_code, event_key, message)
        VALUES (leader, parent_task.team_code, 'done:' || NEW.id || ':' || NEW.work_version,
                'Subtask completed: ' || NEW.title || ' (' || parent_task.title || ')')
        ON CONFLICT (recipient_id, event_key) DO NOTHING;

        IF NOT EXISTS (SELECT 1 FROM subtasks s WHERE s.task_id = NEW.task_id AND s.status IS DISTINCT FROM 'completed') THEN
          UPDATE tasks SET completion_version = completion_version + 1 WHERE id = NEW.task_id
          RETURNING completion_version INTO completed_version;
          INSERT INTO dashboard_notifications (recipient_id, team_code, event_key, message)
          VALUES (leader, parent_task.team_code, 'task-done:' || NEW.task_id || ':' || completed_version,
                  'Task completed: ' || parent_task.title)
          ON CONFLICT (recipient_id, event_key) DO NOTHING;
        END IF;
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS wizdesk_subtask_version ON subtasks;
CREATE TRIGGER wizdesk_subtask_version BEFORE INSERT OR UPDATE ON subtasks
  FOR EACH ROW EXECUTE FUNCTION wizdesk_version_subtask();

DROP TRIGGER IF EXISTS wizdesk_subtask_notification ON subtasks;
CREATE TRIGGER wizdesk_subtask_notification AFTER INSERT OR UPDATE ON subtasks
  FOR EACH ROW EXECUTE FUNCTION wizdesk_notify_subtask();
