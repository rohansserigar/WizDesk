import { useEffect, useId, useRef, useState } from 'react';
import { api } from './api';

export const subtasksOf = task => task.subtasks || [];
export const completed = item => item.progress === 'completed' || item.status === 'completed';
export const active = item => ['in_progress', 'testing'].includes(item.progress);
export const available = item => !item.assigned_to && (item.status === 'available' || (!item.status && item.progress === 'not_started'));
export const taskComplete = task => subtasksOf(task).length > 0 && subtasksOf(task).every(completed);
export const formatDate = value => value ? new Date(value).toLocaleDateString() : '—';

export function useDashboardData(paths, interval = 0) {
  const [result, setResult] = useState({ data: {}, errors: [], loading: true });
  const [revision, setRevision] = useState(0);
  const refresh = () => setRevision(value => value + 1);
  const updateData = update => setResult(previous => ({ ...previous, data: update(previous.data) }));
  useEffect(() => {
    const controller = new AbortController();
    let running = false;
    let timer;
    async function load() {
      if (running) return;
      running = true;
      clearTimeout(timer);
      const entries = Object.entries(paths);
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]);
      const results = await Promise.allSettled(entries.map(([, path]) => api(path, { signal })));
      running = false;
      if (controller.signal.aborted) return;
      const errors = [];
      const data = {};
      results.forEach((response, index) => {
        const [key] = entries[index];
        if (response.status === 'fulfilled') data[key] = response.value;
        else errors.push(response.reason.message);
      });
      setResult(previous => ({ data: { ...previous.data, ...data }, errors: [...new Set(errors)], loading: false }));
      if (interval) timer = setTimeout(load, interval);
    }
    load();
    if (interval) {
      window.addEventListener('online', load);
      window.addEventListener('focus', load);
    }
    return () => {
      controller.abort();
      clearTimeout(timer);
      window.removeEventListener('online', load);
      window.removeEventListener('focus', load);
    };
  }, [paths, interval, revision]);
  return { ...result, refresh, updateData };
}

export function DashboardLayout({ user, tabs, tab, setTab, logout, refresh, auto, setAuto, count, newCount, notifications, children }) {
  const leader = user.role === 'leader';
  return <div className="container dashboard">
    <aside className="sidebar">
      <div className="logo"><h1>WizDesk</h1><p>{leader ? 'Leader' : 'Member'} Dashboard</p></div>
      <nav aria-label="Dashboard"><ul className="nav-links">
        {tabs.map(([id, title, icon]) => <li key={id} className={tab === id ? 'active' : ''}>
          <button type="button" aria-current={tab === id ? 'page' : undefined} onClick={() => setTab(id)}>
            <span className="nav-icon" aria-hidden="true">{icon}</span> {title}
            {id === 'requests' && count > 0 && <span className="status-badge status-pending">{count}</span>}
            {id === 'new' && newCount > 0 && <span className="dashboard-count" aria-label={newCount + ' unseen subtasks'}>{newCount}</span>}
          </button>
        </li>)}
      </ul></nav>
    </aside>
    <main className="main-content">
      <header className="header">
        <div className="header-left">
          <h1>{leader ? 'Team Management' : 'Task Management'}</h1>
          <p>{leader ? "Monitor and manage your team's progress" : 'Manage your assigned tasks and collaborate with your team'}</p>
        </div>
        <div className="user-info">
          <div className="user-details"><span className="user-name">{user.name}</span><span className="user-role">Team {leader ? 'Leader' : 'Member'}</span></div>
          <span className="team-code">Team Code: {user.team_code}</span>
          <div className="refresh-controls">
            {notifications}
            {setAuto && <label><input type="checkbox" checked={auto} onChange={event => setAuto(event.target.checked)} /> Auto-refresh</label>}
            <button className="btn btn-outline" onClick={refresh}>Refresh</button>
            <button className="btn btn-danger" onClick={() => window.confirm('Log out of WizDesk?') && logout()}>Logout</button>
          </div>
        </div>
      </header>
      <div className="content-area">{children}</div>
    </main>
  </div>;
}

export function Section({ title, actions, children }) {
  return <section className="section"><div className="section-header"><h2 className="section-title">{title}</h2>{actions}</div>{children}</section>;
}

export function Stats({ items }) {
  return <div className="stats-grid">{items.map(([label, value, style]) =>
    <div className={'stat-card ' + (style || '')} key={label}><div className="stat-number">{value}</div><div className="stat-label">{label}</div></div>)}</div>;
}

export function Empty({ children }) {
  return <div className="empty-state"><p>{children}</p></div>;
}

export function Feedback({ state }) {
  return <>
    {state.loading && <p role="status">Loading dashboard…</p>}
    {!!state.errors.length && <p className="form-feedback" role="alert">Some dashboard data could not load. {state.errors.join(' ')}</p>}
  </>;
}

export function Status({ item }) {
  const value = completed(item) ? 'completed' : item.progress || item.status || 'not_started';
  return <span className={'status-badge status-' + value}>{value.replaceAll('_', ' ')}</span>;
}

export function TaskList({ tasks, render }) {
  return tasks.length ? <div className="task-list">{tasks.map(render)}</div> : <Empty>No tasks to show.</Empty>;
}

export function TaskCard({ task, children, actions }) {
  const subtasks = subtasksOf(task);
  const done = subtasks.filter(completed).length;
  return <article className="task-card">
    <div className="task-header"><h3 className="task-title">{task.title}</h3>{actions}</div>
    {task.description && <p className="task-description">{task.description}</p>}
    <div className="task-meta"><span>{done} of {subtasks.length} subtasks completed</span><span>Created {formatDate(task.created_at)}{task.created_by_name && ' by ' + task.created_by_name}</span></div>
    {!!subtasks.length && <progress value={done} max={subtasks.length} aria-label="Subtasks completed" />}
    {children}
  </article>;
}

export function Subtask({ item, actions }) {
  return <div className="subtask-row">
    <div><strong>{item.title}</strong> <Status item={item} />
      {item.description && <p>{item.description}</p>}
      {item.task_type && <p>Task type: {item.task_type}</p>}
      {!!item.required_skills?.length && <p>Required skills: {item.required_skills.join(', ')}</p>}
      {item.assigned_to_name && <p>Assigned to {item.assigned_to_name}</p>}
    </div>
    {actions && <div className="item-actions">{actions}</div>}
  </div>;
}

export function Modal({ title, close, busy = false, children, taskEditor = false, footer }) {
  const dialog = useRef(null);
  const titleId = useId();
  useEffect(() => {
    const element = dialog.current;
    element.showModal();
    return () => element.close();
  }, []);
  return <dialog ref={dialog} className={taskEditor ? 'wiz-dialog task-editor-dialog' : 'wiz-dialog'} aria-labelledby={titleId}
    onCancel={event => { event.preventDefault(); if (!busy) close(); }}
    onClick={event => { if (!busy && event.target === dialog.current) close(); }}>
    <div className="modal-header"><h2 id={titleId}>{title}</h2><button type="button" className="close" aria-label="Close" disabled={busy} onClick={close}>×</button></div>
    <div className="modal-body">{children}</div>
    {footer && <div className="task-editor-footer">{footer}</div>}
  </dialog>;
}

export function useAction(refresh) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);
  const lock = useRef(false);
  async function run(operation, success, done) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setMessage(null);
    try {
      await operation();
      setMessage({ text: success });
      done?.();
    } catch (error) {
      setMessage({ text: error.message, error: true });
    } finally {
      refresh();
      lock.current = false;
      setBusy(false);
    }
  }
  return { busy, message, run, clear: () => setMessage(null) };
}

export function ActionMessage({ message }) {
  return message && <p className="form-feedback" role={message.error ? 'alert' : 'status'}>{message.text}</p>;
}
