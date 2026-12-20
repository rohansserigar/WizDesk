import { useState } from 'react';
import { api } from './api';
import { Modal } from './Dashboard';

export function NotificationBell({ state, member = false }) {
  const [open, setOpen] = useState(false);
  const [older, setOlder] = useState(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [pending, setPending] = useState(null);
  const [error, setError] = useState('');
  const activity = state.data.activity;
  const unreadCount = pending?.all ? 0 : Math.max(0, (activity?.unreadCount || 0) - (pending ? 1 : 0));
  const rows = [...(activity?.notifications || []), ...(older?.notifications || [])];
  const seen = new Set();
  const notifications = rows.filter(item => {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });
  const before = older ? older.before : activity?.before;

  async function read(item) {
    if (pending || item?.read_at) return;
    const target = { id: item?.id, all: !item };
    const readAt = new Date().toISOString();
    const mark = notifications => notifications.map(notification => target.all || notification.id === target.id
      ? { ...notification, read_at: notification.read_at || readAt } : notification);
    setPending(target);
    setError('');
    try {
      const { read: count } = await api('/activity/notifications/read', { body: item ? { id: item.id } : {} });
      state.updateData(data => data.activity ? {
        ...data,
        activity: {
          ...data.activity,
          notifications: mark(data.activity.notifications),
          unreadCount: Math.max(0, data.activity.unreadCount - count),
        },
      } : data);
      setOlder(page => page && { ...page, notifications: mark(page.notifications) });
      state.refresh();
    } catch (reason) {
      setError(reason.message);
    } finally {
      setPending(null);
    }
  }

  async function loadOlder() {
    if (loadingOlder || !before) return;
    setLoadingOlder(true);
    setError('');
    try {
      const page = await api('/activity/notifications?before=' + encodeURIComponent(before));
      setOlder(previous => ({ ...page, notifications: [...(previous?.notifications || []), ...page.notifications] }));
    } catch (reason) {
      setError(reason.message);
    } finally {
      setLoadingOlder(false);
    }
  }

  return <>
    <button type="button" className="btn btn-outline notification-bell" aria-haspopup="dialog"
      aria-label={unreadCount ? 'Notifications, ' + unreadCount + ' unread' : 'Notifications'}
      onClick={() => { setOpen(true); setOlder(null); setError(''); state.refresh(); }}>
      <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9m-8 12a2 2 0 0 0 4 0" />
      </svg>
      {unreadCount > 0 && <span className="dashboard-count" aria-hidden="true">{unreadCount}</span>}
    </button>
    {open && <Modal title="Notifications" close={() => setOpen(false)} busy={Boolean(pending) || loadingOlder}>
      <div className="notification-toolbar">
        <p className="activity-help">{member ? 'This count is for unread messages. It is separate from unseen work under New Tasks.' : 'This count is for unread messages.'}</p>
        <button type="button" className="btn btn-outline" disabled={!unreadCount || Boolean(pending) || loadingOlder}
          onClick={() => read()}>Mark all as read</button>
      </div>
      {error && <p className="form-feedback" role="alert">{error}</p>}
      {!activity ? <p role="status">{state.errors.length ? 'Notifications could not load. The dashboard will retry while auto-refresh is active.' : 'Loading notifications…'}</p> :
        !notifications.length ? <p className="notification-empty">You have no notifications yet.</p> :
          <ul className="notification-list">{notifications.map(item => {
            const isRead = item.read_at || pending?.all || pending?.id === item.id;
            return <li key={item.id} className={isRead ? 'notification-entry' : 'notification-entry is-unread'}>
              <p>{item.message}</p>
              <div className="notification-meta">
                <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time>
                <span className="notification-state">{isRead ? 'Read' : 'Unread'}</span>
                {!isRead && <button type="button" className="btn btn-outline btn-sm" disabled={Boolean(pending) || loadingOlder}
                  onClick={() => read(item)}>Mark as read</button>}
              </div>
            </li>;
          })}</ul>}
      {before && <button type="button" className="btn btn-outline notification-more" disabled={loadingOlder || Boolean(pending)}
        onClick={loadOlder}>{loadingOlder ? 'Loading…' : 'Load older notifications'}</button>}
    </Modal>}
  </>;
}
