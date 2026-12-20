import { useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { api, teamPath, userTasks } from './api';
import { NotificationBell } from './Notifications';
import { AssignmentFields, CategoryField, MemberFields, parseSkills, subtaskFields } from './PlanningFields';
import {
  ActionMessage, DashboardLayout, Empty, Feedback, Modal, Section, Stats, Subtask, TaskCard, TaskList,
  completed, formatDate, subtasksOf, taskComplete, useAction, useDashboardData,
} from './Dashboard';

const tabs = [
  ['overview', 'Overview', '📊'], ['requests', 'Approve Members', '👥'], ['tasks', 'Task Management', '📝'],
  ['active', 'Active Tasks', '⚡'], ['completed', 'Completed Tasks', '✅'], ['members', 'Team Members', '👥'],
  ['rejected', 'Rejected Members', '❌'], ['performance', 'Performance', '📈'],
];

function SubtaskCard({ number, actions, children }) {
  const heading = useId();
  return <section className="task-editor-card" aria-labelledby={heading}>
    <div className="task-editor-card-heading">
      <h4 id={heading}>Subtask {number}</h4>
      {actions}
    </div>
    {children}
  </section>;
}

function TaskEditorActions({ form, close, busy, label }) {
  return <>
    <button type="button" className="btn btn-outline" disabled={busy} onClick={close}>Cancel</button>
    <button type="submit" form={form} className="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : label}</button>
  </>;
}

function TaskEditor({ formId, task, members, category, save, busy }) {
  const [rows, setRows] = useState([{ key: 0, assigned_to: '' }]);
  const form = useRef(null);
  const focusKey = useRef(null);
  const nextKey = useRef(1);

  useLayoutEffect(() => {
    if (focusKey.current === null) return;
    form.current.elements.namedItem('title-' + focusKey.current)?.focus();
    focusKey.current = null;
  }, [rows]);

  function addSubtask() {
    const key = nextKey.current++;
    focusKey.current = key;
    setRows([...rows, { key, assigned_to: '' }]);
  }

  function removeSubtask(index) {
    focusKey.current = (rows[index + 1] || rows[index - 1]).key;
    setRows(rows.filter((_, position) => position !== index));
  }

  function submit(event) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    save({
      title: values.get('title').trim(),
      description: values.get('description').trim(),
      ...(!task && {
        assignSpecific: true,
        subtasks: rows.map(({ key, assigned_to }) => ({
          title: values.get('title-' + key).trim(),
          description: values.get('description-' + key).trim(),
          assigned_to: assigned_to ? Number(assigned_to) : null,
          ...subtaskFields(values, '-' + key),
        })),
      }),
    });
  }
  return <form id={formId} ref={form} className="editor task-editor-form" onSubmit={submit}>
    <fieldset disabled={busy}>
      <div className="task-editor-details">
        <label>Task Title<input name="title" defaultValue={task?.title} required pattern=".*\S.*" autoFocus /></label>
        <label>Task Description<textarea name="description" rows={3} defaultValue={task?.description || ''} /></label>
      </div>
      {!task && <>
        <div className="task-editor-section-heading">
          <h3>Subtasks</h3>
          <button type="button" className="btn btn-outline" onClick={addSubtask}><span aria-hidden="true">+</span> Add Subtask</button>
        </div>
        {rows.map((row, index) => <SubtaskCard key={row.key} number={index + 1} actions={rows.length > 1 &&
          <button type="button" className="btn task-editor-remove" aria-label={'Remove Subtask ' + (index + 1)} onClick={() => removeSubtask(index)}>Remove Subtask</button>}>
          <label>{'Subtask ' + (index + 1) + ' Title'}<input name={'title-' + row.key} required pattern=".*\S.*" /></label>
          <label>Subtask Description<textarea name={'description-' + row.key} rows={3} /></label>
          <AssignmentFields members={members} category={category} suffix={'-' + row.key} value={row.assigned_to}
            onChange={value => setRows(current => current.map(item => item.key === row.key ? { ...item, assigned_to: value } : item))} />
        </SubtaskCard>)}
      </>}
    </fieldset>
  </form>;
}

function SubtaskEditor({ formId, number, task, item, members, category, save, busy }) {
  const [assignee, setAssignee] = useState(String(item.assigned_to ?? ''));
  function submit(event) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const title = fields.get('title').trim();
    const description = fields.get('description').trim();
    const assigned_to = assignee ? Number(assignee) : null;
    if (assigned_to !== (item.assigned_to ?? null) &&
        (completed(item) || ['in_progress', 'testing'].includes(item.progress)) &&
        !window.confirm('Changing the assignee resets this subtask’s progress. Continue?')) return;
    save({ title, description, assigned_to, ...subtaskFields(fields) });
  }
  return <form id={formId} className="editor task-editor-form" onSubmit={submit}>
    <fieldset disabled={busy}>
      <SubtaskCard number={number}>
        <label>Subtask Title<input name="title" defaultValue={item.title} required pattern=".*\S.*" autoFocus /></label>
        <label>Subtask Description<textarea name="description" rows={3} defaultValue={item.description || ''} /></label>
        <AssignmentFields task={task} item={item} members={members} category={category} value={assignee} onChange={setAssignee} />
      </SubtaskCard>
    </fieldset>
  </form>;
}

function TaskDetail({ id, edit, members, category, user, dashboardRefresh, close }) {
  const [editing, setEditing] = useState(null);
  const taskForm = useId();
  const subtaskForm = useId();
  const editButtons = useRef(new Map());
  const restoreFocus = useRef(null);
  const paths = useMemo(() => ({ task: '/tasks/' + id }), [id]);
  const state = useDashboardData(paths, 5000);
  const action = useAction(() => { state.refresh(); dashboardRefresh(); });
  const task = state.data.task;
  const subtasks = task ? subtasksOf(task) : [];
  const index = subtasks.findIndex(item => item.id === editing);
  const item = subtasks[index];

  function finishSubtaskEdit() {
    restoreFocus.current = editing;
    setEditing(null);
  }

  useLayoutEffect(() => {
    if (editing === null && restoreFocus.current !== null) {
      editButtons.current.get(restoreFocus.current)?.focus();
      restoreFocus.current = null;
    }
  }, [editing]);

  return <Modal title={item ? 'Edit Subtask' : edit ? 'Edit Task' : 'Task Details'} close={close} busy={action.busy} taskEditor={edit}
    footer={edit && task && <TaskEditorActions form={item ? subtaskForm : taskForm} busy={action.busy}
      close={item ? finishSubtaskEdit : close} label={item ? 'Save Subtask' : 'Save Task'} />}>
    <Feedback state={state} />
    <ActionMessage message={action.message} />
    {task && <>
      <div hidden={Boolean(item)}>
        {edit ? <TaskEditor key={task.id} formId={taskForm} task={task} busy={action.busy} save={body => action.run(
          () => api(paths.task, { method: 'PUT', body: { ...body, userId: user.id } }), 'Task updated.')} /> :
          <TaskCard task={task} />}
        <div className={edit ? 'task-editor-list' : undefined}>
          <h3>Subtasks</h3>
          {!subtasks.length && <Empty>No subtasks.</Empty>}
          {subtasks.map((entry, position) => edit ? <SubtaskCard key={entry.id} number={position + 1} actions={
            <button className="btn btn-outline btn-sm" disabled={action.busy}
              ref={node => { if (node) editButtons.current.set(entry.id, node); else editButtons.current.delete(entry.id); }}
              onClick={() => setEditing(entry.id)}>Edit Subtask</button>
          }><Subtask item={entry} /></SubtaskCard> : <Subtask key={entry.id} item={entry} />)}
        </div>
      </div>
      {item && <SubtaskEditor key={item.id} formId={subtaskForm} number={index + 1} {...{ task, item, members, category }} busy={action.busy}
        save={body => action.run(() => api('/tasks/subtask/' + item.id, { method: 'PUT', body: { ...body, userId: user.id } }),
          'Subtask updated.', finishSubtaskEdit)} />}
    </>}
  </Modal>;
}

function People({ people, title, actions }) {
  return <Section title={title}>
    {people.length ? <div className="task-list">{people.map(person => <article className="task-card person-card" key={person.id}>
      <div><h3>{person.name}</h3><p>{person.email}</p>
        <p>{person.status || title} · {formatDate(person.updated_at || person.created_at)}</p>
        {person.preferred_role && <p>Preferred role: {person.preferred_role}</p>}
        {person.team_role && <p>Team role: {person.team_role}</p>}
        {!!person.skills?.length && <p>Skills: {person.skills.join(', ')}</p>}
        {person.assigned_tasks !== undefined && <p>{person.completed_tasks} of {person.assigned_tasks} subtasks completed</p>}
      </div>
      <div className="item-actions">{actions(person)}</div>
    </article>)}</div> : <Empty>No {title.toLowerCase()}.</Empty>}
  </Section>;
}

function Performance({ people, open }) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('all');
  const top = [...people].sort((a, b) => b.completed_tasks - a.completed_tasks).slice(0, 3);
  const filtered = people.filter(person => {
    const query = search.trim().toLowerCase();
    if (![person.name, person.email].some(value => value.toLowerCase().includes(query))) return false;
    if (filter === 'top') return person.total_tasks > 0 && (person.completion_rate >= 80 || person.completed_tasks > 5);
    if (filter === 'low') return person.total_tasks > 0 && person.completion_rate < 50;
    return true;
  });
  return <Section title="Performance Analytics">
    <h3>Top Performers</h3>
    <div className="top-performers-grid">{top.map(person => <article className="task-card" key={person.id}>
      <h4>{person.name}</h4><p>{person.completed_tasks} completed · {person.completion_rate}% completion</p>
      <button className="view-details-btn" onClick={() => open(person)}>View Details</button>
    </article>)}</div>
    <div className="performance-controls">
      <input className="search-input" aria-label="Search members" placeholder="Search by name or email…" value={search} onChange={event => setSearch(event.target.value)} />
      <div className="performance-filters">{[['all', 'All Members'], ['top', 'Top Performers'], ['low', 'Low Performers']].map(([id, label]) =>
        <button key={id} className={'performance-filter-btn ' + (filter === id ? 'active' : '')} aria-pressed={filter === id} onClick={() => setFilter(id)}>{label}</button>)}</div>
    </div>
    {filtered.length ? <div className="table-scroll"><table className="performance-table">
      <thead><tr>{['Member', 'Assigned', 'Completed', 'In Progress', 'Pending', 'Completion', 'Actions'].map(label => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{filtered.map(person => <tr key={person.id}><th scope="row">{person.name}<br />{person.email}</th>
        <td>{person.total_tasks}</td><td>{person.completed_tasks}</td><td>{person.in_progress_tasks}</td><td>{person.pending_tasks}</td>
        <td>{person.completion_rate}%</td><td><button className="view-details-btn" onClick={() => open(person)}>View Details</button></td></tr>)}</tbody>
    </table></div> : <Empty>No members match this view.</Empty>}
  </Section>;
}

function PerformanceDetail({ person, close }) {
  const paths = useMemo(() => ({ subtasks: userTasks(person.id) }), [person.id]);
  const state = useDashboardData(paths);
  const finished = (state.data.subtasks || []).filter(completed);
  return <Modal title={person.name + ' — Performance'} close={close}>
    <Stats items={[[ 'Assigned', person.total_tasks], ['Completed', person.completed_tasks], ['In Progress', person.in_progress_tasks], ['Completion', person.completion_rate + '%']]} />
    <Feedback state={state} />
    <h3>Completed Subtasks</h3>
    {finished.map(item => <Subtask key={item.id} item={item} />)}
    {!state.loading && !finished.length && <Empty>No completed subtasks.</Empty>}
  </Modal>;
}

export default function LeaderDashboard({ user, logout }) {
  const createForm = useId();
  const [tab, setTab] = useState('overview');
  const [auto, setAuto] = useState(true);
  const [modal, setModal] = useState(null);
  const code = user.team_code;
  const teamAuth = teamPath('auth', code);
  const showPerformance = tab === 'performance';
  const paths = useMemo(() => ({
    activity: '/activity',
    planning: '/planning',
    tasks: teamPath('tasks', code),
    members: teamAuth + '/all-members',
    requests: teamAuth + '/pending-requests',
    rejected: teamAuth + '/rejected-members',
    ...(showPerformance && { performance: teamPath('performance', code) }),
  }), [code, teamAuth, showPerformance]);
  const state = useDashboardData(paths, auto ? 5000 : 0);
  const action = useAction(state.refresh);
  const { tasks = [], members = [], requests = [], rejected = [], performance = [], planning } = state.data;
  const category = planning?.category || 'Other';
  const profiles = new Map((planning?.profiles || []).map(person => [person.id, person]));
  const withProfile = person => ({ ...person, ...profiles.get(person.id) });
  const approved = members.filter(member => member.role === 'member' && member.status === 'approved').map(withProfile);
  const finished = tasks.filter(taskComplete);
  const ongoing = tasks.filter(task => subtasksOf(task).some(item => !completed(item)));
  const close = () => setModal(null);
  const open = value => { action.clear(); setModal(value); };
  const create = () => open({ type: 'create' });

  function saveProfile(event) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const approve = modal.type === 'approve';
    const body = { teamRole: fields.get('teamRole'), skills: parseSkills(fields.get('skills')), approve };
    action.run(() => api('/planning/members/' + modal.person.id, { method: 'PUT', body }),
      approve ? 'Member approved.' : 'Member profile updated.', close);
  }

  function rejectMember(person) {
    if (!window.confirm('Reject the membership request for ' + person.name + '?')) return;
    const body = { userId: person.id, teamCode: code, rejectedBy: user.id };
    action.run(() => api('/auth/reject-member', { body }), 'Member rejected.');
  }
  function remove(path, label, body) {
    if (window.confirm('Permanently delete ' + label + '?')) {
      action.run(() => api(path, { method: 'DELETE', body }), 'Deleted ' + label + '.');
    }
  }

  const taskList = list => <TaskList tasks={list} render={task => <TaskCard key={task.id} task={task} actions={<div className="item-actions">
    <button className="btn btn-outline btn-sm" onClick={() => open({ type: 'detail', id: task.id })}>View Details</button>
    <button className="btn btn-primary btn-sm" onClick={() => open({ type: 'edit', id: task.id })}>Edit</button>
    <button className="btn btn-danger btn-sm" disabled={action.busy} onClick={() => remove('/tasks/' + task.id, task.title, { userId: user.id })}>Delete</button>
  </div>} />} />;
  const createButton = <button className="btn btn-primary" onClick={create}>Create New Task</button>;

  return <DashboardLayout {...{ user, tabs, tab, setTab, logout, auto, setAuto }} refresh={state.refresh} count={requests.length}
    notifications={<NotificationBell state={state} />}>
    <Feedback state={state} />
    {!modal && <ActionMessage message={action.message} />}
    {tab === 'overview' && <>
      <Section title="Team Category" actions={<button className="btn btn-outline" disabled={!planning} onClick={() => open({ type: 'category' })}>Edit Category</button>}>
        <p>{category}</p>
      </Section>
      <div className="quick-actions">
        {[[ '➕', 'Create Task', create], ['👥', 'Approve Members', () => setTab('requests')], ['👥', 'Manage Team', () => setTab('members')], ['📈', 'View Reports', () => setTab('performance')]].map(([icon, label, click]) =>
          <button className="action-card" key={label} onClick={click}><span className="action-icon">{icon}</span><span className="action-title">{label}</span></button>)}
      </div>
      <Stats items={[[ 'Total Tasks', tasks.length], ['Completed Tasks', finished.length, 'completed'], ['In Progress', ongoing.length, 'pending'], ['Team Members', approved.length, 'members'], ['Pending Requests', requests.length, 'requests']]} />
      <Section title="Recent Tasks" actions={createButton}>{taskList(tasks.slice(0, 5))}</Section>
    </>}
    {['tasks', 'active', 'completed'].includes(tab) && <Section title={tabs.find(([id]) => id === tab)[1]} actions={createButton}>
      <div className="filter-buttons">{[['tasks', 'All Tasks'], ['active', 'Active Tasks'], ['completed', 'Completed Tasks']].map(([id, label]) =>
        <button key={id} className={'filter-btn ' + (tab === id ? 'active' : '')} onClick={() => setTab(id)}>{label}</button>)}</div>
      {taskList(tab === 'active' ? ongoing : tab === 'completed' ? finished : tasks)}
    </Section>}
    {tab === 'requests' && <People title="Pending Requests" people={requests.map(withProfile)} actions={person => <>
      <button className="btn btn-success" disabled={action.busy || !planning} onClick={() => open({ type: 'approve', person })}>Approve</button>
      <button className="btn btn-danger" disabled={action.busy} onClick={() => rejectMember(person)}>Reject</button>
    </>} />}
    {tab === 'members' && <People title="Team Members" people={members.filter(person => ['approved', 'active'].includes(person.status) || person.role === 'leader').map(withProfile)} actions={person => person.role === 'member' && <>
      <button className="btn btn-outline" disabled={action.busy || !planning} onClick={() => open({ type: 'profile', person })}>Edit Role and Skills</button>
      <button className="btn btn-danger" disabled={action.busy} onClick={() => remove(teamAuth + '/member/' + person.id, person.name, { leaderId: user.id })}>Remove Member</button>
    </>} />}
    {tab === 'rejected' && <People title="Rejected Members" people={rejected.map(withProfile)} actions={person => <>
      <button className="btn btn-success" disabled={action.busy || !planning} onClick={() => open({ type: 'approve', person })}>Approve</button>
      <button className="btn btn-danger" disabled={action.busy} onClick={() => remove('/auth/delete-rejected-member/' + person.id, person.name)}>Delete</button>
    </>} />}
    {tab === 'performance' && <Performance people={performance} open={person => open({ type: 'performance', person })} />}
    {modal?.type === 'category' && <Modal title="Edit Team Category" close={close} busy={action.busy}>
      <ActionMessage message={action.message} />
      <form className="editor" onSubmit={event => {
        event.preventDefault();
        const nextCategory = new FormData(event.currentTarget).get('category');
        action.run(() => api('/planning/category', { method: 'PUT', body: { category: nextCategory } }), 'Team category updated.', close);
      }}>
        <fieldset disabled={action.busy}><CategoryField value={category} /><button className="btn btn-primary">Save Category</button></fieldset>
      </form>
    </Modal>}
    {['approve', 'profile'].includes(modal?.type) && <Modal title={modal.type === 'approve' ? 'Review Membership Request' : 'Edit Role and Skills'} close={close} busy={action.busy}>
      <ActionMessage message={action.message} />
      <h3>{modal.person.name}</h3>
      {modal.person.preferred_role && <p>Preferred role: {modal.person.preferred_role}</p>}
      <form className="editor" onSubmit={saveProfile}>
        <fieldset disabled={action.busy}>
          <MemberFields person={modal.person} />
          <button className="btn btn-primary">{modal.type === 'approve' ? 'Approve Member' : 'Save Role and Skills'}</button>
        </fieldset>
      </form>
    </Modal>}
    {modal?.type === 'create' && <Modal title="Create New Task" close={close} busy={action.busy} taskEditor
      footer={<TaskEditorActions form={createForm} close={close} busy={action.busy} label="Create Task" />}>
      <ActionMessage message={action.message} />
      <TaskEditor formId={createForm} members={approved} category={category} busy={action.busy} save={body => action.run(
        () => api('/tasks/create', { body: { ...body, teamCode: code, createdBy: user.id } }), 'Task created.', close)} />
    </Modal>}
    {['detail', 'edit'].includes(modal?.type) && <TaskDetail id={modal.id} edit={modal.type === 'edit'} members={approved} {...{ category, user }} dashboardRefresh={state.refresh} close={close} />}
    {modal?.type === 'performance' && <PerformanceDetail person={modal.person} close={close} />}
  </DashboardLayout>;
}
