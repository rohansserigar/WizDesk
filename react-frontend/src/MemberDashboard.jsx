import { useMemo, useState } from 'react';
import { api, teamPath, userTasks } from './api';
import { NotificationBell } from './Notifications';
import {
  ActionMessage, DashboardLayout, Feedback, Modal, Section, Stats, Subtask, TaskCard, TaskList,
  active, available, completed, formatDate, subtasksOf, useAction, useDashboardData,
} from './Dashboard';

const tabs = [
  ['overview', 'Overview', '📊'], ['new', 'New Tasks', '🆕'], ['assigned', 'My Tasks', '📋'],
  ['active', 'In Progress', '⚡'], ['completed', 'Completed', '✅'], ['team', 'Team Tasks', '👥'],
];

export default function MemberDashboard({ user, logout }) {
  const [tab, setTab] = useState('overview');
  const [details, setDetails] = useState(null);
  const [confirmation, setConfirmation] = useState(null);
  const [viewError, setViewError] = useState('');
  const paths = useMemo(() => ({
    tasks: teamPath('tasks', user.team_code), assigned: userTasks(user.id), activity: '/activity',
  }), [user.team_code, user.id]);
  const state = useDashboardData(paths, 5000);
  const action = useAction(state.refresh);
  const { tasks = [], assigned = [] } = state.data;
  const inProgress = assigned.filter(active);
  const finished = assigned.filter(completed);
  const isMine = item => Number(item.assigned_to) === Number(user.id);
  const isNew = item => !completed(item) && (available(item) ||
    (isMine(item) && ['assigned', 'not_started'].includes(item.progress)));
  const newTasks = tasks.map(task => ({ ...task, subtasks: subtasksOf(task).filter(isNew) })).filter(task => task.subtasks.length);

  function actionButton(item) {
    if (completed(item) || (!available(item) && !isMine(item))) return null;
    const operation = available(item) ? 'take' : active(item) ? 'complete' : 'start';
    const label = { take: 'Take Task', start: 'Start Task', complete: 'Complete Task' }[operation];
    return <button className={'btn btn-sm btn-' + { take: 'primary', start: 'warning', complete: 'success' }[operation]}
      onClick={() => { action.clear(); setConfirmation({ item, operation, label }); }}>{label}</button>;
  }

  function submitAction() {
    const { item, operation } = confirmation;
    const claim = operation === 'take';
    action.run(() => api('/tasks/subtask/' + item.id + (claim ? '/take' : '/progress'), {
      method: 'PUT',
      body: { userId: user.id, ...(!claim && { progress: operation === 'start' ? 'in_progress' : 'completed' }) },
    }), { take: 'Task taken.', start: 'Task started.', complete: 'Task completed.' }[operation], () => setConfirmation(null));
  }

  async function openWork(kind, id) {
    setDetails({ id, kind });
    setViewError('');
    try {
      await api('/activity/view', { body: { kind, id } });
      state.refresh();
    } catch (error) {
      setViewError('Could not mark this work as viewed. ' + error.message);
    }
  }

  function renderSubtask(item) {
    return <Subtask key={item.id} item={item} actions={<>
      {actionButton(item)}
      <button className="btn btn-outline btn-sm" onClick={() => openWork('subtask', item.id)}>View Details</button>
    </>} />;
  }

  function renderTask(task) {
    return <TaskCard key={task.id} task={tasks.find(parent => parent.id === task.id) || task} actions={
      <button className="btn btn-outline btn-sm" onClick={() => openWork('task', task.id)}>View Task Details</button>}>
      {subtasksOf(task).map(item => renderSubtask({ ...item, task_title: task.title, task_description: task.description }))}
    </TaskCard>;
  }

  function renderAssigned(item) {
    return <article className="task-card" key={item.id}>
      <h3>{item.task_title}</h3>{renderSubtask(item)}
    </article>;
  }

  const taskDetails = details?.kind === 'task' ? tasks.find(task => task.id === details.id) : null;
  const subtaskDetails = details?.kind === 'subtask'
    ? assigned.find(item => item.id === details.id) || tasks.flatMap(task => subtasksOf(task).map(item => ({
      ...item, task_title: task.title, task_description: task.description,
    }))).find(item => item.id === details.id)
    : null;

  return <DashboardLayout {...{ user, tabs, tab, setTab, logout }} refresh={state.refresh}
    newCount={state.data.activity?.newWorkCount} notifications={<NotificationBell state={state} member />}>
    <Feedback state={state} />
    {!confirmation && <ActionMessage message={action.message} />}
    {tab === 'overview' && <>
      <Stats items={[[ 'Total Assigned', assigned.length], ['In Progress', inProgress.length, 'inprogress'],
        ['Completed', finished.length, 'completed'], ['Available Tasks', newTasks.reduce((count, task) => count + task.subtasks.length, 0)]]} />
      <Section title="My Recent Tasks"><TaskList tasks={assigned.slice(0, 3)} render={renderAssigned} /></Section>
      <Section title="Quick Actions"><div className="item-actions">
        {tabs.filter(([id]) => ['new', 'active', 'completed'].includes(id)).map(([id, label]) =>
          <button className="btn btn-primary" key={id} onClick={() => setTab(id)}>{label}</button>)}
      </div></Section>
    </>}
    {tab !== 'overview' && <Section title={tabs.find(([id]) => id === tab)[1]}>
      {tab === 'new' && <p className="activity-help">The New Tasks badge counts unseen subtasks you can claim or that were assigned to you. Open their details to clear the badge for that work.</p>}
      {tab === 'new' || tab === 'team' ? <TaskList tasks={tab === 'new' ? newTasks : tasks} render={renderTask} /> :
        <TaskList tasks={tab === 'active' ? inProgress : tab === 'completed' ? finished : assigned} render={renderAssigned} />}
    </Section>}
    {details && !confirmation && <Modal title="Task Details" close={() => setDetails(null)}>
      {viewError && <p className="form-feedback" role="alert">{viewError}</p>}
      {taskDetails && <TaskCard task={taskDetails}>{subtasksOf(taskDetails).map(item =>
        <Subtask item={item} key={item.id} actions={actionButton(item)} />)}</TaskCard>}
      {subtaskDetails && <>
        <h3>{subtaskDetails.task_title}</h3><p>{subtaskDetails.task_description}</p>
        <Subtask item={subtaskDetails} actions={actionButton(subtaskDetails)} />
        <p>Created {formatDate(subtaskDetails.created_at)} · Updated {formatDate(subtaskDetails.updated_at)}</p>
      </>}
      {!taskDetails && !subtaskDetails && <p>This task is no longer available.</p>}
    </Modal>}
    {confirmation && <Modal title={confirmation.label} close={() => setConfirmation(null)} busy={action.busy}>
      <p>{confirmation.label} “{confirmation.item.title}”?</p>
      {confirmation.operation === 'take' && <p>Claiming this subtask assigns it to you.</p>}
      <ActionMessage message={action.message} />
      <div className="item-actions">
        <button className="btn btn-outline" disabled={action.busy} onClick={() => setConfirmation(null)}>Cancel</button>
        <button className="btn btn-primary" disabled={action.busy} onClick={submitAction}>Confirm</button>
      </div>
    </Modal>}
  </DashboardLayout>;
}
