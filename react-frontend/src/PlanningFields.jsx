import { useId, useState } from 'react';
import { api } from './api';

const categoryOptions = {
  'Software/IT': { types: ['Development', 'Testing', 'Deployment'], skills: ['JavaScript', 'SQL', 'Testing', 'DevOps'] },
  Design: { types: ['Research', 'Prototyping', 'Visual Design'], skills: ['Figma', 'User Research', 'Accessibility', 'Illustration'] },
  Marketing: { types: ['Campaign', 'Content', 'Analytics'], skills: ['Copywriting', 'SEO', 'Analytics', 'Social Media'] },
  Sales: { types: ['Prospecting', 'Demo', 'Account Management'], skills: ['CRM', 'Negotiation', 'Lead Research', 'Presentations'] },
  Other: { types: ['Research', 'Planning', 'Review'], skills: ['Research', 'Writing', 'Coordination'] },
};

const roleOptions = ['Developer', 'Designer', 'Marketer', 'Sales Representative', 'Project Coordinator'];

export const parseSkills = value => String(value || '').split(',').map(item => item.trim()).filter(Boolean);
export const registrationDetails = (fields, leader) => leader ? { category: fields.get('category') } : {
  preferredRole: fields.get('preferredRole'), skills: parseSkills(fields.get('skills')),
};

export function CategoryField({ value = '' }) {
  const list = useId();
  return <div className="form-group">
    <label>Team Category<input name="category" list={list} defaultValue={value} maxLength={80} placeholder="Choose or enter a category" /></label>
    <datalist id={list}>{Object.keys(categoryOptions).map(category => <option key={category} value={category} />)}</datalist>
  </div>;
}

export function MemberFields({ person, registration = false }) {
  const list = useId();
  return <>
    <div className="form-group">
      <label>{registration ? 'Preferred Role' : 'Team Role'}
        <input name={registration ? 'preferredRole' : 'teamRole'} list={list} maxLength={80}
          defaultValue={registration ? '' : (person?.team_role ?? person?.preferred_role ?? '')} placeholder="Choose or enter a role" />
      </label>
      <datalist id={list}>{roleOptions.map(role => <option key={role} value={role} />)}</datalist>
    </div>
    <div className="form-group">
      <label>Skills (comma separated)<input name="skills" defaultValue={person?.skills?.join(', ')} placeholder="e.g. SQL, Research" /></label>
    </div>
  </>;
}

export function subtaskFields(form, suffix = '') {
  return {
    task_type: form.get('taskType' + suffix)?.trim() || null,
    required_skills: parseSkills(form.get('requiredSkills' + suffix)),
  };
}

export function AssignmentFields({ members, category, suffix = '', task, item, value, onChange }) {
  const list = useId();
  const options = categoryOptions[category] || categoryOptions.Other;
  const [taskType, setTaskType] = useState(item?.task_type || '');
  const [skillText, setSkillText] = useState(item?.required_skills?.join(', ') || '');
  const [result, setResult] = useState(null);
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);

  function details(form) {
    const fields = new FormData(form);
    const { task_type, required_skills } = subtaskFields(fields, suffix);
    return {
      title: task?.title ?? fields.get('title'),
      description: task?.description ?? fields.get('description'),
      subtaskTitle: fields.get('title' + suffix),
      subtaskDescription: fields.get('description' + suffix),
      taskType: task_type,
      requiredSkills: required_skills,
    };
  }

  async function suggest(event) {
    if (loading) return;
    const body = details(event.currentTarget.form);
    setResult(null);
    setMessage('');
    setFailed(false);
    setLoading(true);
    try {
      const response = await api('/planning/suggest', { body });
      setResult({ suggestions: response.suggestions, input: JSON.stringify(body) });
      setMessage(response.message || '');
    } catch (error) {
      setFailed(true);
      setMessage(error.message + (error.status === 401 ? ' Manual assignment is still available.' : ''));
    } finally {
      setLoading(false);
    }
  }

  function selectSuggestion(event, member) {
    if (result.input !== JSON.stringify(details(event.currentTarget.form))) {
      setFailed(true);
      setMessage('The task details changed. Request new suggestions or choose a member manually.');
      setResult(null);
      return;
    }
    onChange(String(member.id));
    setFailed(false);
    setMessage(member.name + ' selected. Save the form to confirm the assignment.');
  }

  return <>
    <div className="task-requirements">
      <div className="task-requirement">
        <label>Task Type<input name={'taskType' + suffix} list={list} maxLength={80} value={taskType} onChange={event => setTaskType(event.target.value)} /></label>
        <datalist id={list}>{options.types.map(type => <option key={type} value={type} />)}</datalist>
        <div className="task-field-options" role="group" aria-label="Suggested task types">
          {options.types.map(type => <button type="button" key={type} aria-pressed={taskType === type} onClick={() => setTaskType(type)}>{type}</button>)}
        </div>
      </div>
      <div className="task-requirement">
        <label>Required Skills (comma separated)<input name={'requiredSkills' + suffix} value={skillText} onChange={event => setSkillText(event.target.value)} /></label>
        <div className="task-field-options" role="group" aria-label="Suggested skills">
          {options.skills.map(skill => <button type="button" key={skill}
            onClick={() => setSkillText([...new Set([...parseSkills(skillText), skill])].join(', '))}>+ {skill}</button>)}
        </div>
      </div>
    </div>
    <div className="task-manual-assignment">
      <h5>Manual assignment</h5>
      <label>Assigned Member<select className="form-select" value={value} onChange={event => onChange(event.target.value)}>
        <option value="">Available to any member</option>
        {value && !members.some(member => String(member.id) === value) && <option value={value}>Current assignee</option>}
        {members.map(member => <option key={member.id} value={member.id}>{member.name}{member.team_role ? ' — ' + member.team_role : ''}</option>)}
      </select></label>
    </div>
    <div className="task-ai-assignment">
      <div className="task-ai-heading">
        <div>
          <h5>AI suggestions</h5>
          <p>Gemini receives task text, skills, roles and workload counts. Review suggestions before saving.</p>
        </div>
        <button type="button" className="btn task-ai-button" aria-disabled={loading} onClick={suggest}>
          {loading ? <span className="task-ai-spinner" aria-hidden="true" /> : <span aria-hidden="true">✦</span>}
          {loading ? 'Finding matches…' : 'Suggest with AI'}
        </button>
      </div>
      <div role="status" className="task-ai-status">
        {loading && <p>Looking for suitable team members. You can keep editing or assign manually.</p>}
        {!failed && message && <p>{message}</p>}
        {!failed && !message && result?.suggestions.length > 0 && <span className="task-visually-hidden">Suggestions are ready.</span>}
      </div>
      {failed && <p className="task-ai-error" role="alert">{message}</p>}
      {result?.suggestions.length > 0 && <ul className="assignment-suggestions" aria-label="Suggested members">
        {result.suggestions.map(suggestion => {
          const member = members.find(candidate => candidate.id === suggestion.memberId);
          return member && <li key={member.id}>
            <h6>{member.name}</h6>
            <p>{suggestion.reason}</p>
            <button type="button" className="btn btn-outline" aria-pressed={String(member.id) === value}
              onClick={event => selectSuggestion(event, member)}>Choose {member.name}</button>
          </li>;
        })}
      </ul>}
    </div>
  </>;
}
