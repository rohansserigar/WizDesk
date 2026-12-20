import { useEffect, useRef, useState } from 'react';
import { Link, Navigate, useNavigate, useParams } from 'react-router-dom';
import { api } from './api';
import { CategoryField, MemberFields, registrationDetails } from './PlanningFields';

let scriptLoading;

function loadGoogle() {
  if (window.google?.accounts?.id) return Promise.resolve(window.google.accounts.id);
  if (!scriptLoading) {
    scriptLoading = new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = 'https://accounts.google.com/gsi/client';
      script.async = true;
      script.onload = () => {
        const identity = window.google?.accounts?.id;
        if (identity) resolve(identity);
        else reject(new Error('Google sign-in could not be loaded.'));
      };
      script.onerror = () => reject(new Error('Google sign-in could not be loaded.'));
      document.head.append(script);
    }).catch(error => {
      scriptLoading = undefined;
      throw error;
    });
  }
  return scriptLoading;
}

function GoogleButton({ onCredential, retry }) {
  const slot = useRef(null);
  const [message, setMessage] = useState('Loading Google sign-in…');
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const container = slot.current;
    async function render() {
      try {
        const { clientId, nonce } = await api('/auth/google/challenge', { body: {}, signal: controller.signal });
        const identity = await loadGoogle();
        if (controller.signal.aborted) return;
        identity.initialize({
          client_id: clientId,
          nonce,
          callback: ({ credential }) => {
            if (!controller.signal.aborted && typeof credential === 'string' && credential) onCredential(credential);
          },
        });
        identity.renderButton(container, { theme: 'outline', size: 'large', text: 'continue_with' });
        setMessage('');
      } catch (error) {
        if (controller.signal.aborted) return;
        setFailed(true);
        setMessage(error.message);
      }
    }
    render();
    return () => {
      controller.abort();
      container.replaceChildren();
    };
  }, [onCredential]);

  return <>
    <div className="google-button" ref={slot} />
    {message && <p className="form-feedback" role={failed ? 'alert' : 'status'}>{message}</p>}
    {failed && <button type="button" className="btn-primary" onClick={retry}>Try Again</button>}
  </>;
}

function GoogleAuth({ role, mode, signIn }) {
  const [credential, setCredential] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();
  const registration = mode === 'register';
  const leader = role === 'leader';
  const needsTeamName = registration && leader;
  const field = needsTeamName ? 'teamName' : 'teamCode';
  const back = registration ? (leader ? '/register-leader' : '/register-member') : '/';
  const heading = (registration ? 'Register' : 'Sign In') + ' with Google';
  const submission = useRef(null);

  useEffect(() => () => submission.current?.abort(), []);

  function restart() {
    setCredential('');
    setError('');
    setAttempt(current => current + 1);
  }

  async function submit(event) {
    event.preventDefault();
    if (submission.current) return;
    const fields = new FormData(event.currentTarget);
    const team = fields.get(field).trim();
    if (!team) return setError(needsTeamName ? 'Enter a team name.' : 'Enter a team code.');
    const controller = new AbortController();
    submission.current = controller;
    setError('');
    setBusy(true);
    try {
      const response = await api('/auth/google/' + mode, {
        body: {
          credential, role, [field]: needsTeamName ? team : team.toUpperCase(),
          ...(registration && registrationDetails(fields, leader)),
        },
        signal: controller.signal,
      });
      setCredential('');
      if (registration) setResult(response);
      else {
        signIn(response.user);
        navigate('/' + response.user.role + '-dashboard', { replace: true });
      }
    } catch (reason) {
      if (controller.signal.aborted) return;
      if (reason.status === 401) restart();
      setError(reason.message);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      submission.current = null;
    }
  }

  return <div className="container">
    <header><h1>WizDesk</h1><p>{leader ? 'Team Leader' : 'Team Member'}</p></header>
    <div className="form-container">
      <div className="form-card">
        <h2>{heading}</h2>
        {result ? <div className="success-message" style={{ display: 'block' }} role="status">
          <h3>{leader ? 'Your Team Is Ready' : 'Membership Request Sent'}</h3>
          {leader ? <>
            <p>Team Code <strong className="team-code">{result.teamCode}</strong></p>
            <p>Save this code and share it with your team members.</p>
          </> : <p>Your team leader must approve the request before you can sign in.</p>}
          <p className="back-link"><Link to="/">Go to Login</Link></p>
        </div> : <>
          {credential ? <form onSubmit={submit}>
            <div className="form-group">
              <label htmlFor={field}>{needsTeamName ? 'Team Name' : 'Team Code'}</label>
              <input id={field} name={field} required maxLength={needsTeamName ? 255 : 10} autoFocus />
            </div>
            {registration && (leader ? <CategoryField /> : <MemberFields registration />)}
            <button className="btn-primary" disabled={busy}>{busy ? 'Submitting…' : registration ? (leader ? 'Create Team' : 'Request to Join') : 'Sign In'}</button>
            <p className="back-link"><button type="button" className="btn-secondary" disabled={busy} onClick={restart}>Choose a Different Google Account</button></p>
          </form> : <GoogleButton key={attempt} onCredential={setCredential} retry={restart} />}
          {error && <p className="form-feedback" role="alert">{error}</p>}
          <p className="back-link"><Link to={back}>{registration ? 'Use Password Registration' : 'Back to Login'}</Link></p>
        </>}
      </div>
    </div>
  </div>;
}

export function GoogleAuthRoute({ signIn }) {
  const { mode, role } = useParams();
  if (!['login', 'register'].includes(mode) || !['leader', 'member'].includes(role)) return <Navigate to="/" replace />;
  return <GoogleAuth key={mode + role} {...{ mode, role, signIn }} />;
}
