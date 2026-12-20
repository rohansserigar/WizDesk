import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from './api';
import { CategoryField, MemberFields, registrationDetails } from './PlanningFields';

const links = [
  ['about', 'About Us'], ['features', 'Features'], ['pricing', 'Pricing'],
  ['contact', 'Contact'], ['privacy', 'Privacy Policy'], ['terms', 'Terms of Service'],
];

function LoginForm({ role, signIn }) {
  const leader = role === 'leader';
  const label = leader ? 'Leader' : 'Member';
  const [visible, setVisible] = useState(false);
  const [message, setMessage] = useState('');
  const [pending, setPending] = useState(false);
  const navigate = useNavigate();

  async function submit(event) {
    event.preventDefault();
    setMessage('');
    setPending(true);
    const { email, password, teamCode } = Object.fromEntries(new FormData(event.currentTarget));
    const identity = { email: email.trim(), teamCode: teamCode.trim().toUpperCase() };
    try {
      if (!leader) {
        const status = await api('/auth/check-member-status', { body: identity });
        if (!status.canLogin) throw new Error(status.message);
      }
      const { user } = await api('/auth/login', { body: { ...identity, password } });
      if (leader && user.role !== 'leader') throw new Error('Please use the Team Member login.');
      signIn(user);
      navigate('/' + user.role + '-dashboard', { replace: true });
    } catch (error) {
      setMessage(error.message);
    } finally {
      setPending(false);
    }
  }

  return <section className={'login-section ' + role}>
    <div className="section-header">
      <div className="section-icon"><i aria-hidden="true" className={leader ? 'fas fa-crown' : 'fas fa-user'} /></div>
      <h2>Team {label}</h2>
    </div>
    <form onSubmit={submit}>
      <div className="form-group">
        <label className="form-label" htmlFor={role + '-email'}>Email Address</label>
        <input id={role + '-email'} name="email" type="email" autoComplete="username" placeholder="Enter your email" required />
        <i aria-hidden="true" className="fas fa-envelope input-icon" />
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor={role + '-password'}>Password</label>
        <input id={role + '-password'} name="password" type={visible ? 'text' : 'password'} autoComplete="current-password" placeholder="Enter your password" required />
        <button type="button" className="password-toggle" aria-label={visible ? 'Hide password' : 'Show password'} onClick={() => setVisible(!visible)}>
          <i aria-hidden="true" className={visible ? 'fas fa-eye-slash' : 'fas fa-eye'} />
        </button>
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor={role + '-code'}>Team Code</label>
        <input id={role + '-code'} name="teamCode" placeholder="Enter your team code" required />
        <i aria-hidden="true" className="fas fa-users input-icon" />
      </div>
      <button className="btn-primary" disabled={pending}><i aria-hidden="true" className="fas fa-sign-in-alt" /> {pending ? 'Signing in…' : 'Login as ' + label}</button>
      {message && <p className="form-feedback" role="alert">{message}</p>}
    </form>
    <p className="register-link"><Link to={'/google/login/' + role}>Sign in with Google</Link></p>
    <p className="register-link">New {role}? <Link to={leader ? '/register-leader' : '/register-member'}>{leader ? 'Create an account' : 'Join a team'}</Link></p>
  </section>;
}

export function Login({ signIn }) {
  return <>
    <div className="container">
      <header>
        <div className="logo"><div className="logo-icon"><i aria-hidden="true" className="fas fa-wand-magic-sparkles" /></div><h1>WizDesk</h1></div>
        <p>Streamline your team's workflow with our intelligent task management platform</p>
        <div className="features">
          {[['rocket', 'Boost Productivity'], ['users', 'Team Collaboration'], ['chart-line', 'Performance Analytics']].map(([icon, label]) =>
            <div className="feature" key={icon}><i aria-hidden="true" className={'fas fa-' + icon} /><span>{label}</span></div>)}
        </div>
      </header>
      <div className="login-container">
        <LoginForm role="leader" signIn={signIn} />
        <div className="divider"><span>OR</span></div>
        <LoginForm role="member" signIn={signIn} />
      </div>
    </div>
    <footer>
      <nav className="footer-links">{links.map(([path, label]) => <Link key={path} to={'/' + path}>{label}</Link>)}</nav>
      <div className="copyright">© 2025 WizDesk. All rights reserved.</div>
    </footer>
  </>;
}

export function Registration({ leader = false }) {
  const [password, setPassword] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const rules = [
    ['At least 6 characters', password.length >= 6],
    ['Contains at least 1 number', /\d/.test(password)],
    ['Contains at least 1 special character', /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)],
  ];
  const destination = leader ? 'teamName' : 'teamCode';
  const teamLabel = leader ? 'Team Name' : 'Team Code (from your leader)';

  async function submit(event) {
    event.preventDefault();
    setError('');
    const fields = new FormData(event.currentTarget);
    if (!rules.every(([, passed]) => passed)) return setError('Please meet all password requirements.');
    if (password !== fields.get('confirmPassword')) return setError('Passwords must match.');
    const team = fields.get(destination).trim();
    const name = fields.get('name').trim();
    if (!team || !name) return setError('Please enter your name and team details.');
    setPending(true);
    try {
      setResult(await api(leader ? '/auth/register-leader' : '/auth/register-member', {
        body: { name, email: fields.get('email').trim(), password, [destination]: leader ? team : team.toUpperCase(), ...registrationDetails(fields, leader) },
      }));
      setPassword('');
    } catch (reason) {
      setError(reason.message);
    } finally {
      setPending(false);
    }
  }

  return <div className="container">
    <header><h1>WizDesk</h1><p>{leader ? 'Register as Team Leader' : 'Join Your Team'}</p></header>
    <div className={leader ? 'form-container' : undefined}>
      <div className="form-card">
        <h2>{leader ? 'Create Your Team' : 'Register as Team Member'}</h2>
        {!leader && !result && <div className="info-box">Ask your Team Leader for the Team Code to join their team.</div>}
        {result ? <div className="success-message" style={{ display: 'block' }} role="status">
          <h3>Registration Successful!</h3>
          {leader ? <>
            <p>Team Code <strong className="team-code">{result.teamCode}</strong></p>
            <p>Save this code and share it with your team members.</p>
          </> : <p>Your request is pending. You can log in after your team leader approves it.</p>}
          <p className="back-link"><Link to="/">Go to Login</Link></p>
        </div> : <>
          <form onSubmit={submit}>
            <div className="form-group"><input aria-label="Your Full Name" name="name" placeholder="Your Full Name" autoComplete="name" required /></div>
            <div className="form-group"><input aria-label="Email Address" name="email" type="email" placeholder="Email Address" autoComplete="email" required /></div>
            <div className="form-group">
              <input aria-label="Password" type="password" placeholder="Password" autoComplete="new-password" required value={password} onChange={event => setPassword(event.target.value)} />
              <div className="password-requirements">{rules.map(([rule, passed]) =>
                <div key={rule} className={'requirement ' + (passed ? 'valid' : '')}><span className="requirement-icon">{passed ? '✓' : '✗'}</span> {rule}</div>)}</div>
            </div>
            <div className="form-group"><input aria-label="Confirm Password" name="confirmPassword" type="password" placeholder="Confirm Password" autoComplete="new-password" required /></div>
            <div className="form-group"><input aria-label={teamLabel} name={destination} placeholder={teamLabel} required /></div>
            {leader ? <CategoryField /> : <MemberFields registration />}
            <button className="btn-primary" disabled={pending}>{pending ? 'Submitting…' : leader ? 'Create Team' : 'Join Team'}</button>
            {error && <p className="form-feedback" role="alert">{error}</p>}
          </form>
          <p className="back-link"><Link to={'/google/register/' + (leader ? 'leader' : 'member')}>Register with Google</Link></p>
          <p className="back-link"><Link to="/">← Back to Login</Link></p>
        </>}
        {!leader && <p className="back-link">Are you a Team Leader? <Link to="/register-leader">Create a team here</Link></p>}
      </div>
    </div>
  </div>;
}
