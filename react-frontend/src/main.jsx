import { useLayoutEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom';
import { Login, Registration } from './Auth';
import { api } from './api';
import { GoogleAuthRoute } from './GoogleAuth';
import LeaderDashboard from './LeaderDashboard';
import MemberDashboard from './MemberDashboard';
import { About, Contact, Features, Pricing, Privacy, Terms } from './PublicPages';
import appStyle from './styles/app.css?inline';

const styles = import.meta.glob('./styles/*.css', { eager: true, query: '?inline', import: 'default' });
const sessionKey = 'wizdesk-react-user';
const publicPages = [
  ['about', 'About Us', About], ['features', 'Features', Features], ['pricing', 'Pricing', Pricing],
  ['contact', 'Contact', Contact], ['privacy', 'Privacy Policy', Privacy], ['terms', 'Terms of Service', Terms],
];

function Page({ style = 'index', title = 'Smart Task Management', children }) {
  useLayoutEffect(() => {
    document.title = title + ' | WizDesk';
    window.scrollTo(0, 0);
  }, [title]);
  return <><style>{styles['./styles/' + style + '.css']}</style><style>{appStyle}</style>{children}</>;
}

function readUser() {
  try {
    const user = JSON.parse(sessionStorage.getItem(sessionKey));
    return user?.id && user.team_code && ['leader', 'member'].includes(user.role) ? user : null;
  } catch {
    return null;
  }
}

function App() {
  const [user, setUser] = useState(readUser);
  function signIn({ id, name, role, team_code }) {
    const profile = { id, name, role, team_code };
    sessionStorage.setItem(sessionKey, JSON.stringify(profile));
    setUser(profile);
  }
  async function logout() {
    try {
      await api('/planning/logout', { body: {}, signal: AbortSignal.timeout(4000) });
    } catch {
      // The local dashboard session still ends when the server is unreachable.
    } finally {
      sessionStorage.removeItem(sessionKey);
      setUser(null);
    }
  }
  const home = user ? '/' + user.role + '-dashboard' : '/';
  const dashboard = (role, Dashboard) => user?.role === role
    ? <Page style={role} title={role === 'leader' ? 'Leader Dashboard' : 'Member Dashboard'}><Dashboard key={user.id} user={user} logout={logout} /></Page>
    : <Navigate to={home} replace />;

  return <Routes>
    <Route path="/" element={<Page><Login signIn={signIn} /></Page>} />
    <Route path="/register-leader" element={<Page style="register-leader" title="Register as Leader"><Registration key="leader" leader /></Page>} />
    <Route path="/register-member" element={<Page style="member-register" title="Register as Member"><Registration key="member" /></Page>} />
    <Route path="/google/:mode/:role" element={<Page style="register-leader" title="Google Sign-In"><GoogleAuthRoute signIn={signIn} /></Page>} />
    <Route path="/leader-dashboard" element={dashboard('leader', LeaderDashboard)} />
    <Route path="/member-dashboard" element={dashboard('member', MemberDashboard)} />
    {publicPages.map(([path, title, Content]) => <Route key={path} path={'/' + path} element={<Page style={path} title={title}><Content /></Page>} />)}
    {[
      ['index.html', '/'], ['dashboard.html', home], ['dashboard', home],
      ['register-leader.html', '/register-leader'], ['member-register.html', '/register-member'], ['member-register', '/register-member'],
      ['leader-dashboard.html', '/leader-dashboard'], ['member-dashboard.html', '/member-dashboard'],
      ...publicPages.map(([path]) => [path + '.html', '/' + path]),
    ].map(([path, target]) => <Route key={path} path={'/' + path} element={<Navigate to={target} replace />} />)}
    <Route path="*" element={<Page title="Page Not Found"><main className="container"><h1>Page Not Found</h1><Link to="/">Back to Home</Link></main></Page>} />
  </Routes>;
}

createRoot(document.getElementById('root')).render(<BrowserRouter><App /></BrowserRouter>);
