const jwt = require('jsonwebtoken');

function publicUser(user) {
  const { password, google_subject, ...profile } = user;
  return profile;
}

const sessionName = 'wizdesk_session';
const sessionCookie = req => ({
  httpOnly: true,
  sameSite: 'strict',
  secure: req.secure || process.env.NODE_ENV === 'production',
  path: '/api',
});

function loginResponse(user, req, res) {
  const token = jwt.sign(
    { userId: user.id, email: user.email, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '24h' }
  );
  res.cookie(sessionName, token, { ...sessionCookie(req), maxAge: 24 * 60 * 60 * 1000 });
  return { message: 'Login successful', user: publicUser(user), token };
}

function generateTeamCode() {
  return Math.random().toString(36).substring(2, 8).toUpperCase();
}

module.exports = { publicUser, loginResponse, generateTeamCode, sessionName, sessionCookie };
