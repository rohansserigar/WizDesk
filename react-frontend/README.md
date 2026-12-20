# WizDesk React frontend

## Run locally

Use Node.js 22.12 or newer. From the project root, start the existing backend as usual with `npm start`. Run `npm ci` from the project root first if its dependencies are missing. Keep the existing backend database configuration. The React app needs no environment file. The backend's regular startup calls its existing schema initialization routine.

In a second terminal:

```powershell
cd react-frontend
npm ci
npm run dev
```

Open the local address printed by Vite, usually `http://localhost:5173`. The original HTML frontend is still served by Express, usually at `http://localhost:3000`.

Vite forwards requests beginning with `/api` to the existing Express server on port 3000. If your backend uses another port, set the frontend proxy target in the React terminal before launching Vite. For example, in PowerShell:

```powershell
$env:WIZDESK_API_TARGET = 'http://localhost:4000'
npm run dev
```

Run `npm run build` to create the production files in `react-frontend/dist`. Run `npm run preview` to verify that build locally with the same API proxy. For deployment, have your web server send `/api/*` to Express and serve `dist/index.html` for React page URLs.

## Set up Google sign-in

1. In Google Cloud, configure the Google Auth Platform consent screen and create an OAuth client with the **Web application** type. If the app is in Testing mode, add the Google accounts you plan to use as test users.
2. Under **Authorized JavaScript origins**, add `http://localhost` and `http://localhost:5173` for Vite development. Add `http://localhost:4173` if you use the default preview port and add your HTTPS frontend origin for production. Use the address displayed by Vite if its port differs. The React app uses the Google popup callback, so there is no redirect URI to configure for this flow. [Google Identity Services setup](https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid)
3. Add `GOOGLE_CLIENT_ID=your-web-client-id.apps.googleusercontent.com` to the project-root backend `.env` yourself, or set `GOOGLE_CLIENT_ID` in the environment of the Express process. Restart Express from the project root after installing the updated dependencies with `npm ci`. Keep your existing backend JWT and database configuration. The React app receives the public client ID from Express and requires no new frontend environment variable or Google client secret.
4. Open the React login page. To create an account, choose **Create an account** or **Join a team**, then **Register with Google**. Leaders enter a team name, save the generated code, and select **Go to Login**. Members enter that code and wait for leader approval. On the login page, choose **Sign in with Google** for the correct role and enter the team code after selecting the Google account.

Use HTTPS for production and keep the API and React app on the same origin. If you set a content security policy or a cross-origin opener policy at your hosting layer, apply Google's documented GIS directives. [Google Identity Services browser setup](https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid)

Express verifies Google ID tokens against the configured client ID using Google's Node.js library. A short-lived browser challenge binds each sign-in flow to the Google credential. Login looks up the verified Google subject, team code, and role, then checks member approval. A matching email blocks duplicate registration and never links a Google account to an existing password account. Existing accounts can continue using their passwords.

On normal backend startup, PostgreSQL adds a nullable `users.google_subject` column with a unique index and allows `users.password` to be null for Google-only accounts. This migration can run again safely. It leaves existing rows, password hashes, team IDs, tasks, and approvals in place.

## AI-assisted subtask assignment

Set `GEMINI_API_KEY` in the project-root backend `.env` or in the Express process environment and restart Express. Leave the React configuration as-is. The backend uses Gemini 3.5 Flash-Lite. [Google model documentation](https://aistudio.google.com/docs/models/gemini-3.5-flash-lite)

1. Choose or type a team category during password or Google leader registration. Change it later under **Overview → Team Category**.
2. Members can add a preferred role and comma-separated skills when they register. When approving a request, review the skills and set the team role. Update approved members under **Team Members → Edit Role and Skills**. A team role is a work profile and does not change account permissions.
3. In **Create New Task** or **Edit Subtask**, enter a task type and required skills. Task types and skill suggestions follow the team category. Custom values work too.
4. Choose any approved member manually or select **Suggest with AI**. Review the reasons, select a candidate, then save the form to confirm. You can still use the member list when Gemini is unavailable, reaches quota, or finds no match.

The server authenticates planning requests using an HttpOnly session cookie issued at Google or password login. Existing signed-in tabs need to sign out and back in once to obtain it. Gemini sees the text from the task and subtask, category, requirements, and candidate numbers with roles, skills, and unfinished subtask counts. The server keeps account identifiers and contact information out of the candidate payload. Keep confidential information out of task text when requesting a suggestion.

### Database migration

Express applies the idempotent [team planning migration](../backend/migrations/team-planning.sql) during normal startup. It adds `teams.category` (defaults to `Other`), `users.preferred_role`, `users.team_role`, `users.skills`, `subtasks.task_type`, and `subtasks.required_skills`. Existing data stays in place. If a database administrator applies migrations separately, run that SQL as one transaction against the existing WizDesk database before restarting Express. No reset or seed command is needed.

### Test with your Gemini project

Use a team with an approved member whose profile includes a known skill, then create a subtask requiring that skill and select **Suggest with AI**. Confirm the reason appears and the assignee changes only after you choose a member and save. With the key unset, the same screen should explain that Gemini is unavailable and still let you assign manually.

## Folders

| Location | What it contains |
| --- | --- |
| `frontend/` | Original frontend and older scripts, retained for reference |
| `backend/` | Existing Express API and PostgreSQL integration |
| `react-frontend/src/main.jsx` | Page routing, dashboard access by role, and session state |
| `react-frontend/src/Auth.jsx` | Leader and member login and registration |
| `react-frontend/src/GoogleAuth.jsx` | Google sign-in button and team forms |
| `backend/routes/google-auth.js` | Google challenge, registration, and login endpoints |
| `react-frontend/src/LeaderDashboard.jsx` | Team administration, tasks, subtasks, and performance |
| `react-frontend/src/MemberDashboard.jsx` | Team and personal tasks, claiming work, and updating progress |
| `react-frontend/src/Dashboard.jsx` | Shared dashboard layout, task cards, dialogs, state hooks, and feedback |
| `react-frontend/src/Notifications.jsx` | Notification bell, history, and read controls |
| `react-frontend/src/PublicPages.jsx` | Public page content and navigation |
| `react-frontend/src/styles/` | Reused page styles and React-specific styling |
| `react-frontend/src/api.js` | Shared JSON API client |
| `react-frontend/vite.config.js` | Development and preview API proxy |

## Dashboard activity

- **New Tasks** counts unseen, currently available or directly assigned subtasks for the signed-in member. Opening a subtask marks only that subtask viewed. Opening the parent task marks its eligible subtasks viewed. Opening the tab alone leaves the count as-is.
- The **notification bell** counts unread messages. Members receive a message for each new available or directly assigned subtask. Leaders receive a message when a subtask is completed and a separate message when the last subtask completes the parent task. Reading messages leaves the New Tasks count alone.
- Both dashboards poll the backend about every five seconds by default. Polling fits the existing HTTP routes and lets tabs recover by fetching the current state after an interruption. The dashboard keeps its last result during a temporary error, retries automatically, and refreshes when the window regains focus or the connection comes back. Leaders can still turn auto-refresh off.
- Task, team, performance, and activity requests use the session cookie issued at password or Google login. Membership and role are checked in PostgreSQL, and the server scopes notification records to both the signed-in account and its team. Sign out and back in once after upgrading to get the updated cookie.

Express applies the idempotent [dashboard activity migration](../backend/migrations/dashboard-activity.sql) on normal startup. It adds notification and view tables, version fields, and triggers that publish notifications in the same transaction as task changes. It does not backfill old work as new. A database administrator can apply the SQL as one transaction against the existing database before deploying the updated Express server. No reset, seed command, or new environment variable is required.

### Try it with two members

1. Start Express and React with the usual commands. Sign in as a leader and two approved teammates in separate browser profiles or private sessions.
2. Create a task with one subtask assigned to the first member and one open to the team. Within a polling cycle, the first member should see two new subtasks and the second should see one.
3. Open the shared subtask as one member. Only that member's New Tasks count should change. Use **Mark as read** or **Mark all as read** in the bell and verify the independent unread count.
4. Complete both subtasks and watch the leader's bell without refreshing. The leader should see both subtask messages and the task completion message. Temporarily disconnect one member, publish more work, and reconnect to check that the current counts return without duplicate messages.

The activity checks used three browser sessions against Express and an isolated PostgreSQL engine. They verified individual and bulk reads, per-member views, history pagination, cross-team requests, reconnection, and duplicate assignment and completion retries. The migration was applied twice to the test schema. The configured PostgreSQL instance and live Google and Gemini services were outside this test.

## Page and API inventory

API paths in this table are relative to `/api`.

| Existing page | React page | Flow and API calls |
| --- | --- | --- |
| `index.html` | `/` | Leader and member forms call `POST /auth/login`. The member form first calls `POST /auth/check-member-status` and shows pending or rejected status. Successful login opens the dashboard for the account role. |
| `register-leader.html` | `/register-leader` | `POST /auth/register-leader` creates a team and shows its team code. The success view links back to login. |
| `member-register.html` | `/register-member` | `POST /auth/register-member` submits a request using the team code. The member can sign in after leader approval. |
| `leader-dashboard.html` | `/leader-dashboard` | Overview, pending requests, task management, active and completed work, approved and rejected members, and performance. |
| `member-dashboard.html` | `/member-dashboard` | Overview, new tasks, assigned tasks, in-progress and completed work, and team tasks. Members can view details, claim available subtasks, and start or complete their work. |
| `dashboard.html` | `/dashboard` | The older dashboard URL opens the signed-in user's role dashboard. |
| `about.html`, `features.html`, `pricing.html`, `contact.html`, `privacy.html`, `terms.html` | `/about`, `/features`, `/pricing`, `/contact`, `/privacy`, `/terms` | Informational pages linked from the login footer. Each leads back to Home. The Contact page provides contact information. |

The React server also accepts the original `.html` URLs.

| Dashboard action | Existing API |
| --- | --- |
| List approved members, pending requests, and rejected members | `GET /auth/team/:teamCode/all-members`, `/pending-requests`, and `/rejected-members` |
| Approve, reject, and reconsider a rejection | `POST /auth/approve-member`, `/auth/reject-member`, and `/auth/approve-rejected-member` |
| Remove a member or delete a rejected request | `DELETE /auth/team/:teamCode/member/:memberId` and `DELETE /auth/delete-rejected-member/:userId` |
| List team tasks and open a task | `GET /tasks/team/:teamCode` and `GET /tasks/:taskId`. React filters the team list for the active and completed views. The original leader page also used `GET /tasks/team/:teamCode/status/:status`. |
| Create, update, and delete tasks | `POST /tasks/create` and `PUT` or `DELETE /tasks/:taskId`. Task creation includes one or more subtasks and optional assignments. |
| Edit an existing subtask | `PUT /tasks/subtask/:subtaskId` |
| Review member performance and assigned work | `GET /performance/team/:teamCode` and `GET /tasks/user/:userId/subtasks` |
| Claim a subtask and update progress | `PUT /tasks/subtask/:subtaskId/take` and `PUT /tasks/subtask/:subtaskId/progress` |

The Google screens use `POST /auth/google/challenge`, `POST /auth/google/register`, and `POST /auth/google/login`. The password screens continue to use the original endpoints.

## Implementation notes

- React keeps tab selection, form fields, confirmation dialogs, and server feedback in component state. Dashboards refresh their data periodically and after changes.
- Sign-in retains only the profile fields needed by the UI in browser session storage. It survives a reload in the same tab. The React frontend stores neither passwords nor JWTs. Existing account routes now omit password hashes from their JSON responses.
- Task and subtask edits save separately so the UI reports each outcome. Editing subtask requirements preserves progress. Changing the assignee resets progress, and the editor asks for confirmation when work is in progress or completed.
- Some older scripts reference subtask endpoints the current backend does not implement, including a standalone delete. React uses task and subtask data from the existing supported routes.
- Vite uses the WebAssembly Rollup package because Windows Application Control blocked the native Rollup binary on the development machine.

## Verification

The production build and browser flows were checked against an in-memory API with fixture accounts. The browser exercised the Vite proxy, leader and member registration, pending login, role routing, approvals and rejections, removal, task and subtask edits, member claim/start/complete, performance, logout, and public-page navigation.

Six Express account responses were also checked against a stubbed database to verify that they omit the password field. Live PostgreSQL operations and email delivery were not exercised. The test run did not start Express's schema initialization or use database credentials.

Google sign-in was tested in the built frontend with the actual Express auth routes, a temporary PostgreSQL engine, and a simulated Google popup and successful credential. The checks covered applying the migration twice, keeping an existing password login, blocking a matching email and a reused Google subject, rejecting invalid credentials and mismatched team or role, and member access before and after approval. The real Google popup and Google-issued tokens still need a smoke test with your OAuth client and authorized origins.

AI assignment was tested with the built React frontend and real Express routes backed by a temporary PostgreSQL engine. Checks covered password and Google registration fields, category and member profile updates, manual assignment, explicit confirmation of a suggestion, existing subtask progress, and protection against unauthorized requests and cross-team candidates. Simulated Gemini responses covered successful suggestions, invalid candidates, no match, quota limits, network failure, and missing configuration. Live Gemini access with your project key remains untested.
