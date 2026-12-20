# WizDesk

### Team Management and Collaboration System

WizDesk is a full-stack web application that helps teams manage tasks,
collaborate and track progress in one place.

A team leader can create a team, approve members, create tasks and
subtasks, and assign work. Members can view their work, update progress
and receive notifications. WizDesk also provides AI-assisted member
suggestions using the Gemini API.

---

## Features

### Team and member management

- Create a team and generate a unique team code.
- Allow members to request access using the team code.
- Approve or reject member requests.
- Add team categories, member roles and skills.
- Update member roles and skills after approval.

### Authentication

- Email-and-password registration and login.
- Google sign-in for leaders and members.
- Role-based access to leader and member dashboards.
- Server-side checks for protected team operations.

### Task and subtask management

- Create tasks with multiple subtasks.
- Add descriptions, task types, required skills and deadlines.
- Assign subtasks to approved members or make work available to the team.
- Update and track subtask progress.
- Monitor task completion from the dashboard.

### AI-assisted assignment

- Suggest suitable team members for a subtask using the Gemini API.
- Consider task requirements, member roles, skills and active workload.
- Show a reason for each suggestion.
- Let the leader review and confirm the assignment.
- Keep manual assignment available if the AI service is unavailable.

### Notifications and dashboard updates

- Display a notification bell with an unread count.
- Notify members about new available or assigned work.
- Notify leaders when subtasks and their parent task are completed.
- Show a New Tasks badge for unseen work.
- Update dashboard information through periodic polling without requiring
  a manual page refresh.

### Performance dashboard

- View team task and progress information from the leader dashboard.

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Frontend | React, JavaScript, HTML, CSS |
| Frontend tooling | Vite |
| Backend | Node.js, Express.js |
| Database | PostgreSQL |
| Authentication | Email and password, Google Sign-In |
| AI integration | Gemini API |
| Dashboard updates | Authenticated polling |

---

## How WizDesk Works

1. A leader registers and creates a team.
2. WizDesk generates a unique team code.
3. Members register and request to join using the code.
4. The leader approves members and can set their roles.
5. The leader creates tasks and subtasks.
6. Work is assigned manually or with the help of AI suggestions.
7. Members update their progress.
8. Dashboards periodically fetch updated data and show notifications.

---

## AI-Assisted Task Assignment

When a leader clicks **Suggest with AI**, WizDesk:

1. Collects the relevant subtask requirements.
2. Retrieves eligible members and their roles, skills and active workload.
3. Sends the necessary information to the Gemini API through the backend.
4. Displays suggested members and the reasons for the suggestions.
5. Allows the leader to choose a member and save the assignment.

The AI suggestion does not automatically assign the task. The leader can
always choose a member manually.

---

## Project Structure

```text
WizDesk-main/
├── backend/
│   ├── middleware/       # Session and access checks
│   ├── migrations/       # Database migrations
│   ├── routes/           # Express API routes
│   ├── services/         # Account, planning and Gemini services
│   ├── db.js             # PostgreSQL connection and initialization
│   └── index.js          # Express server
│
├── react-frontend/
│   ├── src/
│   │   ├── Auth.jsx
│   │   ├── GoogleAuth.jsx
│   │   ├── LeaderDashboard.jsx
│   │   ├── MemberDashboard.jsx
│   │   ├── Notifications.jsx
│   │   ├── Dashboard.jsx
│   │   ├── api.js
│   │   └── styles/
│   ├── package.json
│   └── vite.config.js
│
├── frontend/             # Original HTML/CSS/JavaScript frontend
├── package.json
└── README.md
```

---

## Getting Started

### Prerequisites

- Node.js and npm
- PostgreSQL
- A Google OAuth client ID for Google sign-in
- A Gemini API key for AI suggestions

### 1. Clone the repository

```bash
git clone https://github.com/rohansserigar/WizDesk.git
cd WizDesk
```

### 2. Create a PostgreSQL database

Create a PostgreSQL database using pgAdmin or the PostgreSQL command line.

For example:

```sql
CREATE DATABASE "wizdesk-new";
```

### 3. Configure environment variables

Create a `.env` file in the project root:

```env
NODE_ENV=development
PORT=3000

DB_USER=your_postgres_username
DB_HOST=localhost
DB_NAME=wizdesk-new
DB_PASSWORD=your_postgres_password
DB_PORT=5432

JWT_SECRET=your_long_random_secret
GOOGLE_CLIENT_ID=your_google_client_id
GEMINI_API_KEY=your_gemini_api_key
```

Use your own values. Do not commit `.env` or share credentials.

For Google sign-in, configure a Web application OAuth client and add the
frontend origin, such as `http://localhost:5173`, to its authorized
JavaScript origins. If your Google app is in testing mode, add the
accounts you want to test as test users.

For more details, see [the React frontend README](react-frontend/README.md).

### 4. Install backend dependencies and start the server

From the project root:

```bash
npm ci
npm start
```

The backend normally runs at:

```text
http://localhost:3000
```

### 5. Install and start the React frontend

Open a second terminal:

```bash
cd react-frontend
npm ci
npm run dev
```

Open the local URL printed by Vite, usually:

```text
http://localhost:5173
```

During development, Vite forwards `/api` requests to the Express backend.

---

## Screenshots

### Home Page

![WizDesk home page](screenshots/home.png)

### Leader Dashboard

![WizDesk leader dashboard](screenshots/leader-dashboard.png)

### Member Dashboard

![WizDesk member dashboard](screenshots/member-dashboard.png)

### Task Creation and AI Suggestions

![Task creation and AI suggestions](screenshots/ai-task-assignment.png)

### Notifications

![WizDesk notifications](screenshots/notifications.png)

---

## Future Improvements

- Improve automated test coverage.
- Add more detailed workload and task-planning information.
- Improve accessibility and mobile usability.
- Add deployment monitoring and error reporting.

---

## Author

**Rohan S Serigar**

GitHub: [rohansserigar](https://github.com/rohansserigar)
