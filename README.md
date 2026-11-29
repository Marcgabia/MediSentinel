# MediSentinel

**A Centralized Audit Trail Management System for Integrated Pharmacy Operations**

MediSentinel preserves and verifies significant activity from the pharmacy systems it is connected to (POS, Inventory and Kiosk), together with its own governance events. It stores them in a tamper-evident, append-only trail and makes them searchable. It also shows who did what in each connected system, detects suspicious patterns and produces reports.

MediSentinel **does not perform** POS, inventory, kiosk or other business operations. It only audits them.

Built with Node.js, Express, the XianFire framework (`.xian` Handlebars views), Sequelize, MySQL 8, Tailwind CSS, Chart.js and Jest.

---

## Quick start

Requirements: Node.js 18 or later, and MySQL 8 running locally or reachable over the network.

```bash
npm install
npm run setup      # creates .env with random keys (never overwrites existing values)
                   # → edit DB_* in .env if MySQL is not root@localhost without a password
npm run migrate    # creates the database and tables, installs triggers and seeds reference data
npm start          # http://localhost:3000
```

Sign in with `ADMIN_INITIAL_USERNAME` / `ADMIN_INITIAL_PASSWORD` from `.env`, then change the password under **Settings → My password**.

> MediSentinel refuses to start if `AUDIT_SIGNING_KEY` is missing. **Back this key up**: losing it makes existing records unverifiable.

### Accounts and appearance

- **Create account**: people without an account can sign up from the sign-in page (`/register`). New accounts get the **Read-Only Viewer** role and stay inactive until an administrator approves them under **User Management** (filter *Pending approval*, then **Approve**). Administrators receive an *Account Awaiting Approval* notification. Turn sign-up off with the setting *Allow "Create account" on the sign-in page* (Settings → System → Security).
- **Dark mode**: use the moon/sun button in the top bar, the theme picker in the user menu, or **Settings → Appearance** (Light, Dark or System). The choice is saved per browser. The dark theme uses soft, low-glare colours for long sessions; printouts are always light.
- After changing any `.xian` view or `src/styles/input.css`, run `npm run build:css`.

### What you will see on first start

The database contains only reference data: roles, event types, alert rules and settings. No statistics or events are invented, so dashboards only show MediSentinel's own events (sign-ins, settings changes, report exports) until you load the sample data.

### Systems to audit

```bash
npm run systems:register
```

Registers **PharmaCore POS**, **Pharmacy Inventory Management System** and **Pharmacy Kiosk** as *pending*. Nothing is connected yet; a system becomes *active* by itself when its first audit event arrives. Kiosk audit event types still have to be defined before the kiosk can send events.

### Sample data

```bash
npm run seed:demo
```

Adds two test systems, **Demo POS** and **Demo Inventory**, with 14 days of activity, reviewed alerts and three staff accounts (password `Demo@12345`):

| Account | Role |
|---|---|
| `rhea.auditor@medisentinel.local` | Auditor |
| `marco.investigator@medisentinel.local` | Alert Reviewer |
| `liza.viewer@medisentinel.local` | Read-Only Viewer |

Existing accounts are not changed.

---

## Scripts

| Command | Purpose |
|---|---|
| `npm start` / `npm run dev` | Run the server (`dev` uses nodemon) |
| `npm run setup` | Generate `.env` with secure keys |
| `npm run migrate` | Apply pending migrations and seed reference data (safe to repeat) |
| `npm run systems:register` | Register the systems to audit (PharmaCore POS, Pharmacy Inventory, Pharmacy Kiosk) as *pending*; safe to repeat |
| `npm run seed:demo` | Add the sample dataset (once). Adds separate Demo POS / Demo Inventory test systems |
| `npm run build:css` / `watch:css` | Rebuild Tailwind CSS (`public/css/app.css`) |
| `npm test` / `npm run test:unit` | Jest suites (integration tests use `medisentinel_test`) |
| `npm run route:list` | XianFire: list all routes |
| `npm run create:model` / `create:controller` | XianFire generators |

## Modules

| Sidebar | What it does |
|---|---|
| Dashboard | Live counts (events, today, systems active in the last 24 hours, active users, failures, open alerts, access denied today, last event received from a connected system) and eight charts. The **Pharmacy operations** tab shows POS event, completed and voided transaction, configuration, customer, administrative, failed-event and high/critical-severity figures, with six charts filterable by system, branch, user, action and date |
| Audit Trail | Search and filter across all sources (including branch and *hide routine access*); record detail with the before/after diff, traceability (branch, reason, authorization, references), integrity verification, correlated events; CSV export. Tabs: **Transaction timeline**, **Voided transactions**, **Configuration changes** (before/after per setting) and **Cross-system** activity with verified identity mappings |
| User Activity | One card per connected system (users and events in the last 24 hours, failed logins and denied actions in 7 days, whether it is still reporting), a per-system user list, and patterns that need attention (failed logins, access denied, role changes, repeated sensitive actions). Each user profile shows the identity as reported by that system, roles over time, the activity trail, sign-ins and alerts |
| Suspicious Activities | Rule-based alerts: acknowledge, assign, notes, resolve or dismiss, full history; configurable rules |
| Audit Reports | 10 reports with filters, print layout and CSV export (generation and exports are audited). The **Audit Integrity Verification** report checks the whole trail live: signatures, hash chain, duplicate event IDs and append-only triggers |
| Notifications | Critical alerts, suspicious activity, integrity failures, assignments |
| User Management | Internal accounts and role permissions (separate from external system users) |
| Settings | System settings, audit event types, key status, password change |

## Project layout

```
config/        database connection (env-driven)
controllers/   request handlers
middleware/    auth, permissions, CSRF/security headers, sessions, errors
migrations/    versioned schema changes
models/        Sequelize models + associations
routes/        index (composition), auditRoutes (dashboard)
services/      business logic (ingestion, integrity, alerts, user activity, reports, …)
utils/         pure helpers (validator, normalizer, integrity, rule engine, diff, csv, …)
views/         .xian templates
public/        css, js, favicon
scripts/       setup, sample data
__tests__/     unit + integration tests
```
