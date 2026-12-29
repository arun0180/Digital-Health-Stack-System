# Digital Health Stack — Digital Healthcare Management Platform

An enterprise-grade, privacy-first healthcare management platform with universal health identifier (UHID) patient records, consent management, verified blood bank directory and donor registry, lab diagnostics, and prescription workflows.

---

## 🚀 Quick Start on Local Windows

This project is fully pre-configured to run locally on Windows using a standalone, persistent SQLite database. It requires **no hosted database**, **no cloud subscription**, and **no external API keys** for core functionality.

### Method 1: One-Click Windows Setup (Recommended)

1. **Extract or clone** the project to your computer (e.g. `C:\Users\YourName\digital-health-stack`).
2. Double-click **`setup.bat`**:
   - Checks for Node.js (v18+).
   - Installs npm packages.
   - Generates a local `.env` with a unique, cryptographically secure 64-character `SESSION_SECRET`.
   - Generates the Prisma client.
   - Initializes the SQLite database file at `data\healthstack.db` with all tables, indexes, and baseline medical accounts.
3. Double-click **`start.bat`**:
   - Launches the local full-stack server on `http://localhost:3000`.
   - Automatically opens your web browser to the application.

---

### Method 2: Manual Command-Line Setup (Windows / macOS / Linux)

Open PowerShell, Command Prompt, or Terminal in the project root folder:

```bash
# 1. Install dependencies
npm install

# 2. Run automated setup (generates .env, Prisma client, and SQLite DB)
npm run setup

# 3. Start the application
npm start
```

Visit **`http://localhost:3000`** in your browser.

---

## 🗄️ Database Architecture & File Locations

- **Database Engine**: SQLite managed via Prisma ORM.
- **Database File**: `data/healthstack.db` (auto-created relative to project root).
- **Uploads Directory**: `data/uploads/` (stores uploaded laboratory reports and medical attachments).
- **Database Backups**: `backups/` (created via `npm run db:backup`).
- **Persistence**: Every newly registered patient, doctor, hospital, diagnostic centre, pharmacy, blood bank, blood request, and donor is permanently written to `data/healthstack.db`. Closing the browser, restarting the terminal, or rebooting your computer **preserves all records**.

### Useful Database Scripts

| Command | Action |
|---|---|
| `npm run setup` | Performs first-time setup, creates `.env` with secure secret, builds schema, and seeds baseline data safely without erasing existing data. |
| `npm run test:db` | Runs automated verification of SQLite connection, tables, queries, and transactions. |
| `npm run db:backup` | Creates a timestamped backup copy of `data/healthstack.db` in `backups/`. |
| `npm run db:restore` | Restores the latest backup from `backups/` back into active database. |
| `npm run db:push` | Synchronizes any schema updates with SQLite safely. |

---

## 🔑 Environment Variables Configuration

| Environment Variable | Default Value | Description | Required? |
|---|---|---|---|
| **`DATABASE_URL`** | `file:../data/healthstack.db` | Local SQLite database path managed through Prisma ORM. | **Optional** (Safe default provided automatically). |
| **`SESSION_SECRET`** | Secure 64-char hex key | Session secret generated automatically during setup using `crypto.randomBytes(32)`. | **Auto-Generated**. |
| **`PORT`** | `3000` | Local port for the full-stack server. | **Optional** (Defaults to 3000). |
| **`NODE_ENV`** | `development` | Application runtime environment mode. | **Optional**. |

---

## 🏥 Built-in Demonstration Portals

The database comes pre-seeded with baseline verified entities for testing across all healthcare roles:

- **Patient Portal**: Login using registered UHID, email, or register a new patient dynamically.
- **Doctor Portal**: Access consultation queue, request patient consent, issue digital prescriptions.
- **Diagnostic Center (Lab)**: Upload lab reports, execute OCR parsing, flag critical values.
- **Pharmacy Portal**: Dispense electronic prescriptions, log dispensing verification.
- **Blood Bank Portal & Transfusion Desk**:
  - Manage real-time inventory across blood groups and components (PRBC, FFP, Platelets, Cryo).
  - Review donor registry and verify donor eligibility.
  - Process blood requests (submitted for self or another patient), transactionally reserve blood units, and track status through fulfillment.
  - Register new blood bank facilities dynamically.
- **Audit & Governance**: Real-time immutable access logs tracking every clinical data access event.
