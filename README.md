# BANKGUARD authentication module

## Requirements

- Python 3.10 or newer
- MySQL 8 or newer, with the MySQL command-line client available

## Setup on Windows PowerShell

Run these commands from the project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` with your MySQL credentials. Replace `SECRET_KEY` with a freshly generated value:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Create the database and application tables (your MySQL account must be allowed to create databases):

```powershell
mysql -u root -p -e "source database/bankguard_db.sql"
```

The schema includes customer-owned simulated `bank_accounts`, transaction
records, fraud alerts, and notifications used by the dashboard. The existing
transaction-linked `accounts` table is retained. The setup inserts no sample
financial data. Re-running the script is safe for these `CREATE TABLE IF NOT
EXISTS` statements.

For an existing database created from an earlier schema, back up the database
and apply these one-time migrations in order using MySQL's `source` command:

```sql
source database/migrations/20261205_transaction_management.sql;
source database/migrations/20261206_transaction_authorization.sql;
source database/migrations/20261207_intelligent_fraud_detection.sql;
source database/migrations/20261208_fraud_alert_notifications.sql;
source database/migrations/20261209_security_centre.sql;
source database/migrations/20261210_administrator_management.sql;
```

The migrations preserve existing transaction records, backfill their customer
ownership, add the simulated-account transaction fields and authorization
tables, and flag historical transactions without authorization evidence for
review. Such missing evidence is marked pending verification, not fraud. Do
not rerun the one-time migrations after they succeed.
The fraud migration establishes opening-balance reconciliation baselines from
current account balances and preserves existing alerts while adding detection
categories, risk scores, deduplication keys, and audit/failure logs. The
Security Centre migration creates the customer protective-action workflow and
general audit log used for customer requests and administrator decisions.
The administrator migration adds case investigation outcomes and links
protective-action decision notifications to their originating requests.

Create a dedicated application user and grant access (replace the username and password):

```sql
CREATE USER IF NOT EXISTS 'bankguard_app'@'127.0.0.1'
  IDENTIFIED BY 'replace-with-a-strong-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON bankguard_db.*
  TO 'bankguard_app'@'127.0.0.1';
FLUSH PRIVILEGES;
```

Set `DB_USER=bankguard_app` and `DB_PASSWORD` to the password you chose in `.env`.
Do not use the example placeholder as a real password.

Run the app locally:

```powershell
flask --app app run --debug
```

Open `http://127.0.0.1:5000`. Registration creates customer accounts only; administrator accounts must be provisioned by a separate protected process.
Provisioned administrators sign in at `/admin/login`; customer credentials
cannot open administrator pages. Administrators can review customers, fraud
cases, protective requests, system events and reports from `/admin`.
After signing in, `/dashboard` shows data stored for that customer. Customers
can add and manage simulated account records under `/accounts`; balances and
monitoring controls are prototype-only preferences. The `/security` page shows
the customer's account security status, incidents, and own protective action
history, and accepts protection, review, unauthorized-transaction, and
investigation requests. Requests require administrator review. An approved
temporary-protection action pauses new simulated transactions on that
BANKGUARD account until an administrator marks it completed. This affects
BANKGUARD simulation records only; no live bank integration is configured, so
BANKGUARD cannot freeze, reverse, or block activity at any real bank. Contact
your bank directly through verified channels about actual account activity.
Customers can record deposits, withdrawals, transfers between their own
simulated accounts, and disclosed fees under `/transactions`. These activities
update only BANKGUARD's simulated balances and never initiate real payments.
The `/transaction-authorization` page compares saved simulated authorization
records with each transaction and provides a customer report flow. Authorization
records are created with a newly recorded transaction; customers cannot create
or edit evidence for completed transactions. No actual bank authorization is
verified because no authorized bank integration is configured.
Administrators can review reports and verification exceptions at
`/admin/transaction-authorizations`.
The configurable rule engine screens recorded transactions, authorization
evidence, disclosed fees, approved adjustments, repeated deductions and
account balance changes. Customers can review their own results at
`/fraud-alerts`; administrators can run a scan and record investigation
decisions at `/admin/fraud-alerts`. Protective action requests are reviewed
from `/admin/protective-actions`, also linked from the administrator dashboard.
Risk alerts are review signals, not confirmed fraud findings. Adjust thresholds
with the `FRAUD_*` settings in `.env`; BANKGUARD has no live-bank access.

Test the database connection in the browser at `http://127.0.0.1:5000/db-test`, or run:

```powershell
python -c "from app import app; from database import open_database_connection, close_database_resources; c=None; p=None; app.app_context().push(); c=open_database_connection(); p=c.cursor(); p.execute('SELECT DATABASE()'); print(p.fetchone()[0]); close_database_resources(p,c)"
```

In VS Code, use **Terminal → Run Task → Run BANKGUARD in browser** to start the Flask app and open it automatically. Do not use Live Server's **Go Live** for this project: it only serves static files and does not run Flask routes or templates.

## Project structure

Application source is organised by responsibility:

- `models/` - database entities and data access
- `routes/` - Flask blueprints and HTTP endpoints
- `services/` - fraud monitoring and notification services
- `database/` - schema and optional sample data
- `templates/auth/`, `templates/customer/`, `templates/admin/`, and `templates/errors/` - page templates
- `static/` - CSS, JavaScript, images, and icons
- `tests/` - focused application tests
- `logs/` - runtime log output

## Security and deployment

- Registration and login POSTs require Flask-WTF CSRF tokens.
- Login is limited to five attempts per minute per client IP. The default in-memory limiter is for local development; configure `RATELIMIT_STORAGE_URI` to a shared Redis store for multi-worker deployments.
- Set `SESSION_COOKIE_SECURE=true` behind HTTPS in production, use a unique secret key, disable debug mode, and provide a least-privilege MySQL account.
- Password recovery is a placeholder; a production recovery process should use expiring, single-use tokens and verified contact channels.
- Run the focused route tests with `python -m unittest discover -s tests -v`.
