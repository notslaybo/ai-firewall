TEAM DOWN SOUTH - AI FIREWALL DEMO

This submission contains the runnable Python source for an Isolation Forest
network-anomaly demonstration. Traffic is synthetic; blocking is simulated.

SETUP (Python 3.9-3.12 recommended for these pinned dependencies)
Extract the ZIP, open a terminal in the extracted folder, then run:

macOS / Linux:
  python3 -m venv .venv
  .venv/bin/python -m pip install -r requirements.txt
  .venv/bin/python demo_ml.py

Windows:
  py -m venv .venv
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  .venv\Scripts\python.exe demo_ml.py

The demo generates its own sample data, trains on 120 benign windows,
calibrates on 40 validation windows, and evaluates 40 held-out windows.
It reports model and threshold results, then creates review alerts in memory.
No API key, saved model, or external dataset is required. Internet access is
needed to install dependencies. Demo files are temporary.

FILES
  demo_ml.py        Main AI demonstration - run this first
  ml.py             Isolation Forest training, scoring and evaluation
  firewall.py       Traffic features and simulated review/rule workflow
  make_ml_sample.py Synthetic training/validation/test data generator
  demo.py           Separate simulated approval, undo and expiry demo
  make_sample.py    Sample generator for the original threshold demo
  test_ml.py        Model and data-separation tests
  test_firewall.py  Traffic and simulated rule-lifecycle tests
  requirements.txt Pinned Python dependencies

TESTS
  macOS/Linux: .venv/bin/python -m unittest -v
  Windows:     .venv\Scripts\python.exe -m unittest -v

LIMITATIONS
This is a lab prototype, not a deployed firewall. Synthetic results do not
establish real-world detection accuracy. Reviewer names are audit labels,
not authenticated identities. The model demo creates only simulated rules and scripts reviewer decisions.
Only load joblib model files you trained locally and trust.

LOCAL DASHBOARD
  .venv/bin/python dashboard.py
  Open http://127.0.0.1:8765 in your browser.

Enter your reviewer name, choose a duration and destination scope, then
click Approve or Reject. Approved rules appear with a countdown and Undo.
Use 15 seconds to demonstrate expiry quickly. The server reconciles expiry
every second, even when the browser is closed. Keep Terminal running.
Press Ctrl+C to stop. Restart retains accounts and history.

The dashboard trains its own model from synthetic data at startup and uses
the existing Python rule backend. Decisions are actual user clicks; packet
blocking remains simulated. Decisions use the authenticated local account.
Default session data is saved in dashboard-data/. To retain rules and audit history use:
  .venv/bin/python dashboard.py --data-dir dashboard-data
The server must be running for expiry cleanup; reopening reconciles it.

DASHBOARD FILES
  dashboard.py       Local loopback HTTP server and model setup
  dashboard.html     Review interface
  dashboard.css      Responsive navy and teal styling
  dashboard.js       Review controls, countdown and audit refresh
  test_dashboard.py  HTTP workflow and request validation tests

DETECTION EVIDENCE DISPLAY
Alerts show Review needed and the percentage above the alert cutoff.
Percentage = (anomaly score - cutoff) / cutoff * 100, for positive cutoffs.
This is a relative model-score margin, not attack probability or severity.
Raw scores remain visible below for technical reference.

LOCAL ACCOUNTS AND HISTORY (7 December 2026)
The dashboard now requires first-run Administrator setup and subsequent sign-in.
Administrators can create Administrator or Reviewer accounts in Manage accounts.
Reviewers can review alerts and make decisions but cannot manage accounts.
Passwords are hashed; decisions use the signed-in username. No default login.
Accounts and alert history persist in dashboard-data/ (excluded from GitHub).
Use Current / Past / All alerts with search and status filters to browse history.
Expiry timestamps now use Central Time too. See the root README.md for current
account, persistence, and test details; older report snapshots predate this update.
