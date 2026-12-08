# Team Down South Adaptive AI Firewall

An academic prototype combining Isolation Forest anomaly detection with human review and temporary, reversible **simulated** firewall rules. Traffic is synthetic; no real network packets are captured or blocked.

## Run the dashboard

**On the presentation Mac:** double-click **Launch AI Firewall.command** in Finder.
It opens the dashboard in your default browser, reuses an existing demo when
available, and otherwise starts the local server with saved history. Keep the launcher’s
Terminal window open; Control+C stops a server started by that launcher. The
existing `AiDemo/.venv` environment is required. After cloning onto another Mac,
complete the setup below once before using the launcher. This is a launcher,
not a standalone application with bundled dependencies.

Use Python 3.9–3.12 with the pinned dependencies.

```bash
cd AiDemo
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python dashboard.py --port 8766
```

Open **http://127.0.0.1:8766** and keep Terminal running. Press Control+C to stop. Accounts, alerts, and decisions are saved in `AiDemo/dashboard-data/` by default. Use `--data-dir` to select a different installation directory. If the port is already occupied, open the existing server or select another port and matching URL.

On Windows, create the environment with `py -m venv .venv` and use `.venv\Scripts\python.exe` in place of `.venv/bin/python`.

## Demonstrate the review workflow

1. Create the first local administrator (first launch) or sign in, then select a 15-second duration.
2. Inspect an alert, score bar, and destination scope.
3. Expand **Traffic context** to compare measurements with benign training data.
4. Approve a simulated rule, then demonstrate Undo or automatic expiry.
5. Reject another alert and inspect Decision history.

The interface displays five alerts per page, Central Time alert/history timestamps, and action confirmations. **About these measurements** provides optional definitions without crowding the alert rows.

## AI and evidence

The model analyzes six features per source over five-minute windows: flows, bytes, packets, mean flow duration, unique destinations, and unique destination ports. Isolation Forest uses 200 trees trained on 120 benign windows; 40 validation windows select a cutoff and 40 separate test windows evaluate it.

Higher application scores mean more unusual patterns. The percentage above cutoff is a relative numerical margin, **not attack probability or severity**. Traffic context ranks departures from training ranges; it is not exact feature attribution.

The retained synthetic evaluation detects 16 suspicious windows with no false alerts among 24 benign windows. These small, constructed scenarios do not establish real-world accuracy.

## Terminal simulation and tests

From `AiDemo`:

```bash
.venv/bin/python demo_ml.py
.venv/bin/python -m unittest -v
```

The existing suite contains 22 tests covering the model pipeline, core rule workflow, and local HTTP interface. All 22 passed during the December 7, 2026 account and history update.

## Repository contents

- `AiDemo/`: current runnable prototype, dashboard, tests, walkthrough, and verification records.
- `AI_Firewall_Demo 2/`: retained earlier source snapshot; use `AiDemo/` for current work.
- `documentation/output/`: technical reports in Word/PDF and the presentation guide. The latest report is `Team_Down_South_Adaptive_Firewalls_Revised_20_Content_Pages`: 20 pages before references, 22 total, with clickable contents.
- `documentation/work/figures/`: architecture, dataset, evaluation, score, lifecycle, and timeline figures.
- `documentation/work/`: report content and authoring scripts. Some scripts reflect the original Mac authoring environment; running the application does not require them.
- `documentation/sources/`: retained assignment presentation, October demonstration submission, and teammate technical paper.

Reports describe their dated project snapshots. The December dashboard includes subsequent pagination, score bars, action feedback, training comparisons, and measurement definitions.

## Scope and limitations

This is a local lab demo, not a deployed firewall. Rules are SQLite records. Local accounts protect alert access and bind decisions to the signed-in user. The audit store is still locally mutable. Expiry reconciliation requires the server to run; reopening reconciles persisted state. Live capture, real enforcement, continuous retraining, and drift monitoring are not implemented. Load only trusted model artifacts.

Virtual environments, generated model/database state, OS metadata, duplicate ZIP distributions, and document QA renders are excluded. Source snapshots, final deliverables, figures, and report-authoring materials are retained.

## Team

Jaydon Linsey, Arianna Bell, Peyton Bethune, Chiemela Uzoigwe, and Majesty Milligan.

## Local accounts and saved alert history

On first launch, select a username (3–40 letters, numbers, dots, underscores, or hyphens) and a unique password of at least 12 characters. The first account is an Administrator. This setup is local to each installation; there are no shared GitHub credentials or default passwords.

Administrators can expand **Manage accounts** to create more Administrators or Reviewers. Reviewers can inspect all retained alerts and approve/reject/undo simulated rules; only Administrators can view and create accounts. Usernames are recorded by the server, so the browser cannot select a different reviewer identity.

Passwords are stored as salted PBKDF2-SHA256 hashes (600,000 iterations), with an owner-only account file. Sessions use HttpOnly, SameSite=Strict cookies and expire after eight hours or sign-out. Five failed logins pause further attempts for one minute. Host, origin, and request-token checks remain enabled. The application binds only to loopback HTTP; these controls are for a local prototype, not an internet-facing deployment. Accounts are shared across browsers using the same installation directory; accounts from separate downloaded copies are independent.

**Current** shows undecided alerts and active rules. **Past** shows rejected alerts and rules that were reversed or expired. **All alerts** shows both, with source/destination/port/ID search and status filters. Pages contain five matches, newest traffic windows first. The alert archive is separate from the latest 100 audit events. The replay uses the same synthetic dataset on startup and avoids duplicate alerts; it is not collecting new live traffic.

The ignored `AiDemo/dashboard-data/` folder holds accounts, model/data artifacts, alerts, rules, and audit history. Keep it to retain history. Do not upload or share it. The repository includes no user accounts or session cookies. This release does not migrate older temporary sessions, which were not retained by the earlier launcher. Use a password manager; a self-service password reset is not included in this version.

## Experimental live collector branch

This feature branch adds an installable macOS/Linux collector under `collector/`.
See [collector setup](collector/README.md) and [development progress](docs/LIVE_COLLECTION_PROGRESS.md).
The collector produces real metadata CSVs; automatic dashboard ingestion and
real-data calibration are still pending. The presentation dashboard remains
unchanged, and this work is not merged into `main`.
