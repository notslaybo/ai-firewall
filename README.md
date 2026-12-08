# Team Down South Adaptive AI Firewall

An academic prototype combining Isolation Forest anomaly detection with human review and temporary, reversible **simulated** firewall rules. Traffic is synthetic; no real network packets are captured or blocked.

## Run the dashboard

**On the presentation Mac:** double-click **Launch AI Firewall.command** in Finder.
It opens the dashboard in your default browser, reuses an existing demo when
available, and otherwise starts a fresh temporary session. Keep the launcher’s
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

Open **http://127.0.0.1:8766** and keep Terminal running. Press Control+C to stop. Restart without `--data-dir` for a fresh temporary session. If the port is already occupied, open the existing server or select another port and matching URL.

On Windows, create the environment with `py -m venv .venv` and use `.venv\Scripts\python.exe` in place of `.venv/bin/python`.

## Demonstrate the review workflow

1. Enter a reviewer name and select a 15-second duration.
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

The existing suite contains 18 tests covering the model pipeline, core rule workflow, and local HTTP interface. All 18 passed during the December 7, 2026 dashboard work.

## Repository contents

- `AiDemo/`: current runnable prototype, dashboard, tests, walkthrough, and verification records.
- `AI_Firewall_Demo 2/`: retained earlier source snapshot; use `AiDemo/` for current work.
- `documentation/output/`: technical reports in Word/PDF and the presentation guide. The latest report is `Team_Down_South_Adaptive_Firewalls_Revised_20_Content_Pages`: 20 pages before references, 22 total, with clickable contents.
- `documentation/work/figures/`: architecture, dataset, evaluation, score, lifecycle, and timeline figures.
- `documentation/work/`: report content and authoring scripts. Some scripts reflect the original Mac authoring environment; running the application does not require them.
- `documentation/sources/`: retained assignment presentation, October demonstration submission, and teammate technical paper.

Reports describe their dated project snapshots. The December dashboard includes subsequent pagination, score bars, action feedback, training comparisons, and measurement definitions.

## Scope and limitations

This is a local lab demo, not a deployed firewall. Rules are SQLite records. Reviewer names are audit labels rather than authenticated identities, and the audit store is locally mutable. Expiry reconciliation requires the server to run; reopening reconciles persisted state. Live capture, real enforcement, continuous retraining, and drift monitoring are not implemented. Load only trusted model artifacts.

Virtual environments, generated model/database state, OS metadata, duplicate ZIP distributions, and document QA renders are excluded. Source snapshots, final deliverables, figures, and report-authoring materials are retained.

## Team

Jaydon Linsey, Arianna Bell, Peyton Bethune, Chiemela Uzoigwe, and Majesty Milligan.
