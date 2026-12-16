# CyberShield AI — Project Completion Roadmap

Last reviewed: 2026-12-17
Repository: https://github.com/NayemCipherX/cyber-security-project
Project: Artificial Intelligence-Based Cyber Attack Detection and Prevention Using AWS Cloud Security

## Project status

This is an academic research prototype. It must not be described as production-grade security software. The current public Random Forest model has 39 input features and 34 output classes; its recorded holdout metrics are approximately 64.05% accuracy and 63.59% weighted F1. Its current split is not grouped by capture/source file, and sensor-derived features may not perfectly match the training distribution. False positives are possible.

## Confirmed implemented

- [x] Random Forest model trained and hosted on Hugging Face.
- [x] Flask API deployed on Render Free.
- [x] API routes implemented: `/`, `/health`, `/predict`, `/test-predict`, `/simulate`, `/events`, `/stats`, `/alerts`, alert status routes, prevention simulation routes and `/analytics`.
- [x] Model prediction uses the model's named 39-feature DataFrame.
- [x] SQLite `security_events`, `alert_status`, and `prevention_actions` tables; event, status, workflow, statistics and analytics queries.
- [x] Database connections enforce SQLite foreign keys; local maintenance clear removes dependent rows safely.
- [x] Passive Scapy sensor sends flow-window metadata to the prediction API; packet payloads and IP addresses are not uploaded.
- [x] Historical controlled traffic-generation session verified sensor-to-API HTTP 200 responses and BENIGN plus multiple predicted attack labels; this confirms integration behavior, not ground-truth classifier accuracy.
- [x] Dashboard fetches live events, stats, health and analytics; includes clearly labelled demo simulation, synthetic AI test, search/filter, CSV export, local hide/clear view, rolling seven-day chart, class/source breakdowns, alert acknowledgement/resolution/reopen and prevention simulation controls.
- [x] Added automated database/workflow and dashboard HTML/JavaScript regression tests; latest Backend tests run passed on commit 5cfe6641ad0d30ac8f3a611999eecd98cebdbe21.
- [x] Added read-only live API smoke test. It verified API online, model loaded, `/events`, `/stats`, `/alerts`, `/prevention/actions`, `/analytics?days=7`, synthetic model inference with all 39 input features, and safe rejection of malformed prediction input.
- [x] GitHub Pages website, project information pages, methodology, architecture, workflow, documentation and README.
- [x] Website/dashboard dark-blue visual identity and responsive styling work has been added.
- [x] AWS-free local/public demo path exists.

## Remaining work — execute in this order

### Phase 1 — Controlled prevention workflow
- [x] Add a database table for prevention actions/audit history.
- [x] Add request, approve, and rollback endpoints for a **simulated block action only**.
- [x] Require explicit approval before marking a target as blocked.
- [ ] Do not change the host firewall, router, cloud security groups, or any real network control.
- [x] Add request validation, status transitions, timestamps, reason fields and action history. (Actor authentication remains pending.)
- [x] Add dashboard controls and an action history panel.
- [x] Mark dashboard demo tools explicitly as synthetic/sample-only and distinguish their event source.
- [ ] Test invalid input, duplicate transitions, approve, rollback and failure paths. Authentication/unauthorized tests are pending because authentication is not implemented.

### Phase 2 — Alert acknowledgement
- [x] Add an alert status table and API for OPEN, ACKNOWLEDGED and RESOLVED states.
- [x] Allow dashboard users to acknowledge, resolve and reopen alerts with a timestamp and optional note.
- [x] Preserve original security event records; acknowledgement does not delete events.
- [ ] Test refresh and persistence behavior on the deployed service. Authentication is not implemented.

### Phase 3 — Analytics
- [x] Replace weekday aggregation with a rolling seven-day event chart based on event timestamps.
- [x] Chart values are sourced from API events and show zero for days without events.
- [x] Add class distribution and source breakdown using API-backed analytics.
- [ ] Add a dedicated attack-vs-benign trend visualization and verify empty/offline states in browser.
- [x] Clearly label synthetic tests and demo simulations separately from real sensor predictions.
- [ ] Verify empty/offline states in a live browser test.

### Phase 4 — Model evaluation and data quality
- [x] Add reproducible group-by-source-file evaluation script `backend/evaluate_grouped.py`; execute it locally with the user's full dataset and archive the resulting report.
- [x] Evaluation script outputs per-class precision/recall/F1, macro-F1, weighted-F1, confusion matrix and benign false-positive rate; measured report still pending dataset execution.
- [ ] Check malformed CSV handling, class imbalance and feature alignment between training and sensor.
- [ ] Keep model limitations visible; do not claim improved accuracy until measured.
- [ ] Retrain only after evaluation and compare against the current model.

### Phase 5 — Storage and reliability
- [x] Confirmed current Render service is Free and uses ephemeral filesystem; SQLite event records can be lost on redeploy, restart, or idle spin-down. This is not durable storage. [Render Free limitations](https://render.com/docs/free).
- [ ] Keep local SQLite for local demo; choose a durable hosted database only when a suitable free option/account is available.
- [ ] Add safe database backup/export and restore instructions.
- [ ] Add pagination/limits and graceful handling for empty or unavailable API data.

### Phase 6 — Security hardening
- [x] Add lightweight in-process rate limiting to public POST endpoints and retain strict request validation. This is not distributed/production rate limiting.
- [ ] Add authentication/authorization before any user-specific/admin actions are exposed. Public state-changing routes are still not authenticated; public dashboard is accessible, but admin-style actions are not protected for multi-user use.
- [ ] Protect state-changing endpoints; keep CORS restrictive.
- [ ] Ensure public endpoints cannot delete audit records or perform real blocking.
- [ ] Review secrets, logs, error responses and deployment configuration.

### Phase 7 — Documentation and academic package
- [x] Update README and system documentation for alert, prevention and analytics routes; remaining architecture, workflow, methodology and feature-page cross-check is pending.
- [ ] Document API routes, database schema, sensor setup, model evaluation and limitations.
- [ ] Prepare setup guide, test cases/results, screenshots, final report and presentation/demo script.
- [ ] Mark AWS components accurately as planned until actually configured.

### Phase 8 — AWS integration (deferred)
- [ ] Wait until the user has an AWS account and payment method available.
- [ ] Plan least-privilege IAM, S3, RDS, SNS, CloudWatch and deployment architecture.
- [ ] Use budget alerts and avoid paid resources without explicit user approval.
- [ ] Do not claim SNS, AWS storage, EC2 or RDS are implemented before verified deployment.

### Phase 9 — Final integration and release audit
- [x] Automated backend database/workflow tests and dashboard HTML/JavaScript syntax/ID regression checks passed in GitHub Actions.
- [x] Latest backend commit 159597782dfc23d0b78e403fe97bb37870a2accb deployed successfully to Render (deployment dep-dche2e5g1s2s73dcanr0).
- [x] Render logs confirm HTTP 200 for /health, /events, /stats, /alerts, /analytics?days=7 and /prevention/actions when loaded by GitHub Pages.
- [ ] Complete browser interaction tests for alert and prevention POST workflows and repeat a fresh sensor-to-API-to-dashboard run after final release.
- [x] Verify latest GitHub Pages build and Render deployment; Render health check returned HTTP 200.
- [x] Independently verified `model_loaded=true` and successful synthetic model inference through the deployed API. The live smoke check does not create event records.
- [x] Previously exercised the user's WSL sensor-to-API flow: controlled generated traffic produced HTTP 200 prediction responses, including BENIGN and multiple attack labels; dashboard live synchronization was part of the working project flow. Repeat a fresh WSL session only if a new post-release confirmation is required.
- [ ] Test deployed prevention and acknowledgement POST workflows end-to-end, including invalid transitions and refresh persistence. Unit-level database state transitions pass; live smoke tests intentionally remain read-only.
- [ ] Fix regressions, capture final evidence, tag/version the demo and publish final documentation.

## Important constraints

- Keep the existing dark-blue CyberShield visual identity.
- Preserve working dashboard controls and API routes while adding features.
- Do not tell the user to run `git pull`: their WSL project is a local folder, not a Git clone.
- Give beginner-friendly WSL commands when local execution is required.
- AWS setup remains deferred; no paid cloud resources without explicit approval.
- Prevention remains simulation-only until a separately reviewed and explicitly authorized real enforcement design exists.
- Build features first, then perform a complete final test/audit and fix issues.
