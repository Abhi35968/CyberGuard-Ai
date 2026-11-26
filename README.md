# CyberGuard AI

CyberGuard AI helps engineering teams decide which vulnerable npm and PyPI dependencies to investigate first. An advisory severity rating alone gives little visibility into affected applications, declared dependency paths, or the evidence for a candidate upgrade. The dashboard connects those records, ranks findings with the deterministic `cg-risk-1.0` policy, and prepares an evidence-backed investigation for human review.

## Architecture

```mermaid
flowchart LR
    UI["React and TypeScript"] -->|Same-origin /api via Vite| API["FastAPI and Pydantic"]
    API --> Inventory["CycloneDX inventory and NetworkX graph"]
    API --> Intel["OSV detection and KEV, EPSS, NVD enrichment"]
    API --> Risk["Deterministic organizational risk"]
    API --> Investigation["LangGraph investigation and human review"]
    API --> Monitoring["Monitoring settings, runs, and alerts"]
    API --> Comparison["Replacement SBOM comparison"]
    Inventory --> DB[("PostgreSQL 17 via SQLAlchemy and Alembic")]
    Intel --> DB
    Risk --> DB
    Investigation --> DB
    Monitoring --> DB
    Comparison --> DB
    Comparison --> Intel
    Worker["Monitoring worker"] --> DB
    Worker --> Intel
    Investigation -.->|Optional synthesis| LLM["OpenAI or Anthropic"]
    Offline["Offline scikit-learn evaluation"] -.->|Bundled evaluation report| API
```

The backend runs on Python 3.12 with uv. Docker Compose runs the local PostgreSQL service. The browser uses the Vite proxy; both servers default to loopback. The [security notes](docs/SECURITY.md) describe the local trust boundary.

## Backend

Install Git, uv, Docker Desktop in Linux container mode, and Node.js 24 with npm. Start Docker Desktop and run from the project root in PowerShell. After copying the example, set `POSTGRES_PASSWORD` in the root `.env`. Use the same port in Compose and the backend.

```powershell
uv python install 3.12
uv sync --project backend --locked
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

After setting the password:

```powershell
docker compose up -d --wait postgres
uv run --project backend --locked alembic -c backend/alembic.ini upgrade head
uv run --project backend --locked uvicorn app.main:app --app-dir backend --host 127.0.0.1
```

`GET http://127.0.0.1:8000/health` checks API liveness. `GET http://127.0.0.1:8000/health/db` executes a PostgreSQL query and returns HTTP 503 if the database is unavailable.

## PostgreSQL and migrations

The Compose database port is bound to loopback so a host-run backend can reach it. The named volume persists across restarts. Settings load the root `.env` and process environment variables take precedence.

```powershell
uv run --project backend --locked alembic -c backend/alembic.ini current
uv run --project backend --locked alembic -c backend/alembic.ini check
```

The revision chain starts at `0001_baseline`. Revision `0002_inventory` creates the inventory tables. Revision `0003_vulnerability_intelligence` adds analysis results, findings, advisory identities, and evidence. Revision `0004_risk_prioritization` adds assessment history, factor contributions, and dependency impact snapshots. Revision `0005_agentic_investigation` adds investigation attempts, reports, per-node progress, and review records. Revision `0006_package_identity` adds nullable `components.original_name` for the SBOM spelling. Revision `0007_continuous_monitoring` adds monitoring settings, runs, observations, and alerts. Revision `0008_sbom_comparison` adds comparison attempts and paginated report items. Run `upgrade head` before starting the API or worker. You can compile the PostgreSQL migration SQL without a database:

```powershell
uv run --project backend --locked alembic -c backend/alembic.ini upgrade head --sql
```

## Environment variables

| Scope | Variables |
| --- | --- |
| Backend and Compose | `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT` |
| Backend | `APP_NAME`, `SBOM_MAX_UPLOAD_BYTES`, optional `NVD_API_KEY` |
| Hosted synthesis | `INVESTIGATION_LLM_PROVIDER`, `INVESTIGATION_LLM_MODEL`, `INVESTIGATION_LLM_API_KEY` |
| Frontend development server | Optional `BACKEND_URL` for the Vite proxy |
| Test terminals | `TEST_POSTGRES`, `CG_BROWSER_CHANNEL`, `CG_RELEASE_E2E` |

## Tests

```powershell
Set-Location backend
uv run --locked --group ml pytest -ra
```

To include PostgreSQL integration tests, start the database and apply the migration using the commands above. Check that `/health/db` returns HTTP 200, then run these commands from `backend/`. The integration tests use isolated schemas, migrate from scratch, and exercise the APIs with mocked upstream responses.

```powershell
$env:TEST_POSTGRES = '1'
uv run --locked --group ml pytest -ra
Remove-Item Env:TEST_POSTGRES
```

## Frontend

From the project root in a separate terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open the local URL printed by Vite. Vite proxies `/api` to `http://127.0.0.1:8000`. Set `BACKEND_URL` in the frontend terminal if FastAPI is listening on a different URL. Run `npm run build` to type-check and build the application.

Run the mocked browser tests from `frontend/` with Playwright:

```powershell
npx playwright install chromium
npm test
```

On a machine with Chrome installed, set `$env:CG_BROWSER_CHANNEL = 'chrome'` before `npm test` to use that browser.

The opt-in live release tests require FastAPI, migrated PostgreSQL, and access to the public vulnerability feeds. Use a disposable database because the tests create applications and store a review. Start FastAPI with `INVESTIGATION_LLM_PROVIDER=disabled`, then run from `frontend/`:

```powershell
$env:CG_RELEASE_E2E = '1'
npm test
Remove-Item Env:CG_RELEASE_E2E
```

To verify only the mixed npm/PyPI workflow against live feeds, run `npm test -- --grep "mixed npm and PyPI"` with the same environment. The normal backend and browser suites use mocked feeds.

## Import an SBOM

Register an application and upload one of the JSON files in `fixtures/sboms/`. The API and interactive request schemas are available at `http://127.0.0.1:8000/docs`.

- Applications use `POST /api/v1/applications`, `GET /api/v1/applications`, and `GET /api/v1/applications/{application_id}`.
- Import with `POST /api/v1/scans/upload/{application_id}` as multipart form data under `file`. Success returns HTTP 201 and a completed scan. Rejected imports leave no scan or inventory rows.
- Retrieve a scan at `GET /api/v1/scans/{scan_id}` and append `/summary`, `/components`, or `/dependencies` for the corresponding views. Components and dependencies support `offset` and `limit`.

Uploads are limited to 5 MiB by default and accept UTF-8 CycloneDX 1.5 or 1.6 JSON. Imports support up to 5,000 inventory components and 20,000 declared dependency edges. The parser preserves explicit component `dependsOn` edges, recognizes exact npm and PyPI versions from PURL and component fields, and flags missing versions and ambiguous coverage. The metadata root is represented as a graph node and excluded from the inventory component count. Components with distinct BOM references represent distinct occurrences, even if they share a PURL. Direct and transitive counts describe paths from the declared root. If the root or its dependency declaration is absent, both counts are unknown. Service edges and CycloneDX `provides` relationships are outside component dependency extraction.

## Analyze an inventory

Open a saved scan from the application’s **Saved scans** selector or upload a new inventory. Select **Analyze vulnerabilities**. The API accepts the run with HTTP 202 and the frontend polls its status.

- `GET /api/v1/applications/{application_id}/scans` lists saved scans. Use `offset` and `limit` to paginate.
- `POST /api/v1/scans/{scan_id}/analyze` starts analysis. `GET /api/v1/scans/{scan_id}/vulnerability-summary` reports status, current-run detection and coverage, and source failures.
- `GET /api/v1/scans/{scan_id}/findings` lists findings with `offset` and `limit`. `GET /api/v1/findings/{finding_id}` returns the affected version, source-listed fixes, and evidence. `GET /api/v1/vulnerabilities/{vulnerability_id}` accepts an OSV advisory ID and returns the normalized advisory and explicit aliases.

OSV receives public npm or PyPI package coordinates and exact versions. npm uses SemVer and keeps registry spelling and scopes. PyPI distribution names are lowercased and collapse runs of periods, underscores, and hyphens to a single hyphen. PyPI uses PEP 440 ordering for OSV `ECOSYSTEM` ranges and equality for explicitly listed versions. A missing or ambiguous PURL is reported as unresolved. Other ecosystems, qualified PURLs, and subpaths are outside public registry matching. Conflicting or invalid declared versions for supported PURLs are rejected at import. PyPI commit-only or unsupported range types require an explicit matching version to confirm a finding. [OSV schema](https://ossf.github.io/osv-schema/) · [PyPI name normalization](https://packaging.python.org/en/latest/specifications/name-normalization/) · [PEP 440 version ordering](https://packaging.python.org/en/latest/specifications/version-specifiers/)

OSV advisory IDs identify records. Explicit CVE and GHSA aliases link records to enrichment. When distinct OSV records share a CVE, each retains its own advisory and affected ranges. The displayed severity uses an explicit OSV label when present and falls back to an NVD label for an unambiguous CVE.

### Mixed npm and PyPI example

Upload `fixtures/sboms/mixed-web-worker.cdx.json` and select **Analyze vulnerabilities**. The fixture contains npm packages `lodash@4.17.20` and `tslib@2.8.1` and PyPI packages `jinja2@3.1.4` and `markupsafe@3.0.2`. It has three direct dependency edges from the declared root and one edge from Jinja2 to MarkupSafe. Use **Component ecosystem** and **Findings ecosystem** to filter the respective lists. The paginated components and findings APIs also accept `ecosystem=npm` or `ecosystem=pypi`.

For a live check, open the evidence for lodash advisory `GHSA-29mw-wpgm-hmr9` and Jinja2 advisory `GHSA-q2x7-8rv6-6q7h`. Prioritize both and investigate the Jinja2 finding. Its advisory identifies `3.1.5` as a fix for that advisory. Other active advisories and project compatibility require separate checks. Live advisory counts and enrichment coverage can change. [Lodash advisory](https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9) · [Jinja2 advisory](https://osv.dev/vulnerability/GHSA-q2x7-8rv6-6q7h)

KEV, FIRST EPSS, and NVD enrich CVE-linked findings. An unset `NVD_API_KEY` uses the public request rate. EPSS is a source probability. For a finding linked to multiple CVEs, inspect its per-CVE evidence for EPSS and NVD data. Missing source values appear as unavailable. Previously confirmed findings remain visible when a repeat lookup cannot complete, with their status and evidence timestamps preserved.

Analysis runs in the API process with two concurrent runs per process and bounded upstream requests. A process restart can interrupt a run. The run becomes retryable after its five-minute lease expires. Successful upstream responses are cached in memory and evidence is persisted with retrieval and expiry times.

## Prioritize findings

After analysis finishes, select **Prioritize findings**. Sort by organizational risk, CVSS base score, or EPSS probability. Open **View risk** for contributing factors, missing inputs, the local dependency chain, and representative dependency chains for other affected applications. Each prioritization stores a new assessment with its policy, inputs, evidence references, and impact snapshot. After vulnerability analysis refreshes the finding, its older assessments remain in history and a new prioritization produces current scores.

| Method | Endpoint |
| --- | --- |
| POST | `/api/v1/scans/{scan_id}/prioritize` |
| GET | `/api/v1/scans/{scan_id}/risk-summary` |
| GET | `/api/v1/scans/{scan_id}/prioritized-findings` |
| GET | `/api/v1/findings/{finding_id}/risk-assessment` |

Ranked results accept `sort=risk|cvss|epss`, `direction=asc|desc`, `offset`, and `limit`. Missing CVSS and EPSS values sort last in either direction. History is newest first and accepts `offset` and `limit`.

### Organizational risk policy

Policy `cg-risk-1.0` lives in `backend/app/services/risk/policy.py`. Multiply each normalized input by its weight and sum the points. Missing factors use 0.5 in the calculation and retain a missing flag. Round the result half-up to two decimal places. This is an organizational triage index on a 0–100 scale. CVSS measures vulnerability severity and EPSS estimates exploitation probability. [FIRST CVSS specification](https://www.first.org/cvss/v3.1/specification-document) · [FIRST EPSS](https://www.first.org/epss/)

| Factor | Weight | Normalization |
| --- | ---: | --- |
| CVSS base | 25 | NVD base score divided by 10 for findings with a single linked CVE and numeric NVD evidence |
| EPSS | 15 | Stored probability from 0 to 1 |
| KEV | 20 | 1 for listed, 0 for confirmed absence in a retrieved catalog |
| Application criticality | 14 | Low 0.25, medium 0.50, high 0.75, critical 1 |
| Environment | 8 | Development 0.15, staging 0.50, production 1 |
| Internet exposure | 10 | Exposed 1, internal 0 |
| Dependency depth | 4 | 1 divided by the confirmed shortest depth |
| Shared impact | 4 | Additional observed applications divided by 3, capped at 1 |

Severity and exploitation indicators get 60 points of influence because they describe the vulnerability and external threat signal. Business context gets 32 points so critical, exposed services can outrank isolated development dependencies. Dependency topology and shared impact get 8 points because SBOM relationships describe inventory and potential blast radius. Fix availability is displayed as an advisory fact. It does not change the severity or likelihood of harm.

KEV-listed findings have a minimum score of 65. The minimum is 80 when the affected application is internet-exposed, production, and high or critical. The floor adjustment is stored as a factor contribution when applied. Priority cutoffs are **critical ≥80**, **high ≥65**, **medium ≥40**, and **low <40**. The policy snapshot and version are stored with each assessment.

Criticality and environment are trimmed and case-normalized. Environment aliases `dev`, `stage`, and `prod` map to their full names. Unrecognized values are recorded as unknown. A missing NVD numeric base score remains unknown even if the advisory contains a qualitative severity label. Evidence past its refresh window is labeled in the explanation.

### Dependency impact

NetworkX traces stored edges from the declared root and counts paths by dynamic programming on acyclic reachable regions. A direct edge establishes depth 1. With incomplete coverage, longer observed paths can be displayed while their confirmed depth and classification remain unknown. Exact path counts require sufficient SBOM coverage and an acyclic route region. The count is also unavailable above JavaScript’s exact integer limit. Legacy SBOM imports use their stored graph coverage warnings.

Cross-application counts are observed inventory coverage. They use the selected scan for its own application and the latest completed inventory per other application. Only identical supported package identities and exact versions count. Per application, impact includes the number of occurrences and a representative shortest observed route. These metrics describe package presence and declared dependency paths. Runtime execution requires separate evidence.

### Baseline evaluation

From `backend/`, run the offline fixture replay:

```powershell
uv run --locked python -m app.evaluate_risk
```

Pass one or more `--scan-id <UUID>` arguments to compare persisted assessments. The default replay uses the hash-checked `order-worker.cdx.json` inventory, four captured official advisory observations in `fixtures/risk-intelligence.json`, and two controlled application contexts. The CLI reads the frozen observations without network requests.

- **Baseline A:** `10 × CVSS base`. Missing CVSS records are unranked.
- **Baseline B:** `100 × (0.55 × CVSS / 10 + 0.25 × EPSS + 0.20 × KEV)`. Missing inputs use 0.5.
- **CyberGuard AI:** Reads the organizational score from the assessment.

The replay compares eight findings from four unique advisories. Both baselines tie each advisory across the two applications. The context-aware ranking places all four production findings above the development findings. This comparison has no outcome labels and estimates no predictive performance.

## Offline ML experiment

Experiment `cg-kev90-epss4-1.0` forecasts **addition to the CISA KEV catalog in the next 90 calendar days**. A negative is a CVE with a complete observation window and no catalog addition in that window. KEV dates record catalog inclusion. Incident dates, exploitation onset, and organization-specific remediation outcomes were outside the target. [CISA catalog data](https://github.com/cisagov/kev-data) · [Published point-in-time reconstruction methodology](https://data.mendeley.com/datasets/ftkrdrpckk/1)

### Sources and temporal safeguards

- **FIRST EPSS** supplied 15 first-of-month files from April 2025 through June 2026. All files were checked against EPSS v4 (`v2025.03.14`) and their internal score timestamps. A CVE first seen in one monthly snapshot was eligible at the next snapshot when a current score was available. The first snapshot initialized the previously seen population. A CVE contributes at most one observation. [FIRST data access and version history](https://www.first.org/epss/data)
- **NVD Change History** supplied 69,419 dated `New CVE Received` events from 17 March 2025 through 1 June 2026. The earliest observed receipt provides age and an initial published CVSS v3 or v4 vector where available. The pipeline computes the base score from that vector and retains the event timestamp and ID. Current NVD metrics, later CVE revisions, fix status, and CWE features were omitted. NVD receipt age can differ from CVE publication age. [NVD CVE API and change history](https://nvd.nist.gov/developers/vulnerabilities)
- **CISA KEV** supplied the label dates from commit `9f0c5cb0ba6c91737932f0d6a58aa6059c559dfd`, released on 14 August 2026. The label cutoff is the end of 13 August UTC, the last complete calendar day before the release. The pipeline excludes CVEs already cataloged at prediction time and censors observations whose 90-day outcome window extends beyond the cutoff. The pinned catalog defines label coverage. Additions later removed from that catalog may go unobserved. [Pinned KEV catalog](https://github.com/cisagov/kev-data/tree/9f0c5cb0ba6c91737932f0d6a58aa6059c559dfd)

Each prediction is indexed at end-of-day UTC on its score date. Features are current EPSS, current percentile, preceding monthly EPSS, the difference between the two EPSS values, historical CVSS base, and age from the dated NVD receipt. Each input must be observed by that index date. Training uses median imputation and missing-value indicators fitted on training rows. Logistic regression also standardizes using training statistics. CVE IDs, KEV dates, and label-window fields remain audit fields.

| Partition | Prediction dates | CVEs | Positive | Negative |
| --- | --- | ---: | ---: | ---: |
| Train | Jun–Nov 2025 | 23,468 | 15 | 23,453 |
| Embargo | Dec 2025–Jan 2026 | 7,147 | 3 | 7,144 |
| Holdout | Feb–May 2026 | 20,663 | 12 | 20,651 |

The 51,278 eligible unique CVEs include the embargo rows, which are excluded from training and evaluation. A training label window must end before the first holdout prediction. An additional 5,758 observations were censored. Monthly sampling and removal of already-listed CVEs restrict the cohort, including coverage of very early catalog additions.

### Held-out comparison

All methods use the same holdout and a fixed review budget of 100 ranks per month. CVSS-only leaves missing CVSS rows unranked. Baseline B uses the Phase 5 CVSS/EPSS/KEV formula. KEV is zero at prediction time in this cohort because already-listed CVEs were excluded. The CyberGuard comparison is the existing policy with unknown application and graph context. Public CVE records supply no app-specific ground truth for a full deployment-context comparison.

| Method | Average precision | PR-AUC | ROC-AUC | NDCG@100 |
| --- | ---: | ---: | ---: | ---: |
| CVSS only | 0.0025 | 0.0021 | 0.6455 | 0.0536 |
| CVSS + EPSS + KEV | 0.0766 | 0.0493 | 0.6573 | 0.1938 |
| CyberGuard risk, neutral context | 0.0709 | 0.0444 | 0.6561 | 0.1938 |
| EPSS only | 0.0414 | 0.0266 | 0.5450 | 0.1589 |
| Logistic regression | 0.1028 | 0.0987 | 0.6150 | 0.2412 |
| Random forest | 0.0252 | 0.0174 | 0.5944 | 0.1929 |

Every method retrieved three positives in 400 reviews. Precision was 0.75%, recall was 25%, F1 was 0.0146, and the confusion matrix was `[[20254, 397], [9, 3]]` in TN/FP/FN/TP order. The report includes MRR, monthly metrics, Brier scores, and reliability bins. Logistic regression had higher average precision on this holdout and lower ROC-AUC than the enhanced baseline. With twelve positive cases, individual outcomes can materially change the metric comparison. [Full experiment report](backend/app/ml/experiment-report.json)

### Reproduce on CPU

From `backend/`:

```powershell
uv sync --locked --group ml
uv run --locked --group ml python -m app.ml.sources
uv run --locked --group ml python -m app.ml.dataset
uv run --locked --group ml python -m app.ml.train
uv run --locked --group ml pytest -ra
```

The downloader uses the repository’s ignored `.ml-data/` directory. Subsequent preparation and training run from that cache. The ignored `.ml-output/` directory contains the dataset, source metadata and checksums, held-out rankings, evaluation report, and offline model artifacts. The portable logistic JSON can be loaded by `app.ml.artifact.load_linear_artifact`, which checks feature shape, value ranges and EPSS scope. The offline scikit-learn artifacts are for locally trusted replay. The API serves the bundled report as validated JSON.

### Serving status

Live prediction is deferred. The experiment evaluated EPSS v4 and the current feed has shifted to v5. The live finding pipeline also lacks the validated historical cohort and feature inputs. Sparse labels limit calibration evidence. The dashboard displays offline results and keeps `cg-risk-1.0` scores intact.

- `GET /api/v1/ml/model-info` returns the model version, training time, features, and offline evaluation summary.
- `POST /api/v1/findings/{finding_id}/ml-prediction` returns explicit unavailability and the latest current deterministic score when one exists.
- `GET /api/v1/scans/{scan_id}/ml-summary` returns the same availability per finding and accepts `offset` and `limit`.

## Agentic investigation

Open or upload a scan, select **Analyze vulnerabilities**, then select **Prioritize findings** if a current deterministic risk assessment is needed. Choose **Investigate** on a finding and select **Start investigation**. The panel shows progress, confirmed evidence, interpretations, remediation options, and unknowns. Expand each specialist section or the evidence list for the stored source records. Submit **Approve**, **Reject**, or **Request revision** to record a decision for engineering follow-up.

### Workflow and evidence

The API worker loads a consistent snapshot of the finding, its linked evidence, and any current deterministic assessment. A LangGraph `StateGraph` then runs asset and dependency investigation, vulnerability intelligence, and risk interpretation. A conditional edge runs remediation planning when the linked OSV record confirms the exact package and version. The report node assembles the final JSON. Human review uses the persisted report through a separate endpoint.

The workflow reuses the NetworkX inventory graph and the existing risk assessment. Dependency paths describe observed SBOM relationships. Runtime reachability remains unknown. The model status is displayed separately from the deterministic risk assessment.

Confirmed claims and remediation options cite stored record IDs, source URLs, retrieval timestamps, and supporting data. A candidate upgrade requires an explicit fix boundary in the matching advisory for the same package and ecosystem. The planner checks candidate versions against other stored advisory records linked to the same component. An advisory-specific fix can still be affected by another advisory. Build, lockfile, and application compatibility remain unverified until engineering tests them. Conditional removal and replacement options require an engineering owner to verify usage and compatibility.

### Hosted synthesis configuration

The default `INVESTIGATION_LLM_PROVIDER=disabled` produces a deterministic report. To enable hosted synthesis, set these values in the backend's root `.env`:

| Variable | Value |
| --- | --- |
| `INVESTIGATION_LLM_PROVIDER` | `openai`, `anthropic`, or `disabled` |
| `INVESTIGATION_LLM_MODEL` | A model ID enabled in your provider account. OpenAI models must support Chat Completions JSON object responses. |
| `INVESTIGATION_LLM_API_KEY` | Provider credential used only by the backend |

The provider receives allowlisted interpretation codes and per-request opaque evidence tokens. Advisory text, source IDs, package names, application metadata, and notes remain local. Output must select an allowed interpretation and exactly match its permitted citations. The server renders interpretation text and validates remediation independently. Provider failure, timeout, or invalid output yields a deterministic report with an explicit provider status. [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat) · [Anthropic Messages API](https://platform.claude.com/docs/en/api/messages)

### API and recovery

| Method | Endpoint |
| --- | --- |
| POST | `/api/v1/findings/{finding_id}/investigate` accepts optional `notes` and `retry_of`, then returns HTTP 202 |
| GET | `/api/v1/investigations/{investigation_id}` returns status, persisted steps, report, and review |
| GET | `/api/v1/findings/{finding_id}/investigations` lists attempts with `offset` and `limit` |
| POST | `/api/v1/investigations/{investigation_id}/review` accepts `decision`, `reviewer`, and optional `notes`. Revision requests require notes. |

The in-process worker allows two concurrent attempts and records each completed step. A request for the same finding while an attempt is active returns that attempt. After five minutes without a progress update, an interrupted attempt is reported as failed and can be retried. A retry creates a new linked attempt using the current records, preserving the previous report, progress, and review notes. The local app uses its existing unauthenticated API conventions. Reviewer names are self-reported. Review records represent decisions on a report and execute no package changes or deployments.

### Example

Use `fixtures/sboms/order-worker.cdx.json` and select the `lodash@4.17.20` finding for `GHSA-29mw-wpgm-hmr9` / `CVE-2020-28500`. The declared route is `order-worker → lodash`. The report cites the linked OSV evidence for the `4.17.21` candidate, identifies any other stored advisories that still affect that version, and asks the reviewer to check constraints, regenerate the lockfile in a review branch, run tests, and rescan. [OSV advisory](https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9)

## Continuous monitoring

1. Select an application with a completed SBOM. Open **Continuous Monitoring**, check **Enable monitoring**, and save the settings. Existing applications default to disabled.
2. Open a third PowerShell terminal. Start the worker after PostgreSQL is healthy and migrations have reached head.

```powershell
Set-Location 'D:\PROJECT\CyberGuard AI\backend'
uv run --locked python -m app.monitor_worker
```

The worker checks for work every five seconds while idle. Use Ctrl+C to stop claiming work and let the current attempt finish. In a terminal with the same setup, run either command below for a one-time check. The first handles a queued or due application. The second queues and handles the specified opted-in application. Use the application UUID from the applications API. The dashboard’s **Run monitoring now** action queues work for the worker.

```powershell
uv run --locked python -m app.monitor_worker --once
uv run --locked python -m app.monitor_worker --once --application-id '<application-UUID>'
```

The default interval is 1,440 minutes. Accepted intervals range from 15 to 10,080 minutes. The first run is immediately due after opt-in. Monitoring pins the latest completed SBOM at claim time. The first complete run establishes the baseline for that scan and generates no alerts. A newly uploaded scan establishes its own baseline. Use the mixed fixture to verify both ecosystems in one run.

| Event | Condition |
| --- | --- |
| `NEW_VULNERABILITY` | A successful exact-package OSV lookup now matches an advisory that did not match previously. |
| `KEV_ADDED` | CISA KEV changes from confirmed absent to present for a linked CVE. An advisory generates one alert per application transition. |
| `FIX_AVAILABLE` | The same advisory explicitly confirms an additional fixed release for the current package and ecosystem. |
| `SEVERITY_CHANGED` | An advisory or CVSS severity label changes, or a CVSS base score changes by at least 1.0 point within the same CVSS version. |
| `RISK_CHANGED` | The same policy with comparable input availability crosses a priority boundary or moves by the configured threshold. The default is 5 points, and the accepted range is 1–30. EPSS changes alone have no alert type. |
| `ADVISORY_NO_LONGER_MATCHED` | A complete OSV check no longer matches a previously observed advisory. Source metadata or affected ranges may have changed. |

Monitoring history stores observations, including source evidence IDs, retrieval times, and a fresh `cg-risk-1.0` score, separately from manually analyzed findings and risk histories. Lookup counts track distinct fully checked OSV package versions and required per-CVE enrichment records, which may be batched into fewer HTTP requests. Unresolved components or missing required source results make the run incomplete. A run with no successful package check or observed advisory fails. Partial results stay in history and generate no alerts. A failed or partial run preserves the last complete baseline and retries after 15 minutes. The baseline can advance when a later complete run succeeds.

PostgreSQL row locks and a unique active-run index prevent two workers from processing the same application at once. A ten-minute lease lets a worker mark an interrupted attempt failed and reclaim the job. Observation, evidence, and alert writes commit together. Alert uniqueness is enforced per application, prior baseline, advisory, event type, and component where applicable. IDs and prior/current values remain visible after acknowledgement.

Monitor the same SBOM to see changes in the advisory sources. Verifying an installed upgrade requires updated inventory. A newly available fix and an alert acknowledgement leave the application and its packages unchanged.

| Method | Endpoint |
| --- | --- |
| GET, PUT | `/api/v1/applications/{application_id}/monitoring` |
| POST | `/api/v1/applications/{application_id}/monitoring/run` |
| GET | `/api/v1/applications/{application_id}/monitoring/runs` |
| GET | `/api/v1/monitoring/runs/{run_id}` |
| GET | `/api/v1/monitoring/runs/{run_id}/observations` |
| GET | `/api/v1/applications/{application_id}/monitoring/alerts` |
| POST | `/api/v1/monitoring/alerts/{alert_id}/acknowledge` |

## SBOM comparison and remediation verification

1. Import `fixtures/sboms/mixed-web-worker.cdx.json` for an application. Run **Analyze vulnerabilities** and wait for a complete result. Select **Prioritize findings** to capture the original risk assessments.
2. For the same application, open **SBOM Comparison & Remediation Verification**. Select the analyzed scan as **Original completed scan**, then upload `fixtures/sboms/mixed-web-worker-replacement.cdx.json`. The panel selects the new scan. You can also choose a previously uploaded replacement.
3. Click **Start comparison**. The API captures stored original findings and runs a fresh replacement lookup. The report stores its own observations, evidence, and scores. Use **Comparison history** to reopen it. Use **Retry comparison** after a partial result or interrupted attempt.
4. Open the finding filters to inspect **Cleared**, **Remaining**, **Newly introduced**, and **Uncertain** outcomes. Examine documented fix boundaries, source evidence, static constraint checks, and the `NOT_RUN` build/test status.

Components are paired using canonical ecosystem/name and exact version first. A unique remaining occurrence on each side can be compared with npm SemVer or PyPI PEP 440. Ambiguous occurrences and unresolved identities are reported separately. Dependency changes require stable component pairings and sufficient declared graph information on both sides. An SBOM path describes declared dependencies.

An upgrade is verified for a particular advisory when its version meets a stored fixed boundary, falls outside all comparable affected ranges, and a complete fresh exact-version lookup corroborates it. The current advisory record must agree with the historical affected scope and aliases. A non-exact boundary is accepted within the same stable release line, with matching major and a matching minor for npm major zero, or matching major and epoch for PyPI. A missing or revised advisory can leave the result uncertain. A stored boundary can be reported as satisfied while source verification is incomplete. Removal is reported separately and requires complete declared inventory coverage. A newly observed finding may reflect a disclosure since the original scan. Findings are counted per component occurrence and advisory record.

The optional CycloneDX component properties `cyberguard:npm:constraint` and `cyberguard:pypi:constraint` describe version constraints declared by the replacement SBOM producer. Supported npm constraints are full exact versions, full-version comparator intersections, and simple full-version caret and tilde ranges. PyPI uses PEP 440 specifiers. Unsupported syntax and absent constraints are explicitly reported. A passing check covers the supplied constraints only. [npm dependency syntax](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#dependencies) · [PyPI version specifiers](https://packaging.python.org/en/latest/specifications/version-specifiers/)

Risk comparisons report counts by priority, maximum score, and arithmetic mean of available `cg-risk-1.0` scores for each observed finding set. Original scores come from matching historical assessments. Replacement scores use the same policy and current evidence. Incomplete coverage or missing original scores makes the aggregates descriptive only. The sets may differ in size and membership.

The local API runs comparisons as bounded background jobs. The report and evidence commit atomically. One active or completed report is permitted per ordered scan pair. A retry creates a linked attempt and keeps earlier reports. An interrupted job becomes retryable after ten minutes. Comparison attempts preserve both uploaded inventories, the previous analysis and risk history, and monitoring or review records.

| Method | Endpoint |
| --- | --- |
| POST, GET | `/api/v1/applications/{application_id}/comparisons` |
| GET | `/api/v1/comparisons/{comparison_id}` |
| GET | `/api/v1/comparisons/{comparison_id}/components` · use `kind=dependency` for edges and relationship changes |
| GET | `/api/v1/comparisons/{comparison_id}/findings` |
| GET | `/api/v1/comparisons/{comparison_id}/verification` |
| POST | `/api/v1/comparisons/{comparison_id}/retry` |

Listed rows support `offset` and `limit`. Use `classification=cleared|remaining|introduced|uncertain` for findings and verification. Use the exact fixture pair above for a live demonstration. Counts depend on the retrieved public advisory evidence.

## API conventions and release limits

The endpoint reference is grouped by feature above. Open `/docs` or `/openapi.json` on the backend for complete request and response schemas. Paginated lists generally return `items`, `total`, `offset`, and `limit`. Typical error responses provide `detail`. Request-validation errors include the field location, message, and type. Uploads can return 408 for receipt timeout or 413 for size. Missing resources return 404, conflicting workflow transitions return 409, and database unavailability returns 503.

Phase 8 exercised the entire migration chain on disposable PostgreSQL 17.12. Upgrade to head, downgrade to `base`, and re-upgrade completed. Alembic detected no model drift. The live browser test used the official intelligence feeds and reopened the saved investigation review. Destructive downgrades are for disposable verification databases.

The dashboard is intended for a trusted local operator. Manual detection and investigations run within the API process. Scheduled checks run in the separate monitoring worker. Package detection covers exact npm and PyPI identities with usable registry PURLs. Feed availability and SBOM graph coverage affect the completeness of results. Live ML remains deferred, and review decisions are stored for engineering follow-up without automatic patching or deployment. See the [five-minute demonstration](docs/DEMO_GUIDE.md) for a walkthrough.
