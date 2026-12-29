# IDS-SOC | Multi-Engine Intrusion Detection & Deterministic Anomaly Analysis

An offline network-flow intrusion detection research prototype with an interactive Security Operations Center (SOC) dashboard. IDS-SOC combines three complementary Python detection modules with deterministic alert correlation, prioritization and persistent MySQL-backed analysis history.

The goal is to reduce redundant alerts and false positives while maintaining useful detection coverage. The modules are inspired by Snort, Suricata and Zeek; **they are not installations of those IDS products**. This system analyzes CSV flow features, not live packets or payloads.


## Problem Statement

Traditional single-engine intrusion detection systems may suffer from
limited detection coverage, excessive false positives, redundant alerts,
and manual alert correlation.

IDS-SOC addresses these challenges through multi-engine network flow
analysis, deterministic anomaly detection, automated alert correlation,
and centralized security visualization.

## Project Objectives

- Develop a multi-engine intrusion detection framework inspired by
  Snort, Suricata, and Zeek.
- Identify suspicious network behavior using rule-based detection
  and deterministic anomaly analysis.
- Reduce false positives and redundant alerts through automated
  alert correlation.
- Prioritize security alerts based on severity and engine agreement.
- Evaluate detection performance using accuracy, precision, recall,
  F1-score, and false positive rate.
- Implement persistent storage using MySQL and Flask REST APIs.
- Provide an interactive SOC dashboard for alert investigation,
  visualization, and performance analysis.
- Support dynamic analysis of labeled and unlabeled network flow datasets.


## Features

- Three rule-based and statistical flow detection modules using 18 numerical features.
- Benign-traffic baseline calibration and deterministic anomaly analysis.
- Flow-level alert correlation, engine agreement scoring and severity-based prioritization.
- Dynamic CSV upload with input validation, labeled or unlabeled analysis, and saved runs.
- MySQL-backed alerts, evaluation metrics, category statistics and custom triage rules.
- Interactive dashboard, alert inspection, flow evidence, destination-port/engine visualization, statistics and report export.
- Binary detection evaluation using ground-truth labels, including per-category detection coverage.
- Reproducible synthetic demo files for a quick local demonstration.

## Architecture

```mermaid
flowchart TD
    A[CSV network-flow records] --> B[Validation and feature preparation]
    B --> C[Snort-like rules]
    B --> D[Suricata-like rules]
    B --> E[Zeek-like timing rules]
    C --> F[Raw alert events]
    D --> F
    E --> F
    F --> G[Correlation by flow ID]
    G --> H[Severity scoring and prioritization]
    H --> I[MySQL run storage]
    I --> J[Flask REST API]
    J --> K[Interactive SOC dashboard]
    L[Ground-truth labels if available] --> M[Binary evaluation]
    H --> M
    M --> I
```

For a correlated flow, the final severity is calculated as:

`final_severity = max_engine_alert_severity + 0.5 × (distinct_engine_count − 1)`

The prioritization threshold is 3.0, selected by maximizing F1-score on the tuning split. Both the calibrated detection thresholds and the correlation configuration are retained in `alerts_v2/`. Uploads reuse these values rather than calibrating on the uploaded dataset.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Detection and data processing | Python, Pandas, NumPy |
| Backend | Flask, REST APIs |
| Database | MySQL 8.0, MySQL Connector/Python |
| Frontend | HTML, CSS, JavaScript |
| Configuration | python-dotenv, JSON |
| Version control | Git, GitHub |

## Quick start — local demo (Windows)

Prerequisites: Python 3.12, MySQL 8.0 and Git. These major versions match the original development environment. Run commands in PowerShell from the cloned repository's root.

### 1. Install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
```

Using the virtual environment's Python directly avoids PowerShell activation-policy issues.

### 2. Initialize MySQL

Start the MySQL service and open MySQL Workbench or the MySQL command-line client with an administrator account.

For a **new** local installation, run the following SQL. Replace the example password with a unique strong password before executing it. If an account already exists, use its existing credentials or ask the database administrator to configure it.

```sql
CREATE DATABASE IF NOT EXISTS multi_engine_ids
    CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS 'ids_app'@'localhost'
    IDENTIFIED BY 'REPLACE_WITH_YOUR_OWN_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE
    ON multi_engine_ids.* TO 'ids_app'@'localhost';
```

Execute the contents of [backend/schema.sql](backend/schema.sql) using the administrator account. It creates the required tables in the database. Alternatively, in the MySQL command-line client opened from the project root, run:

```sql
SOURCE backend/schema.sql;
```

### 3. Configure the application

```powershell
Copy-Item backend/.env.example backend/.env
```

Edit `backend/.env` with your own local configuration:

```dotenv
DB_HOST=localhost
DB_PORT=3306
DB_NAME=multi_engine_ids
DB_USER=ids_app
DB_PASSWORD="YOUR_OWN_PASSWORD"
```

Use the actual password chosen in the previous step. Never commit `backend/.env`. If the file already exists, do not overwrite it.

Test the connection and start Flask:

```powershell
.\.venv\Scripts\python.exe backend/database.py
.\.venv\Scripts\python.exe backend/app.py
```

Open **http://127.0.0.1:5000/dashboard/**. Keep the backend terminal running.

### 4. Upload a demo file

A fresh database has no analysis runs. Open **Dataset Upload & Runs**, select [demo/synthetic_flows_labeled.csv](demo/synthetic_flows_labeled.csv), and analyze it. Select the saved run to inspect its results.

| Demo output | Expected value |
| --- | ---: |
| Flows | 40 |
| Raw alert events | 56 |
| Correlated flows | 24 |
| Prioritized flows | 16 |
| Overall alert event reduction | 71.43% |

Next, upload [demo/synthetic_flows_unlabeled.csv](demo/synthetic_flows_unlabeled.csv). It has the same features, so the detection counts should match, but accuracy and other ground-truth-based metrics are unavailable.

The demo uses fictional flow records, not captured traffic or an independent research benchmark. It runs without the original CICIDS2017 files or the separately generated held-out alert records. See [demo documentation](demo/README.md). To regenerate the demo inputs, run `python demo/generate_demo.py`.

## Research dataset and evaluation

Dataset: [CICIDS2017 – Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html).

The experiment uses distinct sampled flow records from three CSV files: Monday benign traffic, Thursday web attacks and Friday port scans. The source files contained 986,751 records before cleaning and sampling. **The actual V2 evaluation uses 1,050 selected flows, not the entire dataset.**

| Category | Tuning | Held-out testing |
| --- | ---: | ---: |
| Benign | 491 | 209 |
| Port scan | 122 | 53 |
| Web brute force | 70 | 30 |
| Web XSS | 45 | 20 |
| Web SQL injection | 7 | 3 |
| **Total** | **735** | **315** |

The selection pipeline excludes earlier diagnostic-sample feature hashes and checks distinct flow records. Reported tuning–testing flow-ID overlap is zero. The tuning split calibrates the detection thresholds and selects the severity threshold; the held-out split uses the fixed configuration. Ground truth is used for calibration and evaluation, not as a detection feature.

### Held-out binary detection results

| Configuration | Accuracy | Precision | Recall | F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Snort-like | 96.83% | 96.15% | 94.34% | 95.24% | 1.91% |
| Suricata-like | 91.75% | 83.33% | 94.34% | 88.50% | 9.57% |
| Zeek-like | 85.71% | 84.27% | 70.75% | 76.92% | 6.70% |
| Uncorrelated engine union | 89.52% | 78.74% | 94.34% | 85.84% | 12.92% |
| **Proposed correlated system** | **97.14%** | **98.02%** | **93.40%** | **95.65%** | **0.96%** |

Compared with the uncorrelated union on the same 315 flows:

- False positives decreased from 27 to 2; true positives decreased from 100 to 99.
- The proposed system yielded TP = 99, FP = 2, TN = 207 and FN = 7.
- Raw alert events: 313 → 127 correlated flows → 101 prioritized flows.
- Deduplication reduced raw event count by 59.42%; overall alert event reduction was 67.73%.

These results are based on the sampled held-out experiment. The archived aggregate outputs are under `alerts_v2/`. The synthetic demo has different metrics and must not be used as evidence of research performance.

### Reproduce the research experiment (optional)

Obtain the three corresponding CICIDS2017 MachineLearningCSV flow files from an authorized source. Preserve their rows, headers and labels; place each file under the expected local name:

```text
raw_data/
├── monday.csv             # Monday working-hours benign flows
├── thursday_web.csv       # Thursday morning web attacks
└── friday_portscan.csv    # Friday afternoon port scan flows
```

From the project root, with dependencies installed and the database configured:

```powershell
.\.venv\Scripts\python.exe preprocessing.py
.\.venv\Scripts\python.exe prepare_experiment.py
.\.venv\Scripts\python.exe enrich_experiment.py
.\.venv\Scripts\python.exe step3_detection.py
.\.venv\Scripts\python.exe step4_correlation.py
.\.venv\Scripts\python.exe step5_evaluation.py
.\.venv\Scripts\python.exe backend/import_evaluation.py
```

The pipeline recreates the processed experiment files, calibrated configuration and evaluation outputs. Use the same raw file versions and ordering as the original experiment for reproduction; different input data may yield different results. This pipeline is not required for the synthetic demo. Large raw datasets and generated V2 flow-level outputs remain local and are not included in the V2 publication.

## API overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/v2/runs` | List saved analyses |
| GET | `/api/v2/evaluation?run_id=1` | Retrieve selected evaluation |
| GET | `/api/v2/alerts?run_id=1&stage=correlated` | Retrieve alerts by stage |
| POST | `/api/v2/upload` | Analyze a multipart CSV upload (field: `file`) |
| GET / POST | `/api/v2/rules` | List or create custom triage rules |
| PUT / DELETE | `/api/v2/rules/{rule_id}` | Update or delete a rule |
| GET | `/api/v2/rules/{rule_id}/evaluate?run_id=1` | Evaluate a rule on a saved run |

Run IDs are database-generated; replace example IDs with those from your local run history. Uploads accept up to 5,000 rows and 10 MiB, require the 18 features defined in `enrich_experiment.py`, and optionally accept a recognized `Label` column. Custom rules filter stored correlated alerts by destination port, severity and engine agreement; they do not modify the core detection algorithms.

## Repository structure

```text
backend/                Flask API, MySQL services, SQL schema and dependencies
dashboard/              HTML, CSS and JavaScript interface
demo/                   Fictional demonstration inputs and deterministic generator
alerts_v2/              Retained threshold configuration and aggregate results
preprocessing.py        Initial cleaning and diagnostic sample
prepare_experiment.py   Distinct tuning/testing sample preparation
enrich_experiment.py     Bidirectional flow feature enrichment
step3_detection.py      Detection and baseline calibration
step4_correlation.py    Correlation and severity threshold selection
step5_evaluation.py     Held-out evaluation
```

Older V1 scripts, CSV outputs and routes may also exist in the repository for historical compatibility. Use the V2 dashboard and APIs for the upgraded system.


## Application Screenshots

### SOC Dashboard
![SOC Dashboard](docs/screenshots/dashboard.jpeg)

### Network Analysis and Visualization
![Network Graph](docs/screenshots/network-graph.jpeg)

### Comparative Performance Evaluation
![Performance Evaluation](docs/screenshots/evaluation.jpeg)


## Limitations and responsible use

- Offline flow analysis only: no live packet capture, packet payload inspection, automatic blocking or real-time network monitoring.
- The Python modules approximate selected detection concepts; results are not a benchmark of actual Snort, Suricata or Zeek installations.
- Evaluation is binary attack-versus-benign detection. Category-level figures group outcomes by actual labels rather than predicting attack type.
- The held-out data comes from the same dataset and selected scenarios as tuning. Results are not proof of generalization to new networks or all attack classes. SQL injection detection was 0 of 3 held-out flows.
- Prioritization trades a small amount of recall for fewer false positives. Alert event reduction does not equal reduced packet loss or proven network throughput gains.
- The application is a local research prototype, not a hardened or authenticated production SOC service. Do not expose it to the public internet or upload unauthorized network data.


## Future Scope

- Integration with native Snort, Suricata, and Zeek engines.
- Evaluation using larger and more diverse network traffic datasets.
- Improved detection coverage for web-based attacks.
- Performance benchmarking under high-volume network traffic.
- Real-time monitoring within an authorized and controlled environment.
- Integration with enterprise SIEM platforms.


## Project status

Academic cybersecurity research and software engineering prototype. Developed for controlled offline experimentation, technical demonstrations and future evaluation on additional authorized datasets.
