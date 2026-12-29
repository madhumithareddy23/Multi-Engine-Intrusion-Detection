# Synthetic network-flow demo

These 40 fictional network-flow records were constructed for exercising the
offline IDS functionality. They are **not** captured traffic, not a subset of
CICIDS2017, and not an independent benchmark. Their labels are deliberately
assigned scenario labels so the binary evaluation UI can be exercised, including
false positives and false negatives. They do not prove that a particular attack
or payload occurred.

## Files

- `synthetic_flows_labeled.csv`: 18 numerical features plus the `Label` column.
- `synthetic_flows_unlabeled.csv`: exactly the same traffic features without labels.
- `generate_demo.py`: deterministic generator using only Python's standard library.

To regenerate both files from the project root, run
`python demo/generate_demo.py`.

## Quick demo

With the application's MySQL schema initialized, credentials configured in
`backend/.env`, dependencies installed and the calibrated JSON configuration
files present in `alerts_v2/`, run `python backend/app.py` from the project root.
Open http://127.0.0.1:5000/dashboard/, open **Dataset Upload & Runs**, upload
one of these CSVs and click **Analyze & save run**. Select that saved run to
inspect the results. A fresh database with no runs should open the dataset
upload page automatically. The demonstration does not require the original
CICIDS2017 datasets or the precomputed held-out alert CSVs.

## Expected functional-test output

Using the committed calibrated thresholds and severity threshold 3.0 with
agreement bonus 0.5, both CSV inputs produce:

| Quantity | Expected |
|---|---:|
| Flows | 40 |
| Raw alert events | 56 |
| Correlated flows | 24 |
| Prioritized flows | 16 |
| Duplicate event reduction | 57.14% |
| Overall event reduction | 71.43% |

Raw engine counts: Snort-like 20, Suricata-like 20, Zeek-like 16.
Correlated severity counts: critical 10, high 6, medium 4, low 4.

For the labeled file only, the proposed system obtains TP=14, FP=2, FN=4,
TN=20 (accuracy 85.00%, precision 87.50%, recall 77.78%, F1 82.35%,
false-positive rate 9.09%). The unlabeled file has no classification metrics.

The expected values were checked using the supplied project's actual
CSV validation, calibrated detection, correlation and evaluation functions
with persistence mocked. HTTP transport, MySQL persistence and browser
behavior must be verified in the running application.

Do not cite these synthetic results as research findings. Use the separate
315-flow CICIDS2017 held-out experiment for the project's measured results.
Do not overwrite the calibrated configuration files or archived evaluation
summaries with synthetic demo outputs.
