from pathlib import Path

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent
PROCESSED_DATASETS = [
    ROOT_DIR / "processed_data" / "monday_clean.csv",
    ROOT_DIR / "processed_data" / "thursday_web_clean.csv",
    ROOT_DIR / "processed_data" / "friday_portscan_clean.csv",
]

dataset = pd.concat(
    [pd.read_csv(path) for path in PROCESSED_DATASETS],
    ignore_index=True
)
if "Label" not in dataset:
    raise ValueError("Processed datasets must include their ground-truth Label column")

dataset["GT"] = dataset["Label"].str.upper().ne("BENIGN").astype(int)
engine_alerts = pd.read_csv(ROOT_DIR / "backend" / "data" / "engine_alerts.csv")
correlated_alerts = pd.read_csv(ROOT_DIR / "backend" / "data" / "correlated_alerts.csv")

print("Processed dataset rows:", len(dataset))
print("Raw engine alerts:", len(engine_alerts))
print("Correlated alerts:", len(correlated_alerts))


def valid_flow_ids(values):
    flow_ids = pd.to_numeric(values, errors="coerce").dropna().astype(int).unique()
    return flow_ids[(flow_ids >= 0) & (flow_ids < len(dataset))]


def calculate_metrics(detected_indices):
    detected = pd.Series(False, index=dataset.index)
    detected.loc[detected_indices] = True
    truth = dataset["GT"].eq(1)

    true_positive = int((detected & truth).sum())
    false_positive = int((detected & ~truth).sum())
    false_negative = int((~detected & truth).sum())
    true_negative = int((~detected & ~truth).sum())
    accuracy = (true_positive + true_negative) / len(dataset) if len(dataset) else 0
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
    f1_score = 2 * precision * recall / (precision + recall) if precision + recall else 0

    return {
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1-score": f1_score,
        "TP": true_positive,
        "FP": false_positive,
        "FN": false_negative,
        "TN": true_negative,
    }


baseline_indices = valid_flow_ids(engine_alerts["row_id"])

severity_values = pd.to_numeric(correlated_alerts["final_severity"], errors="coerce")
max_severity = int(severity_values.dropna().max()) if severity_values.notna().any() else 0

threshold_results = []
for threshold in range(0, max_severity + 1):
    selected_correlated_alerts = correlated_alerts.loc[severity_values >= threshold]
    correlated_indices = valid_flow_ids(selected_correlated_alerts["flow_id"])
    metrics = calculate_metrics(correlated_indices)
    threshold_results.append({
        "Threshold": threshold,
        **metrics,
        "Detected Flows": len(correlated_indices),
        "Alert Events": len(selected_correlated_alerts),
    })

threshold_summary = pd.DataFrame(threshold_results)
if threshold_summary.empty:
    best_threshold = 0
    best_row = {
        "Threshold": 0,
        "Accuracy": 0,
        "Precision": 0,
        "Recall": 0,
        "F1-score": 0,
        "Detected Flows": 0,
        "Alert Events": 0,
        "TP": 0,
        "FP": 0,
        "FN": 0,
        "TN": 0,
    }
else:
    best_row = threshold_summary.sort_values(
        ["F1-score", "Recall", "Accuracy", "Precision"],
        ascending=[False, False, False, False],
    ).iloc[0].to_dict()
    best_threshold = int(best_row["Threshold"])

selected_correlated_alerts = correlated_alerts.loc[severity_values >= best_threshold]
correlated_indices = valid_flow_ids(selected_correlated_alerts["flow_id"])

summary = pd.DataFrame([
    {
        "System": "Uncorrelated Engine Baseline",
        **calculate_metrics(baseline_indices),
        "Detected Flows": len(baseline_indices),
        "Alert Events": len(engine_alerts),
    },
    {
        "System": f"Correlated Detection (best threshold = {best_threshold})",
        **calculate_metrics(correlated_indices),
        "Detected Flows": len(correlated_indices),
        "Alert Events": len(selected_correlated_alerts),
    },
], columns=[
    "System", "Accuracy", "Precision", "Recall", "F1-score",
    "Detected Flows", "Alert Events", "TP", "FP", "FN", "TN"
])

alert_reduction = (
    (len(engine_alerts) - len(selected_correlated_alerts)) / len(engine_alerts) * 100
    if len(engine_alerts) else 0
)

print("\nCorrelated severity threshold sweep")
print(
    threshold_summary[["Threshold", "Accuracy", "Precision", "Recall", "F1-score", "Detected Flows", "Alert Events"]]
    .to_string(index=False, float_format=lambda value: f"{value:.3f}")
)
print(f"\nBest correlated threshold by F1-score: {best_threshold}")
print(
    pd.DataFrame([best_row])[["Threshold", "Accuracy", "Precision", "Recall", "F1-score", "Detected Flows", "Alert Events", "TP", "FP", "FN", "TN"]]
    .to_string(index=False, float_format=lambda value: f"{value:.3f}")
)

print("\nEvaluation on aligned processed samples")
print(summary.to_string(index=False, float_format=lambda value: f"{value:.3f}"))
print("Raw engine alert reduction after correlation (%):", round(alert_reduction, 2))

summary.to_csv(ROOT_DIR / "backend" / "data" / "final_results_summary.csv", index=False)
print("\nSTEP 5 COMPLETED SUCCESSFULLY!")
