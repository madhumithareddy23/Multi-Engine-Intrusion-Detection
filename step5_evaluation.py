import json
from pathlib import Path

import pandas as pd

from enrich_experiment import enrich_dataset, ALL_FEATURES
from step3_detection import run_detection

from step4_correlation import (
    correlate_alerts,
    evaluate_predictions,
    print_metrics,
    AGREEMENT_BONUS
)


# =============================================
# 1. PROJECT PATHS
# =============================================

BASE_DIR = Path(__file__).resolve().parent

EXPERIMENT_DIR = (
    BASE_DIR / "processed_data_v2" / "experiment"
)

ALERTS_DIR = BASE_DIR / "alerts_v2"

ALERTS_DIR.mkdir(parents=True, exist_ok=True)


# =============================================
# 2. LOAD TESTING DATASET
# =============================================

testing_df = pd.read_csv(
    EXPERIMENT_DIR / "testing.csv"
)

tuning_ids = pd.read_csv(
    EXPERIMENT_DIR / "tuning.csv",
    usecols=["flow_id"]
)

print("=" * 50)
print("HELD-OUT TESTING EVALUATION")
print("=" * 50)

print("Total testing flows:", len(testing_df))

print("\nTesting category distribution:")
print(testing_df["category"].value_counts())


# =============================================
# 3. VERIFY DATASET SEPARATION
# =============================================

overlap = set(testing_df["flow_id"]).intersection(
    set(tuning_ids["flow_id"])
)

if overlap:
    raise ValueError(
        "Tuning and testing datasets overlap!"
    )

if not testing_df["flow_id"].is_unique:
    raise ValueError("Duplicate testing flow IDs!")

if not testing_df["GT"].isin([0, 1]).all():
    raise ValueError("Invalid ground-truth labels!")

if testing_df.empty:
    raise ValueError("Testing dataset is empty!")

print("\nTuning-testing flow ID overlap:", len(overlap))


# =============================================
# 4. FEATURE ENRICHMENT
# =============================================

testing_enriched = enrich_dataset(testing_df)

testing_enriched.to_csv(
    EXPERIMENT_DIR / "testing_enriched.csv",
    index=False
)

print("\nTotal testing features:", len(ALL_FEATURES))


# =============================================
# 5. LOAD PREVIOUSLY CALIBRATED THRESHOLDS
# =============================================

with open(
    ALERTS_DIR / "engine_thresholds.json",
    "r"
) as file:
    thresholds = json.load(file)

with open(
    ALERTS_DIR / "correlation_config.json",
    "r"
) as file:
    config = json.load(file)

if config["selected_using"] != "tuning_dataset":
    raise ValueError("Invalid threshold configuration!")

if float(config["agreement_bonus"]) != AGREEMENT_BONUS:
    raise ValueError("Agreement bonus has changed!")

severity_threshold = float(
    config["severity_threshold"]
)

print("\nFIXED DETECTION CONFIGURATION")
print("-" * 45)

for name, value in thresholds.items():
    print(f"{name}: {value:.2f}")

print("Severity threshold:", severity_threshold)

print("Agreement bonus:", AGREEMENT_BONUS)


# =============================================
# 6. RUN MULTI-ENGINE DETECTION
# =============================================

# Ground-truth labels are excluded from detection.

detection_input = testing_enriched[
    ["flow_id"] + list(ALL_FEATURES)
].copy()

engine_alerts = run_detection(
    detection_input,
    thresholds
)

engine_alerts.to_csv(
    ALERTS_DIR / "test_engine_alerts.csv",
    index=False
)

print("\nENGINE-WISE ALERT DISTRIBUTION")
print("-" * 45)

print(
    engine_alerts["engine"].value_counts()
)

print("\nTotal raw alerts:", len(engine_alerts))


# =============================================
# 7. DETERMINISTIC ALERT CORRELATION
# =============================================

correlated_alerts = correlate_alerts(
    engine_alerts
)

correlated_alerts.to_csv(
    ALERTS_DIR / "test_correlated_alerts.csv",
    index=False
)

print("Total correlated alerts:", len(correlated_alerts))


# =============================================
# 8. APPLY FIXED SEVERITY THRESHOLD
# =============================================

prioritized_alerts = correlated_alerts[
    correlated_alerts["final_severity"]
    >= severity_threshold
].copy()

prioritized_alerts.to_csv(
    ALERTS_DIR / "test_prioritized_alerts.csv",
    index=False
)

print("Total prioritized alerts:", len(prioritized_alerts))


# =============================================
# 9. EVALUATE INDIVIDUAL ENGINES
# =============================================

results = []

engines = [
    "Snort-like",
    "Suricata-like",
    "Zeek-like"
]

for engine in engines:

    individual_alerts = engine_alerts[
        engine_alerts["engine"] == engine
    ]

    detected_ids = set(
        individual_alerts["flow_id"]
    )

    metrics = evaluate_predictions(
        testing_enriched,
        detected_ids
    )

    print_metrics(
        engine.upper() + " TEST RESULTS",
        metrics
    )

    results.append({
        "System": engine,
        **metrics,
        "Alert Count": len(individual_alerts),
        "Detected Flows": len(detected_ids)
    })


# =============================================
# 10. EVALUATE UNCORRELATED ENGINE UNION
# =============================================

baseline_ids = set(
    engine_alerts["flow_id"]
)

baseline_metrics = evaluate_predictions(
    testing_enriched,
    baseline_ids
)

print_metrics(
    "UNCORRELATED ENGINE UNION",
    baseline_metrics
)

results.append({
    "System": "Uncorrelated Engine Union",
    **baseline_metrics,
    "Alert Count": len(engine_alerts),
    "Detected Flows": len(baseline_ids)
})


# =============================================
# 11. EVALUATE PROPOSED SYSTEM
# =============================================

proposed_ids = set(
    prioritized_alerts["flow_id"]
)

proposed_metrics = evaluate_predictions(
    testing_enriched,
    proposed_ids
)

print_metrics(
    "PROPOSED CORRELATED SYSTEM",
    proposed_metrics
)

results.append({
    "System": "Proposed System",
    **proposed_metrics,
    "Alert Count": len(prioritized_alerts),
    "Detected Flows": len(proposed_ids)
})


# =============================================
# 12. CALCULATE ALERT REDUCTION
# =============================================

raw_count = len(engine_alerts)

correlated_count = len(correlated_alerts)

prioritized_count = len(prioritized_alerts)

if raw_count > 0:

    deduplication_reduction = (
        (raw_count - correlated_count)
        / raw_count
    ) * 100

    overall_reduction = (
        (raw_count - prioritized_count)
        / raw_count
    ) * 100

else:

    deduplication_reduction = 0

    overall_reduction = 0


print("\nALERT REDUCTION ANALYSIS")
print("-" * 45)

print("Raw engine alerts:", raw_count)

print("Correlated alerts:", correlated_count)

print("Prioritized alerts:", prioritized_count)

print(
    "Duplicate alert reduction:",
    round(deduplication_reduction, 2),
    "%"
)

print(
    "Overall alert event reduction:",
    round(overall_reduction, 2),
    "%"
)


# =============================================
# 13. CATEGORY-WISE DETECTION ANALYSIS
# =============================================

category_results = testing_enriched[
    ["flow_id", "category", "GT"]
].copy()

category_results["Baseline_Detected"] = (
    category_results["flow_id"].isin(
        baseline_ids
    ).astype(int)
)

category_results["Proposed_Detected"] = (
    category_results["flow_id"].isin(
        proposed_ids
    ).astype(int)
)

category_summary = category_results.groupby(
    "category"
).agg(
    Total_Flows=("flow_id", "count"),
    Baseline_Detected=("Baseline_Detected", "sum"),
    Proposed_Detected=("Proposed_Detected", "sum")
)

category_summary["Proposed_Flagged_Percentage"] = (
    category_summary["Proposed_Detected"]
    / category_summary["Total_Flows"]
    * 100
).round(2)

print("\nCATEGORY-WISE TEST RESULTS")
print("-" * 45)

print(category_summary.to_string())

category_summary.to_csv(
    ALERTS_DIR / "test_category_summary.csv"
)

category_results.to_csv(
    ALERTS_DIR / "test_predictions.csv",
    index=False
)


# =============================================
# 14. FINAL PERFORMANCE COMPARISON
# =============================================

summary = pd.DataFrame(results)

summary.to_csv(
    ALERTS_DIR / "final_results_summary.csv",
    index=False
)

display_columns = [
    "System",
    "Accuracy",
    "Precision",
    "Recall",
    "F1-score",
    "False Positive Rate",
    "Alert Count"
]

print("\nFINAL PERFORMANCE COMPARISON")
print("=" * 50)

display_summary = summary[display_columns].copy()

metric_columns = [
    "Accuracy",
    "Precision",
    "Recall",
    "F1-score",
    "False Positive Rate"
]

display_summary[metric_columns] = (
    display_summary[metric_columns] * 100
).round(2)

print(display_summary.to_string(index=False))


# =============================================
# 15. SAVE EVALUATION SUMMARY FOR BACKEND
# =============================================

run_summary = {
    "evaluation_type": "Held-out testing",
    "total_testing_flows": len(testing_enriched),
    "benign_flows": int(
        (testing_enriched["GT"] == 0).sum()
    ),
    "attack_flows": int(
        (testing_enriched["GT"] == 1).sum()
    ),
    "severity_threshold": severity_threshold,
    "agreement_bonus": AGREEMENT_BONUS,
    "raw_alerts": raw_count,
    "correlated_alerts": correlated_count,
    "prioritized_alerts": prioritized_count,
    "deduplication_reduction": round(
        deduplication_reduction, 2
    ),
    "overall_alert_reduction": round(
        overall_reduction, 2
    )
}

with open(
    ALERTS_DIR / "test_run_summary.json",
    "w"
) as file:

    json.dump(
        run_summary,
        file,
        indent=4
    )

print("\n" + "=" * 50)

print("FINAL TESTING EVALUATION COMPLETED SUCCESSFULLY!")

print("=" * 50)