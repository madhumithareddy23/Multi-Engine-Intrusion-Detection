from pathlib import Path
import json

import pandas as pd

# 1. Project configuration

BASE_DIR = Path(__file__).resolve().parent
ALERTS_DIR = BASE_DIR / "alerts_v2"

TUNING_FILE = (
    BASE_DIR / "processed_data_v2" /
    "experiment" / "tuning_enriched.csv"
)

INPUT_FILE = ALERTS_DIR / "tuning_engine_alerts.csv"

AGREEMENT_BONUS = 0.5

CORRELATED_COLUMNS = [
    "flow_id",
    "dst_port",
    "engines_triggered",
    "rules_triggered",
    "engine_count",
    "alert_count",
    "max_severity",
    "final_severity",
    "severity_level",
    "evidence"
]


# 2. Severity classification

def classify_severity(score):

    if score >= 3.5:
        return "CRITICAL"

    if score >= 3:
        return "HIGH"

    if score >= 2:
        return "MEDIUM"

    return "LOW"


# 3. Deterministic alert correlation

def correlate_alerts(alerts):

    correlated_records = []

    for flow_id, group in alerts.groupby("flow_id"):

        engines = sorted(group["engine"].unique())

        rules = sorted(group["rule"].unique())

        engine_count = len(engines)

        max_severity = float(group["severity"].max())

        final_severity = round(
            max_severity +
            AGREEMENT_BONUS * (engine_count - 1),
            2
        )

        if group["dst_port"].nunique() != 1:
            raise ValueError(
                f"Inconsistent destination port for {flow_id}"
            )

        evidence = " | ".join(
            group["evidence"].astype(str).unique()
        )

        correlated_records.append({

            "flow_id": flow_id,

            "dst_port": int(group["dst_port"].iloc[0]),

            "engines_triggered": ",".join(engines),

            "rules_triggered": ",".join(rules),

            "engine_count": engine_count,

            "alert_count": len(group),

            "max_severity": max_severity,

            "final_severity": final_severity,

            "severity_level": classify_severity(
                final_severity
            ),

            "evidence": evidence
        })

    return pd.DataFrame(
        correlated_records,
        columns=CORRELATED_COLUMNS
    )


# 4. Performance calculation

def evaluate_predictions(dataset, detected_ids):

    if not dataset["flow_id"].is_unique:
        raise ValueError("Duplicate dataset flow IDs")

    if not dataset["GT"].isin([0, 1]).all():
        raise ValueError("Invalid ground-truth labels")

    unknown_ids = set(detected_ids) - set(
        dataset["flow_id"]
    )

    if unknown_ids:
        raise ValueError("Alert IDs do not match dataset")

    actual = dataset["GT"].eq(1)

    predicted = dataset["flow_id"].isin(detected_ids)

    tp = int((actual & predicted).sum())
    fp = int((~actual & predicted).sum())
    fn = int((actual & ~predicted).sum())
    tn = int((~actual & ~predicted).sum())

    accuracy = (tp + tn) / len(dataset)

    precision = tp / (tp + fp) if tp + fp else 0

    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    fpr = fp / (fp + tn) if fp + tn else 0

    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1-score": f1,
        "False Positive Rate": fpr
    }


# 5. Evaluate possible severity thresholds

def tune_threshold(dataset, correlated):

    results = []

    thresholds = sorted(
        correlated["final_severity"].unique()
    )

    # Include the option of rejecting all alerts

    thresholds.append(
        max(thresholds, default=0) + 0.5
    )

    for threshold in thresholds:

        selected = correlated[
            correlated["final_severity"] >= threshold
        ]

        metrics = evaluate_predictions(
            dataset,
            selected["flow_id"]
        )

        results.append({
            "Threshold": threshold,
            "Selected Alerts": len(selected),
            **metrics
        })

    results_df = pd.DataFrame(results)

    # Select highest F1-score.
    # Use recall and then lower threshold as tie-breakers.

    best = results_df.sort_values(
        by=["F1-score", "Recall", "Threshold"],
        ascending=[False, False, True]
    ).iloc[0]

    return float(best["Threshold"]), results_df


# 6. Display metrics

def print_metrics(title, metrics):

    print("\n" + title)
    print("-" * 45)

    for key, value in metrics.items():

        if key in ["TP", "FP", "FN", "TN"]:
            print(f"{key}: {value}")

        else:
            print(f"{key}: {value * 100:.2f}%")


# 7. Main program

def main():

    dataset = pd.read_csv(TUNING_FILE)

    alerts = pd.read_csv(INPUT_FILE)

    print("Total tuning flows:", len(dataset))

    print("Total raw engine alerts:", len(alerts))

    # Generate correlated alerts

    correlated = correlate_alerts(alerts)

    correlated.to_csv(
        ALERTS_DIR / "tuning_correlated_alerts.csv",
        index=False
    )

    print("Total correlated alerts:", len(correlated))

    print("\nENGINE AGREEMENT DISTRIBUTION")

    print(
        correlated["engine_count"].value_counts().sort_index()
    )

    print("\nSEVERITY DISTRIBUTION")

    print(correlated["severity_level"].value_counts())

    # Measure deduplication

    dedup_reduction = (
        (len(alerts) - len(correlated)) /
        len(alerts) * 100
        if len(alerts) else 0
    )

    print(
        "\nDeduplication reduction:",
        round(dedup_reduction, 2), "%"
    )

    # Select best threshold using tuning data only

    threshold, threshold_results = tune_threshold(
        dataset,
        correlated
    )

    threshold_results.to_csv(
        ALERTS_DIR / "tuning_threshold_sweep.csv",
        index=False
    )

    print("\nTHRESHOLD EVALUATION")

    print(
        threshold_results[
            [
                "Threshold",
                "Selected Alerts",
                "TP",
                "FP",
                "FN",
                "F1-score"
            ]
        ].round(4).to_string(index=False)
    )

    print("\nSelected severity threshold:", threshold)

    # Apply the selected threshold

    prioritized = correlated[
        correlated["final_severity"] >= threshold
    ].copy()

    prioritized.to_csv(
        ALERTS_DIR / "tuning_prioritized_alerts.csv",
        index=False
    )

    # Save configuration for independent testing

    config = {
        "agreement_bonus": AGREEMENT_BONUS,
        "severity_threshold": threshold,
        "selection_metric": "F1-score",
        "selected_using": "tuning_dataset"
    }

    with open(
        ALERTS_DIR / "correlation_config.json", "w"
    ) as file:

        json.dump(config, file, indent=4)

    # Evaluate detection configurations

    baseline = evaluate_predictions(
        dataset,
        alerts["flow_id"]
    )

    proposed = evaluate_predictions(
        dataset,
        prioritized["flow_id"]
    )

    print_metrics("UNCORRELATED ENGINE UNION", baseline)

    print_metrics("CORRELATED AND PRIORITIZED", proposed)

    comparison = []

    # Include individual engines for fair comparison

    for engine in [
        "Snort-like",
        "Suricata-like",
        "Zeek-like"
    ]:

        engine_alerts = alerts[
            alerts["engine"] == engine
        ]

        comparison.append({
            "System": engine,
            **evaluate_predictions(
                dataset,
                engine_alerts["flow_id"]
            )
        })

    comparison.append({
        "System": "Uncorrelated Engine Union",
        **baseline
    })

    comparison.append({
        "System": "Correlated and Prioritized",
        **proposed
    })

    pd.DataFrame(comparison).to_csv(
        ALERTS_DIR / "tuning_comparison.csv",
        index=False
    )

    # Overall alert event reduction

    overall_reduction = (
        (len(alerts) - len(prioritized)) /
        len(alerts) * 100
        if len(alerts) else 0
    )

    print("\nFINAL ALERT SUMMARY")
    print("-" * 45)

    print("Raw engine alerts:", len(alerts))
    print("Correlated alerts:", len(correlated))
    print("Prioritized alerts:", len(prioritized))

    print(
        "Overall alert event reduction:",
        round(overall_reduction, 2), "%"
    )

    print("\nSTEP 4 COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()