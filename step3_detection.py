from pathlib import Path
import json

import pandas as pd
import numpy as np

from enrich_experiment import ALL_FEATURES

# 1. Project configuration

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = (
    BASE_DIR / "processed_data_v2" /
    "experiment" / "tuning_enriched.csv"
)

OUTPUT_DIR = BASE_DIR / "alerts_v2"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

ALERT_COLUMNS = [
    "flow_id",
    "engine",
    "rule",
    "dst_port",
    "severity",
    "evidence"
]


# 2. Prepare detection features

def prepare_features(dataset):

    flows = dataset[["flow_id"] + ALL_FEATURES].copy()

    if not flows["flow_id"].is_unique:
        raise ValueError("Duplicate flow IDs found")

    if not np.isfinite(
        flows[ALL_FEATURES].to_numpy(dtype=float)
    ).all():
        raise ValueError("Invalid numerical features")

    flows["total_packets"] = (
        flows["Total Fwd Packets"] +
        flows["Total Backward Packets"]
    )

    flows["total_bytes"] = (
        flows["Total Length of Fwd Packets"] +
        flows["Total Length of Bwd Packets"]
    )

    return flows


# 3. Calculate benign baseline thresholds

def calculate_thresholds(dataset):

    flows = prepare_features(dataset)

    benign = flows.loc[dataset["GT"] == 0]

    packet_baseline = benign[
        benign["total_packets"] >= 5
    ]

    byte_baseline = benign[
        benign["total_bytes"] >= 1024
    ]

    sparse_baseline = benign[
        benign["total_packets"].between(2, 8) &
        benign["total_bytes"].eq(0)
    ]

    if min(
        len(packet_baseline),
        len(byte_baseline),
        len(sparse_baseline)
    ) < 10:
        raise ValueError("Insufficient baseline records")

    return {
        "packet_rate_high": float(
            packet_baseline["Flow Packets/s"].quantile(0.95)
        ),

        "byte_rate_high": float(
            byte_baseline["Flow Bytes/s"].quantile(0.95)
        ),

        "duration_low": float(
            benign["Flow Duration"].quantile(0.10)
        ),

        "iat_mean_low": float(
            benign["Flow IAT Mean"].quantile(0.10)
        ),

        "sparse_iat_high": float(
            sparse_baseline["Flow IAT Mean"].quantile(0.95)
        )
    }


# 4. Snort-like detection rules

def snort_detection(f):

    web_ports = f["Destination Port"].isin(
        [80, 443, 8080, 8443]
    )

    flags = (
        f["PSH Flag Count"] +
        f["SYN Flag Count"] +
        f["RST Flag Count"]
    ) > 0

    web_empty = (
        web_ports &
        f["total_packets"].between(2, 8) &
        f["total_bytes"].eq(0) &
        f["Total Backward Packets"].ge(1)
    )

    probe_like = (
        f["Total Fwd Packets"].between(1, 2) &
        f["Total Backward Packets"].between(1, 2) &
        f["Total Length of Fwd Packets"].le(8) &
        f["Total Length of Bwd Packets"].le(32) &
        flags
    )

    return [
        (
            "WEB_EMPTY_EXCHANGE",
            2,
            web_empty,
            "Web-service flow with no data transfer"
        ),
        (
            "PROBE_LIKE_EXCHANGE",
            3,
            probe_like,
            "Small bidirectional exchange with TCP flags"
        )
    ]


# 5. Suricata-like detection rules

def suricata_detection(f, thresholds):

    rapid_small = (
        f["total_packets"].between(2, 4) &
        f["total_bytes"].le(32) &
        f["Flow Packets/s"].ge(10000) &
        f["Total Backward Packets"].ge(1)
    )

    slow_empty = (
        f["total_packets"].between(2, 8) &
        f["total_bytes"].eq(0) &
        f["Flow Packets/s"].le(2) &
        f["Flow Duration"].ge(1000000) &
        f["Total Backward Packets"].ge(1)
    )

    high_volume = (
        f["Flow Packets/s"].gt(
            thresholds["packet_rate_high"]
        ) &
        f["Flow Bytes/s"].gt(
            thresholds["byte_rate_high"]
        ) &
        f["total_packets"].ge(5) &
        f["total_bytes"].ge(1024)
    )

    return [
        (
            "RAPID_SMALL_EXCHANGE",
            2,
            rapid_small,
            "High packet rate with very low traffic volume"
        ),
        (
            "SLOW_EMPTY_EXCHANGE",
            2,
            slow_empty,
            "Slow network exchange without data transfer"
        ),
        (
            "HIGH_RATE_VOLUME",
            1,
            high_volume,
            "Packet and byte rates exceed normal baseline"
        )
    ]


# 6. Zeek-like behavioral rules

def zeek_detection(f, thresholds):

    short_timing = (
        f["Flow Duration"].le(
            thresholds["duration_low"]
        ) &
        f["Flow IAT Mean"].le(
            thresholds["iat_mean_low"]
        ) &
        f["total_packets"].between(2, 4) &
        f["total_bytes"].le(32)
    )

    long_gap = (
        f["total_packets"].between(2, 8) &
        f["total_bytes"].eq(0) &
        f["Flow Duration"].ge(1000000) &
        f["Flow IAT Mean"].gt(
            thresholds["sparse_iat_high"]
        )
    )

    return [
        (
            "SHORT_TIMING_SMALL_FLOW",
            2,
            short_timing,
            "Unusually short timing and limited data"
        ),
        (
            "LONG_GAP_EMPTY_FLOW",
            2,
            long_gap,
            "Empty flow with unusually large arrival gaps"
        )
    ]


# 7. Generate standardized alerts

def run_detection(dataset, thresholds):

    flows = prepare_features(dataset)

    engines = {
        "Snort-like": snort_detection(flows),

        "Suricata-like": suricata_detection(
            flows, thresholds
        ),

        "Zeek-like": zeek_detection(
            flows, thresholds
        )
    }

    alerts = []

    for engine, rules in engines.items():

        for rule, severity, mask, reason in rules:

            for _, row in flows.loc[mask].iterrows():

                evidence = (
                    f"{reason}; "
                    f"Port={int(row['Destination Port'])}, "
                    f"Packets={row['total_packets']}, "
                    f"Bytes={row['total_bytes']}, "
                    f"Rate={row['Flow Packets/s']:.2f}, "
                    f"Duration={row['Flow Duration']}, "
                    f"IAT={row['Flow IAT Mean']:.2f}"
                )

                alerts.append({
                    "flow_id": row["flow_id"],
                    "engine": engine,
                    "rule": rule,
                    "dst_port": int(row["Destination Port"]),
                    "severity": severity,
                    "evidence": evidence
                })

    return pd.DataFrame(
        alerts,
        columns=ALERT_COLUMNS
    )


# 8. Preliminary tuning diagnostics

def diagnostics(dataset, alerts):

    print("\nENGINE DETECTION DIAGNOSTICS")
    print("-" * 40)

    for engine in [
        "Snort-like",
        "Suricata-like",
        "Zeek-like"
    ]:

        ids = alerts.loc[
            alerts["engine"] == engine,
            "flow_id"
        ].unique()

        flagged = dataset[
            dataset["flow_id"].isin(ids)
        ]

        tp = (flagged["GT"] == 1).sum()
        fp = (flagged["GT"] == 0).sum()

        print(f"\n{engine}")
        print("Unique flagged flows:", len(flagged))
        print("True positives:", tp)
        print("False positives:", fp)

    # Overall tuning evaluation

    detected = dataset["flow_id"].isin(
        alerts["flow_id"]
    )

    actual = dataset["GT"].eq(1)

    tp = (detected & actual).sum()
    fp = (detected & ~actual).sum()
    fn = (~detected & actual).sum()
    tn = (~detected & ~actual).sum()

    accuracy = (tp + tn) / len(dataset)

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    print("\nOVERALL TUNING PERFORMANCE")
    print("-" * 40)

    print("TP:", tp)
    print("FP:", fp)
    print("FN:", fn)
    print("TN:", tn)

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1-score:", round(f1 * 100, 2), "%")

    result = dataset.copy()
    result["Detected"] = detected.astype(int)

    print("\nCATEGORY-WISE DETECTION")

    summary = result.groupby("category").agg(
        Total_Flows=("flow_id", "count"),
        Detected_Flows=("Detected", "sum")
    )

    print(summary)


# 9. Main program

def main():

    dataset = pd.read_csv(INPUT_FILE)

    print("Total tuning flows:", len(dataset))

    thresholds = calculate_thresholds(dataset)

    with open(
        OUTPUT_DIR / "engine_thresholds.json", "w"
    ) as file:

        json.dump(thresholds, file, indent=4)

    print("\nCALIBRATED THRESHOLDS")

    for name, value in thresholds.items():
        print(f"{name}: {value:.2f}")

    alerts = run_detection(dataset, thresholds)

    alerts.to_csv(
        OUTPUT_DIR / "tuning_engine_alerts.csv",
        index=False
    )

    print("\nENGINE-WISE ALERT DISTRIBUTION")
    print(alerts["engine"].value_counts())

    print("\nRULE-WISE ALERT DISTRIBUTION")
    print(alerts["rule"].value_counts())

    print("\nTotal raw alerts:", len(alerts))

    print(
        "Unique flagged flows:",
        alerts["flow_id"].nunique()
    )

    diagnostics(dataset, alerts)

    print("\nREFINED DETECTION COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()