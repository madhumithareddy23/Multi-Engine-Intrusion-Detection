from pathlib import Path
import json

import pandas as pd
import numpy as np

# 1. Project paths

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = (
    BASE_DIR / "processed_data_v2" /
    "experiment" / "tuning.csv"
)

OUTPUT_DIR = BASE_DIR / "alerts_v2"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std"
]

ALERT_COLUMNS = [
    "flow_id",
    "engine",
    "rule",
    "dst_port",
    "severity",
    "evidence"
]


# 2. Build normal traffic baseline

def calculate_thresholds(dataset):

    benign = dataset[dataset["GT"] == 0]

    if benign.empty:
        raise ValueError("No benign flows for baseline calibration")

    # Select benign flows eligible for packet-rate detection

    packet_baseline = benign[
        benign["Total Fwd Packets"] >= 5
    ]

    # Select benign flows eligible for byte-rate detection

    byte_baseline = benign[
        benign["Total Length of Fwd Packets"] >= 1024
    ]

    if len(packet_baseline) < 10:
        raise ValueError("Insufficient packet-rate baseline records")

    if len(byte_baseline) < 10:
        raise ValueError("Insufficient byte-rate baseline records")

    print("\nBASELINE CALIBRATION")
    print("Total benign flows:", len(benign))
    print("Packet-rate baseline:", len(packet_baseline))
    print("Byte-rate baseline:", len(byte_baseline))

    thresholds = {
        "packet_rate_high": float(
            packet_baseline["Flow Packets/s"].quantile(0.95)
        ),

        "byte_rate_high": float(
            byte_baseline["Flow Bytes/s"].quantile(0.95)
        ),

        "duration_low": float(
            benign["Flow Duration"].quantile(0.05)
        ),

        "duration_high": float(
            benign["Flow Duration"].quantile(0.95)
        ),

        "iat_mean_low": float(
            benign["Flow IAT Mean"].quantile(0.05)
        ),

        "iat_mean_high": float(
            benign["Flow IAT Mean"].quantile(0.95)
        ),

        "iat_std_high": float(
            benign["Flow IAT Std"].quantile(0.95)
        )
    }

    return thresholds


# 3. Create standardized alert

def create_alert(row, engine, rule, severity, evidence):

    return {
        "flow_id": row["flow_id"],
        "engine": engine,
        "rule": rule,
        "dst_port": int(row["Destination Port"]),
        "severity": severity,
        "evidence": evidence
    }


# 4. Snort-like engine

def snort_detection(row):

    alerts = []

    port = row["Destination Port"]
    packets = row["Total Fwd Packets"]
    total_bytes = row["Total Length of Fwd Packets"]
    duration = row["Flow Duration"]

    avg_packet_size = (
        total_bytes / packets if packets > 0 else 0
    )

    # Rule 1: Short, empty network flow

    if (
        1 <= packets <= 2
        and total_bytes == 0
        and duration <= 10000
    ):

        alerts.append(create_alert(
            row,
            "Snort-like",
            "SHORT_EMPTY_FLOW",
            3,
            f"Packets={packets}, "
            f"Bytes={total_bytes}, "
            f"Duration={duration}"
        ))

    # Rule 2: Small-packet pattern on common web ports

    if (
        port in [80, 443, 8080, 8443]
        and packets >= 6
        and 0 < avg_packet_size <= 100
    ):

        alerts.append(create_alert(
            row,
            "Snort-like",
            "WEB_SMALL_PACKET_PATTERN",
            2,
            f"Web port={port}, "
            f"Packets={packets}, "
            f"Average forward bytes={avg_packet_size:.2f}"
        ))

    return alerts


# 5. Suricata-like engine

def suricata_detection(row, thresholds):

    alerts = []

    packet_rate = row["Flow Packets/s"]
    byte_rate = row["Flow Bytes/s"]
    packets = row["Total Fwd Packets"]
    total_bytes = row["Total Length of Fwd Packets"]

    # Rule 1: Abnormally high packet transmission rate

    if (
        packet_rate > thresholds["packet_rate_high"]
        and packets >= 5
    ):

        alerts.append(create_alert(
            row,
            "Suricata-like",
            "HIGH_PACKET_RATE",
            3,
            f"Packet rate={packet_rate:.2f}, "
            f"Threshold={thresholds['packet_rate_high']:.2f}"
        ))

    # Rule 2: Abnormally high byte transmission rate

    if (
        byte_rate > thresholds["byte_rate_high"]
        and total_bytes >= 1024
    ):

        alerts.append(create_alert(
            row,
            "Suricata-like",
            "HIGH_BYTE_RATE",
            3,
            f"Byte rate={byte_rate:.2f}, "
            f"Threshold={thresholds['byte_rate_high']:.2f}"
        ))

    return alerts


# 6. Zeek-like engine

def zeek_detection(row, thresholds):

    alerts = []

    duration = row["Flow Duration"]
    iat_mean = row["Flow IAT Mean"]
    iat_std = row["Flow IAT Std"]

    # Rule 1: Unusually short timing behavior

    if (
        duration <= thresholds["duration_low"]
        and iat_mean <= thresholds["iat_mean_low"]
    ):

        alerts.append(create_alert(
            row,
            "Zeek-like",
            "UNUSUALLY_SHORT_TIMING",
            2,
            f"Duration={duration}, "
            f"IAT Mean={iat_mean:.2f}"
        ))

    # Rule 2: Unusually long gaps in long flows

    if (
        duration > thresholds["duration_high"]
        and iat_mean > thresholds["iat_mean_high"]
    ):

        alerts.append(create_alert(
            row,
            "Zeek-like",
            "LONG_GAP_TIMING",
            2,
            f"Duration={duration}, "
            f"IAT Mean={iat_mean:.2f}"
        ))

    # Rule 3: Irregular packet arrival behavior

    if (
        iat_mean > 0
        and iat_std > thresholds["iat_std_high"]
        and (iat_std / iat_mean) > 1.5
    ):

        alerts.append(create_alert(
            row,
            "Zeek-like",
            "IRREGULAR_IAT",
            2,
            f"IAT Std={iat_std:.2f}, "
            f"Variation ratio={iat_std / iat_mean:.2f}"
        ))

    return alerts


# 7. Execute all detection engines

def run_detection(dataset, thresholds):

    # Detection receives features only, not ground truth

    flows = dataset[["flow_id"] + FEATURES].copy()

    if not flows["flow_id"].is_unique:
        raise ValueError("Duplicate flow identifiers found")

    if not np.isfinite(
        flows[FEATURES].to_numpy(dtype=float)
    ).all():
        raise ValueError("Invalid numerical features found")

    all_alerts = []

    for _, row in flows.iterrows():

        all_alerts.extend(snort_detection(row))
        all_alerts.extend(suricata_detection(row, thresholds))
        all_alerts.extend(zeek_detection(row, thresholds))

    return pd.DataFrame(
        all_alerts,
        columns=ALERT_COLUMNS
    )


# 8. Main program

def main():

    dataset = pd.read_csv(INPUT_FILE)

    print("Total tuning flows:", len(dataset))

    thresholds = calculate_thresholds(dataset)

    # Save calibrated thresholds for later testing

    with open(
        OUTPUT_DIR / "engine_thresholds.json",
        "w"
    ) as file:

        json.dump(thresholds, file, indent=4)

    print("\nNORMAL TRAFFIC BASELINE")
    print("-" * 40)

    for name, value in thresholds.items():
        print(f"{name}: {value:.2f}")

    # Generate detection alerts

    alerts_df = run_detection(dataset, thresholds)

    alerts_df.to_csv(
        OUTPUT_DIR / "tuning_engine_alerts.csv",
        index=False
    )

    # Results

    print("\nENGINE-WISE ALERT DISTRIBUTION")
    print("-" * 40)

    counts = alerts_df["engine"].value_counts().reindex(
        ["Snort-like", "Suricata-like", "Zeek-like"],
        fill_value=0
    )

    print(counts)

    print("\nRULE-WISE ALERT DISTRIBUTION")
    print("-" * 40)

    print(alerts_df["rule"].value_counts())

    print("\nTotal raw alerts:", len(alerts_df))

    print(
        "Unique flagged flows:",
        alerts_df["flow_id"].nunique()
    )

    print("\nAlert preview:")
    print(alerts_df.head())
    print("\nENGINE DETECTION DIAGNOSTICS")
    print("-" * 40)

    for engine in ["Snort-like", "Suricata-like", "Zeek-like"]:

        engine_ids = alerts_df.loc[
            alerts_df["engine"] == engine,
            "flow_id"
        ].unique()

        flagged = dataset[
            dataset["flow_id"].isin(engine_ids)
        ]

        tp = (flagged["GT"] == 1).sum()
        fp = (flagged["GT"] == 0).sum()

        print(f"\n{engine}")
        print("Unique flagged flows:", len(flagged))
        print("True positives:", tp)
        print("False positives:", fp)

    print("\nCATEGORY-WISE DETECTION")
    print("-" * 40)

    detected_ids = alerts_df["flow_id"].unique()

    diagnostic_df = dataset.copy()

    diagnostic_df["Detected"] = diagnostic_df[
        "flow_id"
    ].isin(detected_ids).astype(int)

    category_summary = diagnostic_df.groupby(
        "category"
    ).agg(
        Total_Flows=("flow_id", "count"),
        Detected_Flows=("Detected", "sum")
    )

    category_summary["Flagged_Percentage"] = (
        category_summary["Detected_Flows"] /
        category_summary["Total_Flows"] * 100
    ).round(2)

    print(category_summary)

    print("\nMULTI-ENGINE DETECTION COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()