import io
import sys
import json
import re
import hashlib

from pathlib import Path

import numpy as np
import pandas as pd

from flask import Blueprint, request, jsonify, current_app

from werkzeug.utils import secure_filename

from mysql.connector import Error as MySQLError

from import_evaluation import store_evaluation


# =============================================
# 1. PROJECT CONFIGURATION
# =============================================

BASE_DIR = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(BASE_DIR))

from enrich_experiment import ALL_FEATURES

from step3_detection import run_detection

from step4_correlation import (
    correlate_alerts,
    evaluate_predictions,
    AGREEMENT_BONUS
)


ALERTS_DIR = BASE_DIR / "alerts_v2"

MAX_FILE_SIZE = 10 * 1024 * 1024

MAX_ROWS = 5000


upload_api = Blueprint(
    "upload_api",
    __name__,
    url_prefix="/api/v2"
)


# =============================================
# 2. STANDARDIZE GENUINE LABELS
# =============================================

def normalize_label(value):

    label = re.sub(
        r"[^A-Z0-9]+",
        " ",
        str(value).strip().upper()
    ).strip()

    mapping = {

        "BENIGN": "BENIGN",

        "PORTSCAN": "PORTSCAN",

        "PORT SCAN": "PORTSCAN",

        "WEB ATTACK BRUTE FORCE": "WEB_BRUTE_FORCE",

        "WEB BRUTE FORCE": "WEB_BRUTE_FORCE",

        "WEB ATTACK XSS": "WEB_XSS",

        "WEB XSS": "WEB_XSS",

        "WEB ATTACK SQL INJECTION": "WEB_SQL_INJECTION",

        "WEB SQL INJECTION": "WEB_SQL_INJECTION"

    }

    if label not in mapping:

        raise ValueError(
            "Unsupported or missing ground-truth label"
        )

    return mapping[label]


# =============================================
# 3. VALIDATE AND PREPARE CSV DATA
# =============================================

def prepare_dataset(file_bytes):

    try:

        uploaded_df = pd.read_csv(

            io.BytesIO(file_bytes),

            encoding="utf-8-sig",

            encoding_errors="replace",

            nrows=MAX_ROWS + 1

        )

    except (pd.errors.ParserError, pd.errors.EmptyDataError):

        raise ValueError("Invalid or empty CSV file")


    if uploaded_df.empty:

        raise ValueError("The CSV contains no network flows")


    if len(uploaded_df) > MAX_ROWS:

        raise ValueError(
            f"Maximum supported rows: {MAX_ROWS}"
        )


    uploaded_df.columns = (

        uploaded_df.columns.str.strip()

    )

    if uploaded_df.columns.duplicated().any():

        raise ValueError("Duplicate column names")


    missing = [

        feature

        for feature in ALL_FEATURES

        if feature not in uploaded_df.columns

    ]

    if missing:

        raise ValueError(
            "Missing required features: "
            + ", ".join(missing)
        )


    dataset = uploaded_df[
        list(ALL_FEATURES)
    ].apply(
        pd.to_numeric,
        errors="coerce"
    )


    if not np.isfinite(
        dataset.to_numpy(dtype=float)
    ).all():

        raise ValueError(
            "Features contain missing or infinite values"
        )


    ports = dataset["Destination Port"]

    if not (
        ports.between(0, 65535)
        & (ports % 1 == 0)
    ).all():

        raise ValueError("Invalid destination port values")


    file_hash = hashlib.sha256(
        file_bytes
    ).hexdigest()

    dataset["flow_id"] = [

        f"upload:{file_hash[:20]}:{i}"

        for i in range(len(dataset))

    ]


    # Preserve genuine labels only if supplied

    if "Label" in uploaded_df.columns:

        dataset["category"] = (
            uploaded_df["Label"].apply(normalize_label)
        )

        dataset["GT"] = (
            dataset["category"] != "BENIGN"
        ).astype(int)


    return dataset, file_hash


# =============================================
# 4. LOAD FIXED DETECTION CONFIGURATION
# =============================================

def load_configuration():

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

        raise ValueError(
            "Invalid calibration configuration"
        )

    if float(config["agreement_bonus"]) != AGREEMENT_BONUS:

        raise ValueError(
            "Agreement bonus configuration mismatch"
        )


    return thresholds, float(
        config["severity_threshold"]
    )


# =============================================
# 5. CONVERT DATAFRAME TO JSON RECORDS
# =============================================

def records(frame):

    return json.loads(
        frame.to_json(orient="records")
    )


# =============================================
# 6. CALCULATE METRICS WHEN LABELS EXIST
# =============================================

def build_metrics(dataset, raw, prioritized):

    systems = {

        "Snort-like":
            raw[raw["engine"] == "Snort-like"],

        "Suricata-like":
            raw[raw["engine"] == "Suricata-like"],

        "Zeek-like":
            raw[raw["engine"] == "Zeek-like"],

        "Uncorrelated Engine Union":
            raw,

        "Proposed System":
            prioritized

    }

    results = []

    for name, alerts in systems.items():

        ids = set(alerts["flow_id"])

        metrics = evaluate_predictions(
            dataset,
            ids
        )

        results.append({

            "System": name,

            **metrics,

            "Alert Count": len(alerts),

            "Detected Flows": len(ids)

        })

    return records(pd.DataFrame(results))


# =============================================
# 7. CATEGORY-WISE ANALYSIS
# =============================================

def build_categories(dataset, raw, prioritized):

    baseline_ids = set(raw["flow_id"])

    proposed_ids = set(prioritized["flow_id"])

    results = []

    for category, subset in dataset.groupby("category"):

        total = len(subset)

        baseline_count = int(
            subset["flow_id"].isin(baseline_ids).sum()
        )

        proposed_count = int(
            subset["flow_id"].isin(proposed_ids).sum()
        )

        results.append({

            "category": category,

            "Total_Flows": total,

            "Baseline_Detected": baseline_count,

            "Proposed_Detected": proposed_count,

            "Proposed_Flagged_Percentage": round(
                proposed_count / total * 100, 2
            )

        })

    return results


# =============================================
# 8. MAIN DATASET ANALYSIS
# =============================================

def analyze_dataset(
    dataset,
    file_hash,
    filename,
    thresholds,
    severity_threshold
):

    detection_input = dataset[
        ["flow_id"] + list(ALL_FEATURES)
    ].copy()


    raw = run_detection(
        detection_input,
        thresholds
    )

    correlated = correlate_alerts(raw)

    prioritized = correlated[

        correlated["final_severity"]
        >= severity_threshold

    ].copy()


    raw_count = len(raw)

    correlated_count = len(correlated)

    prioritized_count = len(prioritized)


    has_labels = "GT" in dataset.columns

    metrics = []

    categories = []

    if has_labels:

        metrics = build_metrics(
            dataset,
            raw,
            prioritized
        )

        categories = build_categories(
            dataset,
            raw,
            prioritized
        )


    summary = {

        "evaluation_type": (
            "Uploaded dataset - labeled"
            if has_labels
            else "Uploaded dataset - unlabeled"
        ),

        "dataset_name": filename,

        "input_sha256": file_hash,

        "total_flows": len(dataset),

        "metrics_available": has_labels,

        "benign_flows": (
            int((dataset["GT"] == 0).sum())
            if has_labels else None
        ),

        "attack_flows": (
            int((dataset["GT"] == 1).sum())
            if has_labels else None
        ),

        "severity_threshold": severity_threshold,

        "agreement_bonus": AGREEMENT_BONUS,

        "engine_thresholds": thresholds,

        "raw_alerts": raw_count,

        "correlated_alerts": correlated_count,

        "prioritized_alerts": prioritized_count,

        "deduplication_reduction": round(
            (raw_count - correlated_count)
            / raw_count * 100, 2
        ) if raw_count else 0,

        "overall_alert_reduction": round(
            (raw_count - prioritized_count)
            / raw_count * 100, 2
        ) if raw_count else 0

    }


    evaluation = {

        "summary": summary,

        "metrics": metrics,

        "categories": categories

    }


    alerts_by_stage = {

        "raw": records(raw),

        "correlated": records(correlated),

        "prioritized": records(prioritized)

    }


    run_id = store_evaluation(
        evaluation,
        alerts_by_stage
    )


    return {

        "status": "success",

        "run_id": run_id,

        "summary": summary

    }


# =============================================
# 9. UPLOAD REST API
# =============================================

@upload_api.route("/upload", methods=["POST"])
def upload_dataset():

    uploaded_file = request.files.get("file")

    if uploaded_file is None:

        return jsonify({
            "error": "CSV file is required"
        }), 400


    filename = secure_filename(
        uploaded_file.filename or ""
    )

    if not filename.lower().endswith(".csv"):

        return jsonify({
            "error": "Only CSV files are supported"
        }), 400


    file_bytes = uploaded_file.read(
        MAX_FILE_SIZE + 1
    )

    if len(file_bytes) > MAX_FILE_SIZE:

        return jsonify({
            "error": "File exceeds the 10 MB limit"
        }), 413


    try:

        dataset, file_hash = prepare_dataset(
            file_bytes
        )

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400


    try:

        thresholds, severity_threshold = (
            load_configuration()
        )

    except (OSError, ValueError, KeyError):

        return jsonify({
            "error": "Detection configuration unavailable"
        }), 503


    try:

        result = analyze_dataset(
            dataset,
            file_hash,
            filename,
            thresholds,
            severity_threshold
        )

        return jsonify(result)

    except MySQLError:

        current_app.logger.exception(
            "Unable to store uploaded analysis"
        )

        return jsonify({
            "error": "Database operation failed"
        }), 503