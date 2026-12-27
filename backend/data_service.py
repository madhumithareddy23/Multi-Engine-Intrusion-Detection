import json
from pathlib import Path

import pandas as pd


# Root project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Upgraded detection results
ALERTS_DIR = BASE_DIR / "alerts_v2"


ALERT_FILES = {
    "raw": "test_engine_alerts.csv",
    "correlated": "test_correlated_alerts.csv",
    "prioritized": "test_prioritized_alerts.csv"
}


def read_records(filename):

    path = ALERTS_DIR / filename

    if not path.is_file():
        raise FileNotFoundError(filename)

    df = pd.read_csv(path)

    return json.loads(
        df.to_json(orient="records")
    )


def load_summary():

    path = ALERTS_DIR / "test_run_summary.json"

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def load_metrics():

    return read_records(
        "final_results_summary.csv"
    )


def load_categories():

    return read_records(
        "test_category_summary.csv"
    )


def load_alerts(stage="prioritized"):

    if stage not in ALERT_FILES:
        raise ValueError("Invalid alert stage")

    return read_records(
        ALERT_FILES[stage]
    )


def load_evaluation():

    summary = load_summary()

    metrics = load_metrics()

    categories = load_categories()

    # Verify that generated files are consistent.

    for stage, key in [
        ("raw", "raw_alerts"),
        ("correlated", "correlated_alerts"),
        ("prioritized", "prioritized_alerts")
    ]:

        if len(load_alerts(stage)) != summary[key]:

            raise ValueError(
                "Evaluation files are inconsistent"
            )

    return {
        "summary": summary,
        "metrics": metrics,
        "categories": categories
    }