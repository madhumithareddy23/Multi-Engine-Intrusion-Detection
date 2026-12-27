import json

from contextlib import contextmanager

from database import get_db_connection


# =============================================
# 1. DATABASE CURSOR MANAGEMENT
# =============================================

@contextmanager
def read_cursor():

    connection = get_db_connection()

    try:

        cursor = connection.cursor(dictionary=True)

        try:

            yield cursor

        finally:

            cursor.close()

    finally:

        connection.close()


# =============================================
# 2. SELECT AN ANALYSIS RUN
# =============================================

def get_run(cursor, run_id=None):

    if run_id is None:

        cursor.execute(
            """
            SELECT id, imported_at, summary_json

            FROM analysis_runs

            ORDER BY id DESC

            LIMIT 1
            """
        )

    else:

        cursor.execute(
            """
            SELECT id, imported_at, summary_json

            FROM analysis_runs

            WHERE id = %s
            """,
            (run_id,)
        )

    run = cursor.fetchone()

    if run is None:

        raise LookupError("Analysis run not found")

    return run


# =============================================
# 3. RETRIEVE ANALYSIS HISTORY
# =============================================

def get_analysis_runs():

    with read_cursor() as cursor:

        cursor.execute(
            """
            SELECT id, imported_at, summary_json

            FROM analysis_runs

            ORDER BY id DESC
            """
        )

        records = cursor.fetchall()

        return [

            {
                "run_id": row["id"],

                "imported_at":
                    row["imported_at"].isoformat() + "Z",

                "summary":
                    json.loads(row["summary_json"])
            }

            for row in records
        ]


# =============================================
# 4. RETRIEVE EVALUATION RESULTS
# =============================================

def get_evaluation(run_id=None):

    with read_cursor() as cursor:

        run = get_run(cursor, run_id)

        selected_id = run["id"]

        summary = json.loads(
            run["summary_json"]
        )


        # Retrieve performance metrics

        cursor.execute(
            """
            SELECT
                system_name AS `System`,
                accuracy AS `Accuracy`,
                precision_value AS `Precision`,
                recall_value AS `Recall`,
                f1_score AS `F1-score`,
                false_positive_rate AS `False Positive Rate`,
                tp AS `TP`,
                fp AS `FP`,
                fn AS `FN`,
                tn AS `TN`,
                alert_count AS `Alert Count`,
                detected_flows AS `Detected Flows`

            FROM evaluation_metrics

            WHERE run_id = %s

            ORDER BY FIELD(
                system_name,
                'Snort-like',
                'Suricata-like',
                'Zeek-like',
                'Uncorrelated Engine Union',
                'Proposed System'
            )
            """,
            (selected_id,)
        )

        metrics = cursor.fetchall()


        # Retrieve category statistics

        cursor.execute(
            """
            SELECT
                category,
                total_flows AS `Total_Flows`,
                baseline_detected AS `Baseline_Detected`,
                proposed_detected AS `Proposed_Detected`,
                flagged_percentage
                    AS `Proposed_Flagged_Percentage`

            FROM category_statistics

            WHERE run_id = %s

            ORDER BY category
            """,
            (selected_id,)
        )

        categories = cursor.fetchall()


        return {

            "source": "mysql",

            "run_id": selected_id,

            "imported_at":
                run["imported_at"].isoformat() + "Z",

            "summary": summary,

            "metrics": metrics,

            "categories": categories

        }


# =============================================
# 5. RETRIEVE ALERTS
# =============================================

def get_alerts(stage="prioritized", run_id=None):

    if stage not in [
        "raw",
        "correlated",
        "prioritized"
    ]:

        raise ValueError("Invalid alert stage")

    with read_cursor() as cursor:

        run = get_run(cursor, run_id)

        selected_id = run["id"]

        cursor.execute(
            """
            SELECT payload_json

            FROM alert_records

            WHERE run_id = %s

            AND stage = %s

            ORDER BY sequence_no
            """,
            (selected_id, stage)
        )

        records = cursor.fetchall()

        alerts = [

            json.loads(row["payload_json"])

            for row in records

        ]

        return {

            "source": "mysql",

            "run_id": selected_id,

            "stage": stage,

            "count": len(alerts),

            "alerts": alerts

        }