import json
import hashlib

from database import get_db_connection

from data_service import load_evaluation, load_alerts


# =============================================
# 1. LOAD EVALUATION RESULTS
# =============================================

def import_evaluation():

    evaluation = load_evaluation()

    alerts_by_stage = {

        stage: load_alerts(stage)

        for stage in [
            "raw",
            "correlated",
            "prioritized"
        ]

    }

    return store_evaluation(
        evaluation,
        alerts_by_stage
    )


def store_evaluation(evaluation, alerts_by_stage):

    summary = evaluation["summary"]
    # Verify alert counts before importing

    for stage, key in [
        ("raw", "raw_alerts"),
        ("correlated", "correlated_alerts"),
        ("prioritized", "prioritized_alerts")
    ]:

        if len(alerts_by_stage[stage]) != summary[key]:

            raise ValueError(
                "Inconsistent evaluation files!"
            )


    # =========================================
    # 2. GENERATE UNIQUE RUN FINGERPRINT
    # =========================================

    fingerprint_data = json.dumps(
        {
            "evaluation": evaluation,
            "alerts": alerts_by_stage
        },
        sort_keys=True,
        allow_nan=False
    )

    fingerprint = hashlib.sha256(
        fingerprint_data.encode("utf-8")
    ).hexdigest()


    connection = get_db_connection()

    cursor = connection.cursor(dictionary=True)

    try:

        # =====================================
        # 3. CHECK FOR EXISTING ANALYSIS RUN
        # =====================================

        cursor.execute(
            """
            SELECT id
            FROM analysis_runs
            WHERE fingerprint = %s
            """,
            (fingerprint,)
        )

        existing = cursor.fetchone()

        if existing:

            print("Evaluation already imported.")

            return existing["id"]


        # =====================================
        # 4. CREATE ANALYSIS RUN
        # =====================================

        cursor.execute(
            """
            INSERT INTO analysis_runs (
                fingerprint,
                imported_at,
                summary_json
            )

            VALUES (%s, UTC_TIMESTAMP(6), %s)
            """,
            (
                fingerprint,
                json.dumps(summary)
            )
        )

        run_id = cursor.lastrowid


        # =====================================
        # 5. INSERT EVALUATION METRICS
        # =====================================

        metric_records = [

            (
                run_id,
                metric["System"],
                metric["Accuracy"],
                metric["Precision"],
                metric["Recall"],
                metric["F1-score"],
                metric["False Positive Rate"],
                metric["TP"],
                metric["FP"],
                metric["FN"],
                metric["TN"],
                metric["Alert Count"],
                metric["Detected Flows"]
            )

            for metric in evaluation["metrics"]
        ]

        cursor.executemany(
            """
            INSERT INTO evaluation_metrics (
                run_id,
                system_name,
                accuracy,
                precision_value,
                recall_value,
                f1_score,
                false_positive_rate,
                tp, fp, fn, tn,
                alert_count,
                detected_flows
            )

            VALUES (
                %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s
            )
            """,
            metric_records
        )


        # =====================================
        # 6. INSERT CATEGORY STATISTICS
        # =====================================

        category_records = [

            (
                run_id,
                category["category"],
                category["Total_Flows"],
                category["Baseline_Detected"],
                category["Proposed_Detected"],
                category["Proposed_Flagged_Percentage"]
            )

            for category in evaluation["categories"]
        ]

        cursor.executemany(
            """
            INSERT INTO category_statistics (
                run_id,
                category,
                total_flows,
                baseline_detected,
                proposed_detected,
                flagged_percentage
            )

            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            category_records
        )


        # =====================================
        # 7. INSERT ALERT RECORDS
        # =====================================

        alert_records = []

        for stage, alerts in alerts_by_stage.items():

            for position, alert in enumerate(alerts):

                severity = alert.get(
                    "final_severity",
                    alert.get("severity")
                )

                alert_records.append(
                    (
                        run_id,
                        stage,
                        position,
                        str(alert["flow_id"]),
                        int(alert["dst_port"]),
                        float(severity),
                        json.dumps(alert)
                    )
                )

        if alert_records:

            cursor.executemany(
                """
                INSERT INTO alert_records (
                    run_id,
                    stage,
                    sequence_no,
                    flow_id,
                    destination_port,
                    severity,
                    payload_json
                )

                VALUES (
                    %s, %s, %s, %s, %s, %s, %s
                )
                """,
                alert_records
            )


        # Save all records together

        connection.commit()

        print("Evaluation imported successfully!")

        return run_id


    except Exception:

        connection.rollback()

        raise


    finally:

        cursor.close()

        connection.close()


# =============================================
# 8. VERIFY DATABASE RESULTS
# =============================================

def verify_database(run_id):

    connection = get_db_connection()

    cursor = connection.cursor(dictionary=True)

    try:

        print("\n" + "=" * 45)

        print("MYSQL DATABASE VERIFICATION")

        print("=" * 45)

        print("Analysis run ID:", run_id)


        for table in [
            "evaluation_metrics",
            "category_statistics",
            "alert_records"
        ]:

            cursor.execute(
                f"""
                SELECT COUNT(*) AS total
                FROM {table}
                WHERE run_id = %s
                """,
                (run_id,)
            )

            result = cursor.fetchone()

            print(f"{table}: {result['total']}")


        print("\nALERT DISTRIBUTION")

        cursor.execute(
            """
            SELECT stage, COUNT(*) AS total
            FROM alert_records
            WHERE run_id = %s
            GROUP BY stage
            """,
            (run_id,)
        )

        for row in cursor.fetchall():

            print(f"{row['stage']}: {row['total']}")


        print("\nPROPOSED SYSTEM PERFORMANCE")

        cursor.execute(
            """
            SELECT
                accuracy,
                precision_value,
                recall_value,
                f1_score,
                false_positive_rate

            FROM evaluation_metrics

            WHERE run_id = %s

            AND system_name = %s
            """,
            (run_id, "Proposed System")
        )

        result = cursor.fetchone()

        if result:

            print(f"Accuracy: {result['accuracy']:.2%}")

            print(
                f"Precision: {result['precision_value']:.2%}"
            )

            print(
                f"Recall: {result['recall_value']:.2%}"
            )

            print(f"F1-score: {result['f1_score']:.2%}")

            print(
                "False Positive Rate:",
                f"{result['false_positive_rate']:.2%}"
            )


    finally:

        cursor.close()

        connection.close()


# =============================================
# 9. MAIN EXECUTION
# =============================================

if __name__ == "__main__":

    run_id = import_evaluation()

    verify_database(run_id)

    print("\nMYSQL DATA IMPORT COMPLETED SUCCESSFULLY!")