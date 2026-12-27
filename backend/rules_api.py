from contextlib import contextmanager

from flask import (
    Blueprint,
    jsonify,
    request,
    current_app
)

from mysql.connector import Error as MySQLError

from database import get_db_connection

from mysql_service import read_cursor, get_alerts


rules_api = Blueprint(
    "rules_api",
    __name__,
    url_prefix="/api/v2/rules"
)


# =============================================
# 1. DATABASE WRITE TRANSACTION
# =============================================

@contextmanager
def write_cursor():

    connection = get_db_connection()

    try:

        cursor = connection.cursor(dictionary=True)

        try:

            yield cursor

            connection.commit()

        except Exception:

            connection.rollback()

            raise

        finally:

            cursor.close()

    finally:

        connection.close()


# =============================================
# 2. VALIDATE CUSTOM RULE
# =============================================

def validate_rule(data):

    if not isinstance(data, dict):

        raise ValueError("Invalid rule configuration")

    name = data.get("name")

    port = data.get("destination_port")

    severity = data.get("min_severity", 3.0)

    engines = data.get("min_engines", 1)

    enabled = data.get("enabled", True)


    if not isinstance(name, str):

        raise ValueError("Rule name is required")

    name = name.strip()

    if not name or len(name) > 100:

        raise ValueError("Invalid rule name")


    if port is not None:

        if type(port) is not int or not 0 <= port <= 65535:

            raise ValueError("Invalid destination port")


    if type(severity) not in (int, float):

        raise ValueError("Invalid minimum severity")

    if not 1 <= severity <= 4:

        raise ValueError(
            "Severity must be between 1 and 4"
        )


    if type(engines) is not int or not 1 <= engines <= 3:

        raise ValueError(
            "Minimum engines must be between 1 and 3"
        )


    if type(enabled) is not bool:

        raise ValueError("Invalid enabled status")


    return (
        name,
        port,
        severity,
        engines,
        enabled
    )


# =============================================
# 3. FORMAT DATABASE RECORD
# =============================================

def format_rule(rule):

    rule["enabled"] = bool(rule["enabled"])

    rule["created_at"] = (
        rule["created_at"].isoformat() + "Z"
    )

    rule["updated_at"] = (
        rule["updated_at"].isoformat() + "Z"
    )

    return rule


def find_rule(cursor, rule_id):

    cursor.execute(
        """
        SELECT *
        FROM custom_rules
        WHERE id = %s
        """,
        (rule_id,)
    )

    rule = cursor.fetchone()

    if rule is None:

        raise LookupError("Rule not found")

    return format_rule(rule)


# =============================================
# 4. READ ALL CUSTOM RULES
# =============================================

@rules_api.route("", methods=["GET"])
def list_rules():

    with read_cursor() as cursor:

        cursor.execute(
            """
            SELECT *
            FROM custom_rules
            ORDER BY id DESC
            """
        )

        records = cursor.fetchall()

        return jsonify([

            format_rule(rule)

            for rule in records

        ])


# =============================================
# 5. CREATE CUSTOM RULE
# =============================================

@rules_api.route("", methods=["POST"])
def add_rule():

    values = validate_rule(
        request.get_json(silent=True)
    )

    with write_cursor() as cursor:

        cursor.execute(
            """
            INSERT INTO custom_rules (
                name,
                destination_port,
                min_severity,
                min_engines,
                enabled,
                created_at,
                updated_at
            )

            VALUES (
                %s, %s, %s, %s, %s,
                UTC_TIMESTAMP(6),
                UTC_TIMESTAMP(6)
            )
            """,
            values
        )

        rule = find_rule(
            cursor,
            cursor.lastrowid
        )

    return jsonify(rule), 201


# =============================================
# 6. UPDATE CUSTOM RULE
# =============================================

@rules_api.route("/<int:rule_id>", methods=["PUT"])
def update_rule(rule_id):

    values = validate_rule(
        request.get_json(silent=True)
    )

    with write_cursor() as cursor:

        cursor.execute(
            """
            UPDATE custom_rules

            SET name = %s,

                destination_port = %s,

                min_severity = %s,

                min_engines = %s,

                enabled = %s,

                updated_at = UTC_TIMESTAMP(6)

            WHERE id = %s
            """,
            values + (rule_id,)
        )

        rule = find_rule(cursor, rule_id)

    return jsonify(rule)


# =============================================
# 7. DELETE CUSTOM RULE
# =============================================

@rules_api.route("/<int:rule_id>", methods=["DELETE"])
def remove_rule(rule_id):

    with write_cursor() as cursor:

        cursor.execute(
            """
            DELETE FROM custom_rules
            WHERE id = %s
            """,
            (rule_id,)
        )

        if cursor.rowcount == 0:

            raise LookupError("Rule not found")

    return jsonify({
        "message": "Rule deleted successfully"
    })


# =============================================
# 8. EXECUTE CUSTOM RULE
# =============================================

@rules_api.route(
    "/<int:rule_id>/evaluate",
    methods=["GET"]
)
def evaluate_rule(rule_id):

    with read_cursor() as cursor:

        rule = find_rule(cursor, rule_id)

    if not rule["enabled"]:

        return jsonify({
            "error": "Rule is disabled"
        }), 409


    value = request.args.get("run_id")

    run_id = int(value) if value is not None else None

    if run_id is not None and not 1 <= run_id <= 2**64 - 1:

        raise ValueError("Invalid run ID")


    # Retrieve real correlated alerts from MySQL

    result = get_alerts(
        stage="correlated",
        run_id=run_id
    )

    matches = []

    for alert in result["alerts"]:

        port_matches = (

            rule["destination_port"] is None

            or int(alert["dst_port"])
            == rule["destination_port"]

        )

        severity_matches = (

            float(alert["final_severity"])

            >= rule["min_severity"]

        )

        engine_matches = (

            int(alert["engine_count"])

            >= rule["min_engines"]

        )

        if (
            port_matches
            and severity_matches
            and engine_matches
        ):

            matches.append(alert)


    return jsonify({

        "rule_id": rule_id,

        "rule_name": rule["name"],

        "run_id": result["run_id"],

        "scanned_alerts": len(result["alerts"]),

        "matched_count": len(matches),

        "matches": matches

    })


# =============================================
# 9. ERROR HANDLING
# =============================================

@rules_api.errorhandler(ValueError)
def validation_error(error):

    return jsonify({
        "error": str(error)
    }), 400


@rules_api.errorhandler(LookupError)
def not_found(error):

    return jsonify({
        "error": str(error)
    }), 404


@rules_api.errorhandler(MySQLError)
def database_error(error):

    current_app.logger.exception(
        "Custom rule database operation failed"
    )

    return jsonify({
        "error": "Database operation failed"
    }), 503