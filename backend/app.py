from flask import Flask, jsonify, send_file, request, send_from_directory
from flask_cors import CORS
import pandas as pd
import json
from datetime import datetime
from threading import Lock
import os
from mysql.connector import Error as MySQLError

from mysql_service import (
    get_evaluation,
    get_alerts,
    get_analysis_runs
)

from rules_api import rules_api
from upload_api import upload_api
app = Flask(__name__)
CORS(app)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
app.register_blueprint(rules_api)
app.register_blueprint(upload_api)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "data") + os.sep
DASHBOARD_DIR = os.path.abspath(
    os.path.join(BASE_DIR, "..", "dashboard")
)
# In-memory storage for custom rules
custom_rules = []
replay_lock = Lock()
replay_state = {
    "events": [],
    "cursor": 0,
    "status": "ready",
    "last_event_received": None
}

@app.route("/")
def home():
    return {"status": "Enhanced Multi-Engine IDS Backend Running"}

@app.route("/alerts")
def alerts():
    df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
    return jsonify(df.to_dict(orient="records"))

@app.route("/replay/start", methods=["POST"])
def start_replay():
    try:
        df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
        events = df.to_dict(orient="records")

        with replay_lock:
            replay_state["events"] = events
            replay_state["cursor"] = 0
            replay_state["status"] = "running" if events else "complete"
            replay_state["last_event_received"] = None

        return jsonify({"status": replay_state["status"], "total": len(events)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/replay/next")
def next_replay_event():
    with replay_lock:
        if replay_state["status"] != "running":
            return jsonify({
                "status": replay_state["status"],
                "emitted": replay_state["cursor"],
                "total": len(replay_state["events"]),
                "last_event_received": replay_state["last_event_received"]
            })

        event = replay_state["events"][replay_state["cursor"]].copy()
        event_timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        event["event_timestamp"] = event_timestamp
        replay_state["cursor"] += 1
        replay_state["last_event_received"] = event_timestamp

        if replay_state["cursor"] >= len(replay_state["events"]):
            replay_state["status"] = "complete"

        return jsonify({
            "status": replay_state["status"],
            "event": event,
            "emitted": replay_state["cursor"],
            "total": len(replay_state["events"]),
            "last_event_received": event_timestamp
        })

@app.route("/engine-alerts")
def engine_alerts():
    df = pd.read_csv(DATA_PATH + "engine_alerts.csv")
    counts = df["engine"].value_counts().to_dict()
    # Convert to list of dicts for frontend compatibility
    return jsonify([{"engine": k, "count": v} for k, v in counts.items()])

@app.route("/metrics")
def metrics():
    df = pd.read_csv(DATA_PATH + "final_results_summary.csv")
    return jsonify(df.to_dict(orient="records"))

@app.route("/severity")
def severity():
    df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
    return jsonify(df["final_severity"].value_counts().to_dict())

@app.route("/download-report")
def download_report():
    return send_file(
        DATA_PATH + "final_results_summary.csv",
        as_attachment=True
    )

# NEW ENDPOINTS FOR NETWORK TOPOLOGY
@app.route("/network-data")
def network_data():
    """Get data for network topology visualization"""
    try:
        df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
        
        nodes = []
        edges = []
        node_ids = set()
        
        for idx, row in df.iterrows():
            src_id = f"src_{idx}"
            dst_id = f"dst_{int(row['dst_port'])}"
            
            # Add source node
            if src_id not in node_ids:
                nodes.append({"id": src_id, "label": "Source", "color": "#00d4ff", "size": 25})
                node_ids.add(src_id)
            
            # Add destination node
            if dst_id not in node_ids:
                nodes.append({"id": dst_id, "label": f"Port {int(row['dst_port'])}", "color": "#00ff99", "size": 20})
                node_ids.add(dst_id)
            
            # Add edge with color based on severity
            severity = row["final_severity"]
            if severity >= 3.5:
                color = "#ff4c4c"
            elif severity >= 3:
                color = "#ff8c00"
            else:
                color = "#00ff99"
            
            edges.append({
                "from": src_id,
                "to": dst_id,
                "color": color,
                "width": min(severity * 2, 8),
                "title": f"Severity: {severity}"
            })
        
        return jsonify({"nodes": nodes, "edges": edges})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# CUSTOM RULES ENDPOINTS
@app.route("/rules", methods=["GET"])
def get_rules():
    """Get all custom rules"""
    return jsonify(custom_rules)

@app.route("/rules", methods=["POST"])
def create_rule():
    """Create a new custom rule"""
    rule = request.json
    rule["id"] = len(custom_rules) + 1
    rule["created_at"] = datetime.now().isoformat()
    rule["triggered_count"] = 0
    custom_rules.append(rule)
    return jsonify({"status": "success", "rule": rule}), 201

@app.route("/rules/<int:rule_id>", methods=["DELETE"])
def delete_rule(rule_id):
    """Delete a custom rule"""
    global custom_rules
    custom_rules = [r for r in custom_rules if r.get("id") != rule_id]
    return jsonify({"status": "success"}), 200

@app.route("/rule-stats")
def rule_stats():
    """Get statistics about rules"""
    try:
        df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
        
        total_alerts = len(df)
        avg_severity = df["final_severity"].mean()
        
        rule_triggers = {}
        for rules_str in df["rules_triggered"]:
            if pd.notna(rules_str):
                for rule in str(rules_str).split(","):
                    rule = rule.strip()
                    rule_triggers[rule] = rule_triggers.get(rule, 0) + 1
        
        triggered_rules = len(rule_triggers)
        
        return jsonify({
            "total_alerts": total_alerts,
            "custom_rules": len(custom_rules),
            "triggered_rules": triggered_rules,
            "avg_severity": round(avg_severity, 2),
            "rule_effectiveness": min(100, (triggered_rules / max(total_alerts, 1) * 100))
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# HEATMAP DATA ENDPOINT
@app.route("/heatmap-data")
def heatmap_data():
    """Get data for heatmap visualization"""
    try:
        df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
        
        # Port vs Severity heatmap data
        port_severity = {}
        protocols = {}
        
        for idx, row in df.iterrows():
            port = int(row["dst_port"])
            severity = row["final_severity"]
            
            if port not in port_severity:
                port_severity[port] = []
            port_severity[port].append(severity)
        
        # Calculate average severity per port
        heatmap_data = []
        for port, severities in list(port_severity.items())[:20]:  # Top 20 ports
            avg_sev = sum(severities) / len(severities)
            heatmap_data.append({
                "port": port,
                "count": len(severities),
                "avg_severity": round(avg_sev, 2),
                "max_severity": max(severities)
            })
        
        # Protocol distribution
        protocol_dist = {"TCP": 60, "UDP": 25, "ICMP": 15}  # Default distribution
        
        return jsonify({
            "heatmap": heatmap_data,
            "protocols": protocol_dist,
            "total_flows": len(df)
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/network-stats")
def network_stats():
    """Get detailed network statistics"""
    try:
        df = pd.read_csv(DATA_PATH + "correlated_alerts.csv")
        
        stats = {
            "total_flows": len(df),
            "unique_destinations": df["dst_port"].nunique(),
            "avg_engines_per_alert": round(df["engine_count"].mean(), 2),
            "critical_alerts": len(df[df["final_severity"] >= 3.5]),
            "high_alerts": len(df[(df["final_severity"] >= 3) & (df["final_severity"] < 3.5)]),
            "medium_alerts": len(df[(df["final_severity"] >= 2) & (df["final_severity"] < 3)]),
            "low_alerts": len(df[df["final_severity"] < 2]),
            "most_targeted_port": int(df["dst_port"].mode()[0]) if len(df) > 0 else 0,
            "avg_alert_severity": round(df["final_severity"].mean(), 2),
            "max_correlated_engines": int(df["engine_count"].max()) if len(df) > 0 else 0
        }
        
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
# =============================================
# VALIDATE ANALYSIS RUN ID
# =============================================

def requested_run_id():

    value = request.args.get("run_id")

    if value is None:

        return None

    run_id = int(value)

    if not 1 <= run_id <= 2**64 - 1:

        raise ValueError("Invalid run ID")

    return run_id


# =============================================
# VERSION 2 MYSQL EVALUATION API
# =============================================

@app.route("/api/v2/evaluation", methods=["GET"])
def evaluation_v2():

    try:

        run_id = requested_run_id()

    except ValueError:

        return jsonify({
            "error": "Invalid run ID"
        }), 400

    try:

        return jsonify(
            get_evaluation(run_id)
        )

    except LookupError:

        return jsonify({
            "error": "Analysis run not found"
        }), 404

    except MySQLError:

        app.logger.exception(
            "Unable to retrieve evaluation"
        )

        return jsonify({
            "error": "Database unavailable"
        }), 503


# =============================================
# VERSION 2 MYSQL ALERTS API
# =============================================

@app.route("/api/v2/alerts", methods=["GET"])
def alerts_v2():

    stage = request.args.get(
        "stage",
        "prioritized"
    )

    if stage not in [
        "raw",
        "correlated",
        "prioritized"
    ]:

        return jsonify({
            "error": "Invalid alert stage"
        }), 400

    try:

        run_id = requested_run_id()

    except ValueError:

        return jsonify({
            "error": "Invalid run ID"
        }), 400

    try:

        return jsonify(
            get_alerts(stage, run_id)
        )

    except LookupError:

        return jsonify({
            "error": "Analysis run not found"
        }), 404

    except MySQLError:

        app.logger.exception(
            "Unable to retrieve alerts"
        )

        return jsonify({
            "error": "Database unavailable"
        }), 503


# =============================================
# VERSION 2 ANALYSIS HISTORY API
# =============================================

@app.route("/api/v2/runs", methods=["GET"])
def analysis_runs_v2():

    try:

        runs = get_analysis_runs()

        return jsonify({

            "source": "mysql",

            "count": len(runs),

            "runs": runs

        })

    except MySQLError:

        app.logger.exception(
            "Unable to retrieve analysis history"
        )

        return jsonify({
            "error": "Database unavailable"
        }), 503

# =============================================
# SERVE SOC DASHBOARD
# =============================================

@app.route("/dashboard/")
def serve_dashboard():

    return send_from_directory(
        DASHBOARD_DIR,
        "index.html"
    )


@app.route("/dashboard/<path:filename>")
def serve_dashboard_assets(filename):

    return send_from_directory(
        DASHBOARD_DIR,
        filename
    )
    
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
