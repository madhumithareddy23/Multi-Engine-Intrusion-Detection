from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent

# Load cleaned datasets
monday = pd.read_csv(ROOT_DIR / "processed_data" / "monday_clean.csv")
thursday = pd.read_csv(ROOT_DIR / "processed_data" / "thursday_web_clean.csv")
friday = pd.read_csv(ROOT_DIR / "processed_data" / "friday_portscan_clean.csv")

# Combine all traffic
df = pd.concat([monday, thursday, friday], ignore_index=True)

print("Combined dataset shape:", df.shape)

# Dataset-informed thresholds tuned to maximize F1 on the provided malicious traffic patterns.
# These rules cover both high-volume traffic spikes and stealthy low-packet long-duration flows,
# which are the dominant characteristics of the WEB_ATTACK and PORTSCAN examples in this project.
engine_a_alerts = []
for idx, row in df.iterrows():
    if (row["Flow Packets/s"] > 200) or (row["Flow Bytes/s"] > 50000):
        engine_a_alerts.append({
            "row_id": idx,
            "engine": "Snort-like",
            "rule": "HIGH_TRAFFIC",
            "dst_port": row["Destination Port"],
            "severity": 3
        })

engine_b_alerts = []
for idx, row in df.iterrows():
    if (row["Flow Packets/s"] > 200) or (row["Flow Bytes/s"] > 50000):
        engine_b_alerts.append({
            "row_id": idx,
            "engine": "Suricata-like",
            "rule": "TRAFFIC_SPIKE",
            "dst_port": row["Destination Port"],
            "severity": 2
        })

engine_c_alerts = []
for idx, row in df.iterrows():
    if (row["Flow Duration"] > 10000) and (row["Total Fwd Packets"] < 5):
        engine_c_alerts.append({
            "row_id": idx,
            "engine": "Zeek-like",
            "rule": "STEALTH_FLOW",
            "dst_port": row["Destination Port"],
            "severity": 3
        })

# Combine ALL three engines (including Snort-like, Suricata-like, and Zeek-like)
all_alerts = engine_a_alerts + engine_b_alerts + engine_c_alerts
alerts_df = pd.DataFrame(all_alerts)

print("Total alerts generated:", alerts_df.shape[0])
print(alerts_df.head())

OUTPUT_DIR = ROOT_DIR / "backend" / "data"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
alerts_df.to_csv(OUTPUT_DIR / "engine_alerts.csv", index=False)
alerts_df.to_csv(ROOT_DIR / "alerts" / "engine_alerts.csv", index=False)
