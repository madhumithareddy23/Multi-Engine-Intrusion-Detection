import pandas as pd

alerts = pd.read_csv("alerts/engine_alerts.csv")
print("Total raw alerts:", alerts.shape[0])
print(alerts.head())

grouped = alerts.groupby("row_id")

correlated_alerts = []

for row_id, group in grouped:
    engines = list(group["engine"].unique())
    rules = list(group["rule"].unique())
    dst_port = group["dst_port"].iloc[0]

    max_severity = group["severity"].max()
    engine_count = len(engines)

    # Keep the correlation score aligned with the stronger event patterns identified from the dataset.
    # A lower threshold is needed to retain attack flows without sacrificing detection coverage.
    final_severity = max_severity + 0.5 * (engine_count - 1)

    correlated_alerts.append({
        "flow_id": row_id,
        "dst_port": dst_port,
        "engines_triggered": ",".join(engines),
        "rules_triggered": ",".join(rules),
        "engine_count": engine_count,
        "final_severity": round(final_severity, 2)
    })
correlated_df = pd.DataFrame(correlated_alerts)

print("Correlated alerts:", correlated_df.shape[0])
print(correlated_df.head())
correlated_df.to_csv("alerts/correlated_alerts.csv", index=False)
