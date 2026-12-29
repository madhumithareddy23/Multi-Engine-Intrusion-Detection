"""Build fictional flow records for functional testing only (no capture)."""

import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets",
    "Total Length of Fwd Packets", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Total Backward Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max",
    "Bwd Packet Length Max", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "act_data_pkt_fwd",
]


def flow(port, duration, fwd, bwd, fbytes, bbytes, label,
         *, syn=0, rst=0, psh=0, ack=1, fin=0):
    packets = fwd + bwd
    total_bytes = fbytes + bbytes
    # CICIDS2017 flow timing fields are in microseconds; rates are per second.
    return [
        port, duration, fwd, fbytes,
        round(total_bytes * 1_000_000 / duration, 6),
        round(packets * 1_000_000 / duration, 6),
        round(duration / max(1, packets - 1), 6), 0,
        bwd, bbytes, (fbytes + fwd - 1) // fwd,
        (bbytes + bwd - 1) // bwd,
        fin, syn, rst, psh, ack, fwd if fbytes else 0, label,
    ]


def build_rows():
    rows = []
    # 12 ordinary exchanges: neither short/empty nor above rate thresholds.
    for i in range(12):
        rows.append(flow([80, 443, 53, 8443][i % 4],
                         900_000 + 30_000 * i, 8, 6,
                         640 + 40 * i, 480, "BENIGN", psh=1))
    # 4 benign bursts: trigger the low-severity rate rule.
    for i in range(4):
        rows.append(flow([443, 8080, 53, 8443][i],
                         25_000 + 1_000 * i, 10, 10,
                         2400 + 100 * i, 1800, "BENIGN", psh=1))
    # 4 benign empty web exchanges: medium severity, one engine.
    for i, port in enumerate([80, 443, 8080, 8443]):
        rows.append(flow(port, 100_000 + 20_000 * i, 1, 1,
                         0, 0, "BENIGN"))
    # 2 benign short probes: deliberately ambiguous false-positive fixtures.
    for i, port in enumerate([443, 22]):
        rows.append(flow(port, 38 + 4 * i, 1, 1,
                         4, 4, "BENIGN", syn=1, rst=1))
    # 8 fictional scan-like flows: multiple rule engines can agree.
    for i, port in enumerate([21, 22, 23, 25, 110, 139, 445, 3389]):
        rows.append(flow(port, 30 + 2 * i, 1, 1,
                         4, 4, "PORTSCAN", syn=1, rst=1))
    # 6 fictional slow empty web exchanges for multi-engine correlation.
    for i, port in enumerate([80, 443, 8080, 8443, 80, 443]):
        rows.append(flow(port, 1_600_000 + 100_000 * i, 1, 1,
                         0, 0, "WEB_BRUTE_FORCE"))
    # 4 normal-looking fictional attack-labeled flows: show missed detections.
    # Labels describe test scenarios only, not verified packet/payload attacks.
    for i, label in enumerate(["WEB_XSS", "WEB_XSS",
                               "WEB_SQL_INJECTION", "WEB_BRUTE_FORCE"]):
        rows.append(flow([80, 443, 8080, 8443][i],
                         1_400_000 + 50_000 * i, 8, 7,
                         900 + 40 * i, 700, label, psh=1))
    return rows


def main():
    rows = build_rows()
    for name, labeled in [("synthetic_flows_labeled.csv", True),
                          ("synthetic_flows_unlabeled.csv", False)]:
        path = HERE / name
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(FEATURES + (["Label"] if labeled else []))
            writer.writerows(rows if labeled else [row[:-1] for row in rows])
        print(f"Created {path.name}: {len(rows)} fictional flows")


if __name__ == "__main__":
    main()
