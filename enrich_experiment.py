from pathlib import Path

import pandas as pd
import numpy as np

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "raw_data"

EXPERIMENT_DIR = (
    BASE_DIR / "processed_data_v2" / "experiment"
)

# Existing detection features

BASE_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std"
]

# Additional features

EXTRA_FEATURES = [
    "Total Backward Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Bwd Packet Length Max",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "act_data_pkt_fwd"
]

ALL_FEATURES = BASE_FEATURES + EXTRA_FEATURES


def enrich_dataset(dataset):

    enriched_parts = []

    for filename, group in dataset.groupby(
        "source_file", sort=False
    ):

        print("\nExtracting additional features:", filename)

        raw = pd.read_csv(
            RAW_DIR / filename,
            usecols=lambda col: col.strip() in ALL_FEATURES,
            encoding="utf-8-sig",
            encoding_errors="replace",
            low_memory=False
        )

        raw.columns = raw.columns.str.strip()

        missing = [
            col for col in ALL_FEATURES
            if col not in raw.columns
        ]

        if missing:
            raise ValueError(f"Missing features: {missing}")

        # Retrieve the exact original source rows

        source_rows = group["source_row"].astype(int).tolist()

        selected = raw.loc[source_rows, ALL_FEATURES].copy()

        # Confirm that the original features match

        if not np.allclose(
            selected[BASE_FEATURES].to_numpy(dtype=float),
            group[BASE_FEATURES].to_numpy(dtype=float),
            rtol=1e-9,
            atol=1e-8
        ):
            raise ValueError(
                f"Source row mismatch in {filename}"
            )

        enriched = group.copy()

        # Attach the new features

        for col in EXTRA_FEATURES:

            enriched[col] = pd.to_numeric(
                selected[col],
                errors="coerce"
            ).to_numpy()

        enriched_parts.append(enriched)

        print("Successfully enriched:", len(enriched), "flows")

    result = pd.concat(enriched_parts).sort_index()
    result.reset_index(drop=True, inplace=True)

    # Validate enriched dataset

    assert len(result) == len(dataset)
    assert result["flow_id"].is_unique

    assert result["flow_id"].tolist() == dataset["flow_id"].tolist()

    if not np.isfinite(
        result[ALL_FEATURES].to_numpy(dtype=float)
    ).all():
        raise ValueError("Invalid values in enriched features")

    return result


def main():

    tuning = pd.read_csv(
        EXPERIMENT_DIR / "tuning.csv"
    )

    enriched_tuning = enrich_dataset(tuning)

    enriched_tuning.to_csv(
        EXPERIMENT_DIR / "tuning_enriched.csv",
        index=False
    )

    print("\n" + "=" * 45)
    print("FEATURE ENRICHMENT SUMMARY")
    print("=" * 45)

    print("Total tuning flows:", len(enriched_tuning))
    print("Original features:", len(BASE_FEATURES))
    print("Additional features:", len(EXTRA_FEATURES))
    print("Total detection features:", len(ALL_FEATURES))

    print(
        "Missing feature values:",
        enriched_tuning[ALL_FEATURES].isnull().sum().sum()
    )

    print("\nCategory distribution:")
    print(enriched_tuning["category"].value_counts())

    print("\nFEATURE ENRICHMENT COMPLETED SUCCESSFULLY!")


if __name__ == "__main__":
    main()