from pathlib import Path

import pandas as pd
import numpy as np

# 1. Project directories

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "raw_data"
OUTPUT_DIR = BASE_DIR / "processed_data_v2"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# 2. Configuration

SAMPLE_SIZE = 350
RANDOM_STATE = 42

DATASETS = {
    "monday": "monday.csv",
    "thursday_web": "thursday_web.csv",
    "friday_portscan": "friday_portscan.csv"
}

# 3. Selected network features

FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std"
]

REQUIRED_COLUMNS = FEATURES + ["Label"]

all_processed_data = []

# 4. Process each dataset

for name, filename in DATASETS.items():

    print("\nProcessing:", filename)

    file_path = RAW_DIR / filename

    df = pd.read_csv(
        file_path,
        usecols=lambda col: col.strip() in REQUIRED_COLUMNS,
        encoding="utf-8-sig",
        encoding_errors="replace",
        low_memory=False
    )

    df.columns = df.columns.str.strip()

    # Validate required columns

    missing_columns = [
        col for col in REQUIRED_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing columns in {filename}: {missing_columns}"
        )

    print("Original records:", len(df))

    # 5. Random sampling

    sample = df.sample(
        n=min(SAMPLE_SIZE, len(df)),
        random_state=RANDOM_STATE
    ).copy()

    # 6. Preserve source information

    sample["source_row"] = sample.index
    sample["source_file"] = filename

    sample["flow_id"] = (
        name + ":" + sample["source_row"].astype(str)
    )

    # 7. Convert features to numeric values

    for col in FEATURES:
        sample[col] = pd.to_numeric(
            sample[col],
            errors="coerce"
        )

    # 8. Clean invalid values

    sample[FEATURES] = sample[FEATURES].replace(
        [np.inf, -np.inf],
        np.nan
    )

    sample["Label"] = (
        sample["Label"].astype("string").str.strip()
    )

    sample = sample.dropna(
        subset=REQUIRED_COLUMNS
    )

    sample = sample[
        sample["Label"].ne("")
    ].copy()

    # 9. Preserve genuine ground-truth labels

    sample["GT"] = (
        sample["Label"].str.upper() != "BENIGN"
    ).astype(int)

    sample.reset_index(drop=True, inplace=True)

    # 10. Save processed dataset

    output_path = OUTPUT_DIR / f"{name}_clean.csv"

    sample.to_csv(output_path, index=False)

    all_processed_data.append(sample)

    print("Cleaned records:", len(sample))
    print("Actual traffic labels:")
    print(sample["Label"].value_counts())

# 11. Combine processed datasets

combined_df = pd.concat(
    all_processed_data,
    ignore_index=True
)

# Verify unique flow identifiers

assert combined_df["flow_id"].is_unique

combined_df.to_csv(
    OUTPUT_DIR / "combined_clean.csv",
    index=False
)

# 12. Display final summary

print("\n" + "=" * 45)
print("PREPROCESSING SUMMARY")
print("=" * 45)

print("Total processed flows:", len(combined_df))

print(
    "Benign flows:",
    (combined_df["GT"] == 0).sum()
)

print(
    "Attack flows:",
    (combined_df["GT"] == 1).sum()
)

print("\nAttack category distribution:")
print(combined_df["Label"].value_counts())

print("\nMissing values:")
print(combined_df[FEATURES].isnull().sum().sum())

print("\nSTEP 1 COMPLETED SUCCESSFULLY!")