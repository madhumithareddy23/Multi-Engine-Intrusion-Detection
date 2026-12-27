from pathlib import Path

import pandas as pd
import numpy as np

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "raw_data"
OUTPUT_DIR = BASE_DIR / "processed_data_v2" / "experiment"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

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

# Sampling configuration:
# Category, tuning records, testing records

PLAN = {
    "monday.csv": [
        ("BENIGN", 245, 105)
    ],
    "thursday_web.csv": [
        ("BENIGN", 123, 52),
        ("WEB_BRUTE_FORCE", 70, 30),
        ("WEB_XSS", 45, 20),
        ("WEB_SQL_INJECTION", 7, 3)
    ],
    "friday_portscan.csv": [
        ("BENIGN", 123, 52),
        ("PORTSCAN", 122, 53)
    ]
}

tuning_data = []
testing_data = []

# Generate a fingerprint of each flow's features

def feature_hash(df):
    return pd.util.hash_pandas_object(
        df[FEATURES].astype("float64"),
        index=False
    )

# Exclude flows used in the earlier diagnostic sample

old_sample = pd.read_csv(
    BASE_DIR / "processed_data_v2" / "combined_clean.csv",
    float_precision="round_trip"
)

seen_hashes = set(feature_hash(old_sample))

# Process each original dataset

for filename, categories in PLAN.items():

    print("\nProcessing:", filename)

    df = pd.read_csv(
        RAW_DIR / filename,
        usecols=lambda col: col.strip() in FEATURES + ["Label"],
        encoding="utf-8-sig",
        encoding_errors="replace",
        low_memory=False
    )

    df.columns = df.columns.str.strip()

    df["source_row"] = df.index
    df["source_file"] = filename

    df["flow_id"] = (
        filename + ":" + df["source_row"].astype(str)
    )

    # Clean numeric features

    for col in FEATURES:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df[FEATURES] = df[FEATURES].replace(
        [np.inf, -np.inf], np.nan
    )

    df["Label"] = df["Label"].astype("string").str.strip()

    df = df.dropna(
        subset=FEATURES + ["Label"]
    ).copy()

    # Preserve original labels and add standardized categories

    labels = df["Label"].str.upper()

    df["category"] = "UNKNOWN"

    df.loc[labels.eq("BENIGN"), "category"] = "BENIGN"

    df.loc[labels.eq("PORTSCAN"), "category"] = "PORTSCAN"

    df.loc[
        labels.str.contains("BRUTE FORCE", regex=False),
        "category"
    ] = "WEB_BRUTE_FORCE"

    df.loc[
        labels.str.contains("XSS", regex=False),
        "category"
    ] = "WEB_XSS"

    df.loc[
        labels.str.contains("SQL INJECTION", regex=False),
        "category"
    ] = "WEB_SQL_INJECTION"

    df["GT"] = (labels != "BENIGN").astype(int)

    # Exclude previously inspected source records

    previous_rows = old_sample.loc[
        old_sample["source_file"] == filename,
        "source_row"
    ]

    df = df.loc[
        ~df["source_row"].isin(previous_rows)
    ].copy()

    df["_feature_hash"] = feature_hash(df)

    # Select the required number of genuine records

    for category, tune_count, test_count in categories:

        candidates = df.loc[
            (df["category"] == category) &
            (~df["_feature_hash"].isin(seen_hashes))
        ].drop_duplicates(subset=FEATURES)

        required = tune_count + test_count

        if len(candidates) < required:
            raise ValueError(
                f"{filename}: {category} has only "
                f"{len(candidates)} distinct available records. "
                f"Required: {required}"
            )

        sample = candidates.sample(
            n=required,
            random_state=42
        ).copy()

        seen_hashes.update(sample["_feature_hash"])

        tune = sample.iloc[:tune_count].copy()
        test = sample.iloc[tune_count:].copy()

        tuning_data.append(tune)
        testing_data.append(test)

        print(
            f"{category}: "
            f"Tuning = {len(tune)}, "
            f"Testing = {len(test)}"
        )

# Combine the samples

tuning_df = pd.concat(tuning_data, ignore_index=True)
testing_df = pd.concat(testing_data, ignore_index=True)

# Verify that tuning and testing records do not overlap

assert tuning_df["flow_id"].is_unique
assert testing_df["flow_id"].is_unique

assert set(tuning_df["flow_id"]).isdisjoint(
    testing_df["flow_id"]
)

assert set(tuning_df["_feature_hash"]).isdisjoint(
    testing_df["_feature_hash"]
)

# Remove internal fingerprint column

tuning_df.drop(columns=["_feature_hash"], inplace=True)
testing_df.drop(columns=["_feature_hash"], inplace=True)

# Save the final experimental datasets

tuning_df.to_csv(
    OUTPUT_DIR / "tuning.csv",
    index=False
)

testing_df.to_csv(
    OUTPUT_DIR / "testing.csv",
    index=False
)

# Display results

print("\n" + "=" * 45)
print("EXPERIMENTAL DATASET SUMMARY")
print("=" * 45)

print("\nTuning records:", len(tuning_df))
print(tuning_df["category"].value_counts())

print("\nTesting records:", len(testing_df))
print(testing_df["category"].value_counts())

print("\nTotal records:", len(tuning_df) + len(testing_df))
print("Tuning-testing overlap: 0")
print("\nEXPERIMENTAL DATASET PREPARED SUCCESSFULLY!")