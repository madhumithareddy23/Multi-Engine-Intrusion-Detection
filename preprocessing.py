import pandas as pd
import numpy as np
# Load datasets
monday = pd.read_csv("raw_data/monday.csv")
thursday = pd.read_csv("raw_data/thursday_web.csv")
friday = pd.read_csv("raw_data/friday_portscan.csv")
# Remove leading/trailing spaces from column names
monday.columns = monday.columns.str.strip()
thursday.columns = thursday.columns.str.strip()
friday.columns = friday.columns.str.strip()

print("Monday dataset shape:", monday.shape)
print("Thursday dataset shape:", thursday.shape)
print("Friday dataset shape:", friday.shape)
print("\nMonday dataset preview:")
print(monday.head())

print("\nThursday dataset preview:")
print(thursday.head())

print("\nFriday dataset preview:")
print(friday.head())
# Remove leading/trailing spaces from column names

SAMPLE_SIZE = 350
monday_sample = monday.sample(n=SAMPLE_SIZE, random_state=42)
thursday_sample = thursday.sample(n=SAMPLE_SIZE, random_state=42)
friday_sample = friday.sample(n=SAMPLE_SIZE, random_state=42)
print("Monday sample shape:", monday_sample.shape)
print("Thursday sample shape:", thursday_sample.shape)
print("Friday sample shape:", friday_sample.shape)
print(monday_sample.head())
print(thursday_sample.head())
print(friday_sample.head())
selected_columns = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std"
]
monday_sample = monday_sample[selected_columns]
thursday_sample = thursday_sample[selected_columns]
friday_sample = friday_sample[selected_columns]
print(monday_sample.columns)
print(thursday_sample.columns)
print(friday_sample.columns)
print("\nChecking missing values (NaN):")
print(monday_sample.isnull().sum())
print(thursday_sample.isnull().sum())
print(friday_sample.isnull().sum())
print("\nChecking infinite values:")=
print(np.isinf(monday_sample).sum())
print(np.isinf(thursday_sample).sum())
print(np.isinf(friday_sample).sum())
monday_sample.replace([np.inf, -np.inf], np.nan, inplace=True)
thursday_sample.replace([np.inf, -np.inf], np.nan, inplace=True)
friday_sample.replace([np.inf, -np.inf], np.nan, inplace=True)

monday_sample.dropna(inplace=True)
thursday_sample.dropna(inplace=True)
friday_sample.dropna(inplace=True)
print("\nFinal dataset sizes after cleaning:")
print("Monday:", monday_sample.shape)
print("Thursday:", thursday_sample.shape)
print("Friday:", friday_sample.shape)

monday_sample.reset_index(drop=True, inplace=True)
thursday_sample.reset_index(drop=True, inplace=True)
friday_sample.reset_index(drop=True, inplace=True)

monday_sample["Label"] = "BENIGN"
thursday_sample["Label"] = "WEB_ATTACK"
friday_sample["Label"] = "PORTSCAN"


monday_sample.to_csv("processed_data/monday_clean.csv", index=False)
thursday_sample.to_csv("processed_data/thursday_web_clean.csv", index=False)
friday_sample.to_csv("processed_data/friday_portscan_clean.csv", index=False)
