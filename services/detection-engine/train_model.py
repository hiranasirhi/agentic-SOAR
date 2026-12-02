"""
Builds the Isolation Forest bundle the Detection Engine loads:

    {"model": IsolationForest, "scaler": StandardScaler, "features": [...]}

Two ways to get one:

  1. training/train_isolation_forest.py - trains on the CICIDS2017 BENIGN
     flows (needs the dataset, which is not in git). Writes
     ../isolation_forest.pkl; drop that file in this folder before building
     the image and it will be used as-is.

  2. This script - trains on synthetic benign traffic generated in the SAME
     proxy-feature space main.get_flow_proxy_features() produces at runtime
     (per-source event rate, distinct destination ports, severity-scaled
     lengths). Runs automatically at image build time when no
     isolation_forest.pkl is present, so a fresh clone always starts.

Usage:  python train_model.py [--if-missing] [--out PATH]
"""

import argparse
import os

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow IAT Mean",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "Packet Length Mean",
    "Average Packet Size",
]

DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "isolation_forest.pkl")


def synthetic_benign(n: int = 5000, seed: int = 42) -> np.ndarray:
    """Benign baseline: a source sends a handful of low-severity events per
    minute to one or two ports. Mirrors main.get_flow_proxy_features()."""
    rng = np.random.default_rng(seed)
    count = rng.integers(1, 6, n).astype(float)          # events / 60s from one IP
    ports = rng.integers(0, 3, n).astype(float)          # distinct dest ports / 60s
    severity = rng.integers(1, 6, n).astype(float)       # rule level 1-5

    columns = {
        "Flow Duration": np.full(n, 1000.0),
        "Total Fwd Packets": count,
        "Total Backward Packets": ports,
        "Total Length of Fwd Packets": severity * 100,
        "Total Length of Bwd Packets": np.zeros(n),
        "Flow Bytes/s": count * 10,
        "Flow Packets/s": count,
        "Fwd Packet Length Mean": severity * 50,
        "Bwd Packet Length Mean": np.zeros(n),
        "Flow IAT Mean": np.full(n, 500.0),
        "Fwd IAT Mean": np.full(n, 500.0),
        "Bwd IAT Mean": np.full(n, 500.0),
        "Packet Length Mean": severity * 40,
        "Average Packet Size": severity * 40,
    }
    return np.column_stack([columns[f] for f in FEATURES])


def train_bundle() -> dict:
    X = synthetic_benign()
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(X_scaled)
    return {"model": model, "scaler": scaler, "features": FEATURES}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--if-missing", action="store_true",
                        help="do nothing if the output file already exists")
    parser.add_argument("--out", default=DEFAULT_OUT)
    args = parser.parse_args()

    if args.if_missing and os.path.exists(args.out):
        print(f"{args.out} already exists - keeping it")
        return

    joblib.dump(train_bundle(), args.out)
    print(f"Synthetic Isolation Forest bundle saved to {args.out}")


if __name__ == "__main__":
    main()
