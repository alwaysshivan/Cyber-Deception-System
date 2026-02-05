"""
Train two models:
1) External attacker risk model (RandomForestClassifier)
2) Insider threat model (RandomForestClassifier)

Datasets are synthetic but realistic enough for a final-year demo.
You can replace CSVs with real logs later.
"""
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
import joblib

AI_DIR = Path(__file__).resolve().parent
MODELS_DIR = AI_DIR / "models"
MODELS_DIR.mkdir(exist_ok=True)

def make_external_dataset(n: int = 3000, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    failed = rng.integers(0, 10, size=n)
    rapid = rng.integers(0, 6, size=n)  # number of rapid attempts in window
    fp_changes = rng.integers(0, 4, size=n)
    night = rng.integers(0, 2, size=n)

    # label: attack if strong brute force/automation/evasion
    attack = ((failed >= 4) & (rapid >= 2)) | (fp_changes >= 2) | ((failed >= 6) & (night == 1))
    # Add some noise
    noise = rng.random(n) < 0.05
    attack = np.where(noise, ~attack, attack).astype(int)

    df = pd.DataFrame({
        "failed_attempts": failed,
        "rapid_attempts": rapid,
        "fingerprint_changes": fp_changes,
        "night_login": night,
        "label_attack": attack
    })
    return df

def make_insider_dataset(n: int = 2500, seed: int = 7) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    login_hour = rng.integers(0, 24, size=n)
    failed = rng.integers(0, 6, size=n)
    sensitive_access = rng.integers(0, 30, size=n)
    device_changes = rng.integers(0, 4, size=n)
    data_volume = rng.integers(0, 500, size=n)  # MB

    # Insider threat pattern
    insider = ((login_hour <= 4) & (sensitive_access >= 10)) | (data_volume >= 300) | (device_changes >= 2)
    insider = insider.astype(int)
    # noise
    noise = rng.random(n) < 0.04
    insider = np.where(noise, 1 - insider, insider).astype(int)

    df = pd.DataFrame({
        "login_hour": login_hour,
        "failed_attempts": failed,
        "sensitive_access": sensitive_access,
        "device_changes": device_changes,
        "data_volume_mb": data_volume,
        "label_insider": insider
    })
    return df

def train():
    # External attacker classifier
    ext = make_external_dataset()
    X_ext = ext[["failed_attempts", "rapid_attempts", "fingerprint_changes", "night_login"]]
    y_ext = ext["label_attack"]
    ext_clf = RandomForestClassifier(n_estimators=250, random_state=42, class_weight="balanced")
    ext_clf.fit(X_ext, y_ext)
    joblib.dump(ext_clf, MODELS_DIR / "external_risk_rf.pkl")

    # IsolationForest for anomaly scoring
    iso = IsolationForest(n_estimators=200, random_state=42, contamination=0.08)
    iso.fit(X_ext)
    joblib.dump(iso, MODELS_DIR / "external_anomaly_if.pkl")

    # Insider model
    ins = make_insider_dataset()
    X_ins = ins[["login_hour", "failed_attempts", "sensitive_access", "device_changes", "data_volume_mb"]]
    y_ins = ins["label_insider"]
    ins_clf = RandomForestClassifier(n_estimators=300, random_state=7, class_weight="balanced")
    ins_clf.fit(X_ins, y_ins)
    joblib.dump(ins_clf, MODELS_DIR / "insider_rf.pkl")

    print("✅ Models trained and saved to ai_models/models/")

if __name__ == "__main__":
    train()
