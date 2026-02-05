from __future__ import annotations
from dataclasses import dataclass

@dataclass
class RiskResult:
    risk_score: float
    risk_label: str
    should_deceive: bool
    reason: str

def label_from_score(score: float) -> str:
    if score >= 85:
        return "CRITICAL 🔴"
    if score >= 65:
        return "HIGH 🟠"
    if score >= 40:
        return "MEDIUM 🟡"
    return "LOW 🟢"

def should_trigger_deception(failed_attempts: int, risk_score: float) -> bool:
    # Progressive deception: do NOT trap on first attempt.
    # Require at least 3 failures OR high risk score.
    return failed_attempts >= 3 and risk_score >= 60

def compute_risk_score(failed_attempts: int, rapid_attempts: int, fingerprint_changes: int, night_login: int,
                       model_attack_prob: float, anomaly_score: float) -> RiskResult:
    # Hybrid risk: explainable base + ML influence
    score = 0.0
    score += min(failed_attempts * 15, 60)          # brute-force weight
    score += min(rapid_attempts * 10, 20)           # bot-like speed
    score += min(fingerprint_changes * 20, 40)      # evasion
    score += night_login * 10                       # odd timing

    # ML influence (0-1 -> 0-25)
    score += max(0.0, min(model_attack_prob, 1.0)) * 25

    # anomaly_score: IsolationForest gives negative values for anomalies (often).
    # Convert roughly to 0-15 impact.
    if anomaly_score < 0:
        score += min(abs(anomaly_score) * 5, 15)

    score = min(score, 100.0)
    label = label_from_score(score)
    deceive = should_trigger_deception(failed_attempts, score)

    if deceive:
        reason = "Progressive threshold reached (>=3 failures) with elevated risk score."
    else:
        reason = "Risk below deception threshold; continue normal auth flow."
    return RiskResult(score, label, deceive, reason)
