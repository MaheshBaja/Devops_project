"""
model.py
--------
Isolation Forest anomaly detector for log data.

Features used:
  - status_code_class  : 1xx/2xx/3xx/4xx/5xx → 0-4
  - is_error           : 1 if status >= 400
  - request_size       : bytes returned
  - hour               : 0-23 (off-hours traffic is suspicious)
  - day_of_week        : 0=Mon…6=Sun
  - ip_request_count   : how many times this IP appears in the batch
"""

import os
import pickle
import logging
import numpy as np
from collections import Counter
from sklearn.ensemble import IsolationForest

MODEL_PATH = os.getenv("MODEL_PATH", "/app/model.pkl")
CONTAMINATION = float(os.getenv("IDS_CONTAMINATION", "0.1"))  # expected anomaly fraction

logger = logging.getLogger(__name__)


# ── Feature engineering ───────────────────────────────────────────────────────

def _build_features(logs: list[dict]) -> np.ndarray:
    """Convert log dicts to a 2-D numpy feature matrix."""
    # Count per-IP frequency in this batch
    ip_counts = Counter(log.get("ip", "") for log in logs)

    rows = []
    for log in logs:
        status = log.get("status", 200)
        rows.append([
            status // 100,                # status class  (1-5)
            1 if status >= 400 else 0,    # is_error flag
            min(log.get("size", 0), 1_000_000),  # cap at 1 MB
            log.get("hour", 12),          # hour of day
            log.get("day_of_week", 0),    # day of week
            ip_counts.get(log.get("ip", ""), 1),  # IP frequency
        ])

    return np.array(rows, dtype=float)


# ── Model lifecycle ───────────────────────────────────────────────────────────

def train_model(logs: list[dict]) -> IsolationForest:
    """Train a fresh Isolation Forest on the provided logs and save it."""
    if len(logs) < 10:
        raise ValueError("Need at least 10 log entries to train the model.")

    X = _build_features(logs)
    model = IsolationForest(
        n_estimators=100,
        contamination=CONTAMINATION,
        random_state=42,
    )
    model.fit(X)

    # Persist
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)

    logger.info("Model trained on %d samples and saved to %s", len(logs), MODEL_PATH)
    return model


def load_model() -> IsolationForest:
    """Load the persisted model; train a default one if not found."""
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            logger.info("Loaded model from %s", MODEL_PATH)
            return pickle.load(f)

    # No saved model → seed with synthetic data representing normal traffic
    logger.warning("No saved model found. Training seed model from synthetic data.")
    seed_logs = _generate_seed_logs()
    return train_model(seed_logs)


def _generate_seed_logs(n: int = 500) -> list[dict]:
    """Generate synthetic 'normal' log records for bootstrapping the model."""
    rng = np.random.default_rng(0)
    logs = []
    for _ in range(n):
        logs.append({
            "ip": f"10.0.0.{rng.integers(1, 50)}",
            "status": int(rng.choice([200, 200, 200, 301, 304, 404], p=[0.6, 0.1, 0.1, 0.1, 0.05, 0.05])),
            "size": int(rng.integers(100, 50_000)),
            "hour": int(rng.integers(8, 18)),          # mostly business hours
            "day_of_week": int(rng.integers(0, 5)),     # weekdays
        })
    return logs


# ── Detection ─────────────────────────────────────────────────────────────────

def detect_anomalies(logs: list[dict], model: IsolationForest = None) -> list[dict]:
    """
    Run anomaly detection on a list of parsed log dicts.

    Returns the subset of logs flagged as anomalies, each annotated with
    an 'anomaly_score' (lower = more anomalous) and an 'anomaly_reason'.
    """
    if not logs:
        return []

    if model is None:
        model = load_model()

    X = _build_features(logs)
    predictions = model.predict(X)        # 1 = normal, -1 = anomaly
    scores = model.decision_function(X)   # higher = more normal

    ip_counts = Counter(log.get("ip", "") for log in logs)
    anomalies = []

    for log, pred, score in zip(logs, predictions, scores):
        if pred == -1:
            reason = _reason(log, ip_counts)
            anomaly_record = {**log, "anomaly_score": round(float(score), 4), "anomaly_reason": reason}
            anomalies.append(anomaly_record)

            # Console alert (DevOps requirement)
            logger.warning(
                "🚨 ALERT | IP: %-15s | Status: %s | Reason: %s | Score: %.4f",
                log.get("ip"), log.get("status"), reason, score,
            )

    return anomalies


def _reason(log: dict, ip_counts: Counter) -> str:
    """Produce a human-readable anomaly reason string."""
    parts = []
    status = log.get("status", 200)
    if status >= 500:
        parts.append(f"server error ({status})")
    elif status >= 400:
        parts.append(f"client error ({status})")

    hour = log.get("hour", 12)
    if hour < 6 or hour > 22:
        parts.append(f"off-hours request (hour={hour})")

    ip = log.get("ip", "")
    freq = ip_counts.get(ip, 1)
    if freq > 50:
        parts.append(f"high request frequency ({freq} reqs)")

    size = log.get("size", 0)
    if size > 500_000:
        parts.append(f"large response ({size} bytes)")

    return "; ".join(parts) if parts else "statistical outlier"
