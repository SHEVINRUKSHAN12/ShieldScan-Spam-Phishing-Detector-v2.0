import json

from app.extensions import db
from app.models import Scan
from app.admin.services.log_helper import write_system_log
from app.services.ml_service import get_threat_level, run_prediction


def perform_scan(user, input_text: str) -> dict:
    """
    Run ML prediction, persist scan history, and return enriched result.
    """
    input_text = (input_text or "").strip()
    if not input_text:
        raise ValueError("Input cannot be empty.")

    if len(input_text) > 5000:
        raise ValueError("Input is too long (max 5000 characters).")

    prediction = run_prediction(input_text)
    threat_level = prediction.get("threat_level") or get_threat_level(
        prediction["label"], prediction["confidence"]
    )

    scan = Scan(
        user_id=user.id,
        input_text=input_text[:500],
        input_type=prediction["type"],
        label=prediction["label"],
        confidence=prediction["confidence"],
        threat_level=threat_level,
        model_probability=prediction.get("model_probability"),
        risk_score=prediction.get("risk_score"),
        reasons_json=json.dumps(prediction.get("reasons", [])),
        feature_summary_json=json.dumps(prediction.get("feature_summary", {})),
    )
    db.session.add(scan)
    db.session.commit()

    write_system_log(
        "INFO",
        "scan",
        f"Manual scan by user {user.id}: {prediction['label']}",
        {
            "user_id": user.id,
            "scan_id": scan.id,
            "input_type": prediction["type"],
            "label": prediction["label"],
            "probability": prediction.get("model_probability"),
            "risk_score": prediction.get("risk_score"),
            "threat_level": threat_level,
        },
    )

    return {
        **prediction,
        "threat_level": threat_level,
        "scan_id": scan.id,
    }


def get_user_stats(user) -> dict:
    """Aggregate scan statistics for dashboard charts."""
    scans = user.scans
    total = scans.count()
    safe = scans.filter(Scan.threat_level == "safe").count()
    suspicious = scans.filter(Scan.threat_level == "suspicious").count()
    dangerous = scans.filter(Scan.threat_level == "dangerous").count()
    threats = suspicious + dangerous

    return {
        "total": total,
        "safe": safe,
        "suspicious": suspicious,
        "dangerous": dangerous,
        "threats": threats,
    }


def get_recent_scans(user, limit: int = 10):
    """Most recent scans for history table."""
    return (
        user.scans.order_by(Scan.created_at.desc())
        .limit(limit)
        .all()
    )
