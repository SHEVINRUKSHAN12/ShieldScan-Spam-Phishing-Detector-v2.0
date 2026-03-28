"""Lightweight SQLite schema updates for new columns/tables."""

from sqlalchemy import inspect, text

from app.extensions import db


def _sqlite_columns(table_name: str) -> set[str]:
    rows = db.session.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
    return {row[1] for row in rows}


def ensure_schema():
    """Create missing tables and add new User columns on existing databases."""
    db.create_all()

    inspector = inspect(db.engine)
    if "users" not in inspector.get_table_names():
        return

    columns = _sqlite_columns("users")
    additions = {
        "gmail_connected": "BOOLEAN NOT NULL DEFAULT 0",
        "gmail_access_token": "TEXT",
        "gmail_refresh_token": "TEXT",
        "gmail_token_expiry": "DATETIME",
        "gmail_last_sync": "DATETIME",
    }
    for name, col_type in additions.items():
        if name not in columns:
            db.session.execute(
                text(f"ALTER TABLE users ADD COLUMN {name} {col_type}")
            )

    if "scans" in inspector.get_table_names():
        scan_columns = _sqlite_columns("scans")
        scan_additions = {
            "model_probability": "FLOAT",
            "risk_score": "FLOAT",
            "reasons_json": "TEXT",
            "feature_summary_json": "TEXT",
        }
        for name, col_type in scan_additions.items():
            if name not in scan_columns:
                db.session.execute(
                    text(f"ALTER TABLE scans ADD COLUMN {name} {col_type}")
                )

    db.session.commit()
