from datetime import datetime

from app.extensions import db


class Scan(db.Model):
    """Stored scan history for a user."""

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    input_text = db.Column(db.Text, nullable=False)
    input_type = db.Column(db.String(20), nullable=False)
    label = db.Column(db.String(64), nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    threat_level = db.Column(db.String(20), nullable=False)  # safe | suspicious | dangerous
    model_probability = db.Column(db.Float, nullable=True)
    risk_score = db.Column(db.Float, nullable=True)
    reasons_json = db.Column(db.Text, nullable=True)
    feature_summary_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    user = db.relationship("User", back_populates="scans")
