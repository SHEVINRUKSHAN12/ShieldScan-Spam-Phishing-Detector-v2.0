from datetime import datetime

from app.extensions import db


class EmailScan(db.Model):
    """Gmail message scan result for a user."""

    __tablename__ = "email_scans"
    __table_args__ = (
        db.UniqueConstraint("user_id", "gmail_message_id", name="uq_user_gmail_message"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    gmail_message_id = db.Column(db.String(128), nullable=False)
    subject = db.Column(db.String(512), nullable=False, default="")
    sender = db.Column(db.String(256), nullable=False, default="")
    snippet = db.Column(db.String(512), nullable=True)
    input_type = db.Column(db.String(20), nullable=False)
    label = db.Column(db.String(64), nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    threat_level = db.Column(db.String(20), nullable=False)
    risk_label = db.Column(db.String(16), nullable=False)  # safe | threat
    risk_score = db.Column(db.Float, nullable=False)
    detected_reason = db.Column(db.String(256), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    user = db.relationship("User", back_populates="email_scans")

    @property
    def risk_score_percent(self) -> float:
        """Risk score for templates/API (handles 0–1 storage and legacy 0–100 rows)."""
        from app.services.ml_service import confidence_to_percent

        return confidence_to_percent(self.risk_score)
