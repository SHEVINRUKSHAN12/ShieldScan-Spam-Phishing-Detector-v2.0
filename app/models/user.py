from datetime import datetime

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


class User(UserMixin, db.Model):
    """Registered user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Gmail OAuth (tokens stored encrypted)
    gmail_connected = db.Column(db.Boolean, default=False, nullable=False)
    gmail_access_token = db.Column(db.Text, nullable=True)
    gmail_refresh_token = db.Column(db.Text, nullable=True)
    gmail_token_expiry = db.Column(db.DateTime, nullable=True)
    gmail_last_sync = db.Column(db.DateTime, nullable=True)

    scans = db.relationship("Scan", back_populates="user", lazy="dynamic")
    email_scans = db.relationship("EmailScan", back_populates="user", lazy="dynamic")

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)
