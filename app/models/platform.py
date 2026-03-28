from datetime import datetime

from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


class AdminUser(db.Model):
    __tablename__ = "admin_users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class SystemLog(db.Model):
    __tablename__ = "system_logs"

    id = db.Column(db.Integer, primary_key=True)
    level = db.Column(db.String(20), nullable=False, index=True)
    category = db.Column(db.String(50), nullable=False, index=True)
    message = db.Column(db.Text, nullable=False)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class TrainingLog(db.Model):
    __tablename__ = "training_logs"

    id = db.Column(db.Integer, primary_key=True)
    model_name = db.Column(db.String(80), nullable=False, index=True)
    version = db.Column(db.String(40), nullable=False)
    metrics_json = db.Column(db.Text, nullable=False)
    artifact_path = db.Column(db.String(512), nullable=True)
    trained_by = db.Column(db.String(80), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class CrawlerLog(db.Model):
    __tablename__ = "crawler_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    seed_url = db.Column(db.String(1024), nullable=False)
    pages_crawled = db.Column(db.Integer, default=0, nullable=False)
    links_found = db.Column(db.Integer, default=0, nullable=False)
    report_json = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default="completed", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class ModelVersion(db.Model):
    __tablename__ = "model_versions"

    id = db.Column(db.Integer, primary_key=True)
    model_name = db.Column(db.String(80), nullable=False, index=True)
    version = db.Column(db.String(40), nullable=False)
    artifact_path = db.Column(db.String(512), nullable=False)
    metrics_json = db.Column(db.Text, nullable=True)
    is_active = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)


class TrustedDomain(db.Model):
    __tablename__ = "trusted_domains"

    id = db.Column(db.Integer, primary_key=True)
    domain = db.Column(db.String(255), unique=True, nullable=False, index=True)
    notes = db.Column(db.String(512), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class BlockedDomain(db.Model):
    __tablename__ = "blocked_domains"

    id = db.Column(db.Integer, primary_key=True)
    domain = db.Column(db.String(255), unique=True, nullable=False, index=True)
    reason = db.Column(db.String(512), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ScanStatistic(db.Model):
    __tablename__ = "scan_statistics"

    id = db.Column(db.Integer, primary_key=True)
    period_type = db.Column(db.String(20), nullable=False, index=True)  # daily/weekly/monthly
    period_start = db.Column(db.DateTime, nullable=False, index=True)
    total_scans = db.Column(db.Integer, default=0, nullable=False)
    spam_detections = db.Column(db.Integer, default=0, nullable=False)
    phishing_detections = db.Column(db.Integer, default=0, nullable=False)
    safe_detections = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
