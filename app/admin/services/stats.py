"""Admin dashboard statistics."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func

from app.extensions import db
from app.models import CrawlerLog, EmailScan, Scan, ScanStatistic, SystemLog, TrainingLog, User


def _period_start(period: str) -> datetime:
    now = datetime.utcnow()
    if period == "daily":
        return now - timedelta(days=1)
    if period == "weekly":
        return now - timedelta(days=7)
    if period == "monthly":
        return now - timedelta(days=30)
    return now - timedelta(days=1)


def count_scans_since(since: datetime) -> int:
    manual = Scan.query.filter(Scan.created_at >= since).count()
    email = EmailScan.query.filter(EmailScan.created_at >= since).count()
    return manual + email


def get_dashboard_stats() -> dict:
    now = datetime.utcnow()
    daily_since = _period_start("daily")
    weekly_since = _period_start("weekly")
    monthly_since = _period_start("monthly")

    return {
        "total_users": User.query.count(),
        "total_scans": Scan.query.count() + EmailScan.query.count(),
        "manual_scans": Scan.query.count(),
        "email_scans": EmailScan.query.count(),
        "spam_detections": Scan.query.filter(Scan.label.ilike("%spam%")).count()
        + EmailScan.query.filter(EmailScan.label.ilike("%spam%")).count(),
        "phishing_detections": Scan.query.filter(Scan.label.ilike("%phishing%")).count()
        + EmailScan.query.filter(EmailScan.label.ilike("%phishing%")).count(),
        "daily_scans": count_scans_since(daily_since),
        "weekly_scans": count_scans_since(weekly_since),
        "monthly_scans": count_scans_since(monthly_since),
        "crawler_runs": CrawlerLog.query.count(),
        "crawler_links": db.session.query(func.coalesce(func.sum(CrawlerLog.links_found), 0)).scalar() or 0,
        "training_runs": TrainingLog.query.count(),
        "system_logs": SystemLog.query.count(),
        "scan_statistics_rows": ScanStatistic.query.count(),
        "generated_at": now.isoformat(),
    }


def get_scan_trend(days: int = 14) -> dict:
    """Daily scan counts for charting."""
    labels: list[str] = []
    manual_counts: list[int] = []
    email_counts: list[int] = []

    for offset in range(days - 1, -1, -1):
        day = datetime.utcnow().date() - timedelta(days=offset)
        start = datetime.combine(day, datetime.min.time())
        end = start + timedelta(days=1)
        labels.append(day.strftime("%b %d"))
        manual_counts.append(Scan.query.filter(Scan.created_at >= start, Scan.created_at < end).count())
        email_counts.append(
            EmailScan.query.filter(EmailScan.created_at >= start, EmailScan.created_at < end).count()
        )

    return {"labels": labels, "manual": manual_counts, "email": email_counts}


def sync_scan_statistics() -> None:
    """Aggregate daily stats into scan_statistics table."""
    today = datetime.utcnow().date()
    start = datetime.combine(today, datetime.min.time())
    end = start + timedelta(days=1)

    total = count_scans_since(start)
    spam = (
        Scan.query.filter(Scan.created_at >= start, Scan.created_at < end, Scan.label.ilike("%spam%")).count()
        + EmailScan.query.filter(
            EmailScan.created_at >= start, EmailScan.created_at < end, EmailScan.label.ilike("%spam%")
        ).count()
    )
    phishing = (
        Scan.query.filter(Scan.created_at >= start, Scan.created_at < end, Scan.label.ilike("%phishing%")).count()
        + EmailScan.query.filter(
            EmailScan.created_at >= start, EmailScan.created_at < end, EmailScan.label.ilike("%phishing%")
        ).count()
    )
    safe = (
        Scan.query.filter(Scan.created_at >= start, Scan.created_at < end, Scan.threat_level == "safe").count()
        + EmailScan.query.filter(
            EmailScan.created_at >= start, EmailScan.created_at < end, EmailScan.risk_label == "safe"
        ).count()
    )

    row = ScanStatistic.query.filter_by(period_type="daily", period_start=start).first()
    if not row:
        row = ScanStatistic(period_type="daily", period_start=start)
        db.session.add(row)
    row.total_scans = total
    row.spam_detections = spam
    row.phishing_detections = phishing
    row.safe_detections = safe
    db.session.commit()
