"""Admin log viewer routes."""

from flask import render_template, request

from app.admin.decorators import admin_required
from app.admin import admin_bp
from app.models import CrawlerLog, EmailScan, Scan, SystemLog, TrainingLog, User


@admin_bp.route("/logs")
@admin_required
def logs():
    category = (request.args.get("category") or "scan").strip().lower()
    q = (request.args.get("q") or "").strip()

    system_logs = []
    scan_logs = []
    email_logs = []
    training_logs = []
    crawler_logs = []

    if category in ("system", "prediction", "auth", "error", "all"):
        query = SystemLog.query
        if category != "all":
            if category == "error":
                query = query.filter(SystemLog.level.in_(["ERROR", "CRITICAL", "WARNING"]))
            else:
                query = query.filter_by(category=category)
        if q:
            query = query.filter(SystemLog.message.ilike(f"%{q}%"))
        system_logs = query.order_by(SystemLog.created_at.desc()).limit(100).all()

    if category in ("scan", "all"):
        query = Scan.query.join(User)
        if q:
            query = query.filter(Scan.input_text.ilike(f"%{q}%") | Scan.label.ilike(f"%{q}%"))
        scan_logs = query.order_by(Scan.created_at.desc()).limit(100).all()

        eq = EmailScan.query.join(User)
        if q:
            eq = eq.filter(EmailScan.subject.ilike(f"%{q}%") | EmailScan.sender.ilike(f"%{q}%"))
        email_logs = eq.order_by(EmailScan.created_at.desc()).limit(100).all()

    if category in ("training", "all"):
        training_logs = TrainingLog.query.order_by(TrainingLog.created_at.desc()).limit(50).all()

    if category in ("crawler", "all"):
        crawler_logs = CrawlerLog.query.order_by(CrawlerLog.created_at.desc()).limit(50).all()

    return render_template(
        "admin/logs.html",
        category=category,
        q=q,
        system_logs=system_logs,
        scan_logs=scan_logs,
        email_logs=email_logs,
        training_logs=training_logs,
        crawler_logs=crawler_logs,
    )
