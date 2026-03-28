"""Admin trusted/blocked domain management."""

from flask import flash, redirect, render_template, request, url_for

from app.admin.decorators import admin_required
from app.admin.services.log_helper import write_system_log
from app.admin import admin_bp
from app.extensions import db
from app.ml.utils.url_normalize import registered_domain
from app.models import BlockedDomain, TrustedDomain
from app.services.trusted_domains import clear_trusted_domain_cache


def _normalize_domain(value: str) -> str:
    return registered_domain(value.strip().lower())


@admin_bp.route("/domains")
@admin_required
def domains():
    tab = request.args.get("tab", "trusted")
    q = (request.args.get("q") or "").strip().lower()

    trusted_query = TrustedDomain.query
    blocked_query = BlockedDomain.query
    if q:
        trusted_query = trusted_query.filter(TrustedDomain.domain.ilike(f"%{q}%"))
        blocked_query = blocked_query.filter(BlockedDomain.domain.ilike(f"%{q}%"))

    trusted = trusted_query.order_by(TrustedDomain.domain).limit(200).all()
    blocked = blocked_query.order_by(BlockedDomain.domain).limit(200).all()
    return render_template("admin/domains.html", tab=tab, q=q, trusted=trusted, blocked=blocked)


@admin_bp.route("/domains/trusted/add", methods=["POST"])
@admin_required
def add_trusted():
    domain = _normalize_domain(request.form.get("domain", ""))
    notes = (request.form.get("notes") or "").strip()[:512]
    if not domain:
        flash("Domain is required.", "warning")
        return redirect(url_for("admin.domains", tab="trusted"))

    if TrustedDomain.query.filter_by(domain=domain).first():
        flash("Domain already exists.", "warning")
        return redirect(url_for("admin.domains", tab="trusted"))

    db.session.add(TrustedDomain(domain=domain, notes=notes or None, is_active=True))
    db.session.commit()
    clear_trusted_domain_cache()
    write_system_log("INFO", "system", f"Trusted domain added: {domain}")
    flash(f"Added trusted domain: {domain}", "success")
    return redirect(url_for("admin.domains", tab="trusted"))


@admin_bp.route("/domains/trusted/<int:domain_id>/edit", methods=["POST"])
@admin_required
def edit_trusted(domain_id: int):
    row = TrustedDomain.query.get_or_404(domain_id)
    notes = (request.form.get("notes") or "").strip()[:512]
    is_active = request.form.get("is_active") == "on"
    row.notes = notes or None
    row.is_active = is_active
    db.session.commit()
    clear_trusted_domain_cache()
    flash("Trusted domain updated.", "success")
    return redirect(url_for("admin.domains", tab="trusted"))


@admin_bp.route("/domains/trusted/<int:domain_id>/delete", methods=["POST"])
@admin_required
def delete_trusted(domain_id: int):
    row = TrustedDomain.query.get_or_404(domain_id)
    db.session.delete(row)
    db.session.commit()
    clear_trusted_domain_cache()
    flash("Trusted domain removed.", "info")
    return redirect(url_for("admin.domains", tab="trusted"))


@admin_bp.route("/domains/blocked/add", methods=["POST"])
@admin_required
def add_blocked():
    domain = _normalize_domain(request.form.get("domain", ""))
    reason = (request.form.get("reason") or "").strip()[:512]
    if not domain:
        flash("Domain is required.", "warning")
        return redirect(url_for("admin.domains", tab="blocked"))

    if BlockedDomain.query.filter_by(domain=domain).first():
        flash("Domain already blocked.", "warning")
        return redirect(url_for("admin.domains", tab="blocked"))

    db.session.add(BlockedDomain(domain=domain, reason=reason or None, is_active=True))
    db.session.commit()
    write_system_log("INFO", "system", f"Blocked domain added: {domain}")
    flash(f"Added blocked domain: {domain}", "success")
    return redirect(url_for("admin.domains", tab="blocked"))


@admin_bp.route("/domains/blocked/<int:domain_id>/edit", methods=["POST"])
@admin_required
def edit_blocked(domain_id: int):
    row = BlockedDomain.query.get_or_404(domain_id)
    reason = (request.form.get("reason") or "").strip()[:512]
    is_active = request.form.get("is_active") == "on"
    row.reason = reason or None
    row.is_active = is_active
    db.session.commit()
    flash("Blocked domain updated.", "success")
    return redirect(url_for("admin.domains", tab="blocked"))


@admin_bp.route("/domains/blocked/<int:domain_id>/delete", methods=["POST"])
@admin_required
def delete_blocked(domain_id: int):
    row = BlockedDomain.query.get_or_404(domain_id)
    db.session.delete(row)
    db.session.commit()
    flash("Blocked domain removed.", "info")
    return redirect(url_for("admin.domains", tab="blocked"))
