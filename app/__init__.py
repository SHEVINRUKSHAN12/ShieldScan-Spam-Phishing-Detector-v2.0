# Load .env + OAuth dev transport before any Google OAuth modules import
from app.env_bootstrap import bootstrap_environment

bootstrap_environment()

import os

from flask import redirect, url_for
from flask_login import current_user

from app.config import BASE_DIR, Config
from app.extensions import db, login_manager
from app.models import User


def create_app(config_class=Config):
    """Application factory."""
    from flask import Flask

    app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )
    app.config.from_object(config_class)

    import logging

    if not app.debug and not app.logger.handlers:
        logging.basicConfig(level=logging.INFO)
    app.logger.setLevel(logging.INFO)

    # Ensure instance folder exists for SQLite
    instance_path = os.path.join(BASE_DIR, "instance")
    os.makedirs(instance_path, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    @login_manager.unauthorized_handler
    def unauthorized():
        """Return JSON for AJAX/fetch calls instead of an HTML login redirect."""
        from flask import jsonify, request

        wants_json = (
            request.is_json
            or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or request.accept_mimetypes.best == "application/json"
        )
        if wants_json:
            return jsonify({
                "ok": False,
                "success": False,
                "error": "Please log in again.",
                "message": "Please log in again.",
            }), 401
        return redirect(url_for("auth.login"))

    # Blueprints
    from app.auth import auth_bp
    from app.routes import dashboard_bp, profile_bp
    from app.routes.gmail import gmail_bp
    from app.admin import admin_bp
    from app.routes.crawler import crawler_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(gmail_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(crawler_bp)

    with app.app_context():
        from app.db_migrate import ensure_schema
        from app.admin.bootstrap import ensure_default_admin

        ensure_schema()
        ensure_default_admin()

    from app.tasks.gmail_sync import init_gmail_scheduler

    init_gmail_scheduler(app)

    @app.route("/")
    def root():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard.index"))
        return redirect(url_for("auth.login"))

    return app
