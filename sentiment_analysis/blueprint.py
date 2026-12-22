"""Independent Flask Blueprint for the MST Blockchain Sentiment Analysis module."""

import os
from pathlib import Path
from flask import Blueprint, jsonify, request, send_file, send_from_directory

from sentiment_analysis.app.config import settings
from sentiment_analysis.app.database.models import Base
from sentiment_analysis.app.database.session import SessionLocal, get_engine

_BASE_DIR = Path(__file__).resolve().parent
_DASHBOARD_DIR = _BASE_DIR / "dashboard"
_STATIC_DIR = _DASHBOARD_DIR / "static"
_INDEX_HTML = _DASHBOARD_DIR / "templates" / "index.html"

_tables_ready = False


def _ensure_tables():
    global _tables_ready
    if not _tables_ready:
        Base.metadata.create_all(bind=get_engine())
        _tables_ready = True


sentiment_bp = Blueprint("sentiment", __name__, url_prefix="/sentiment")


@sentiment_bp.route("", methods=["GET"])
@sentiment_bp.route("/", methods=["GET"])
def sentiment_dashboard_page():
    return send_file(str(_INDEX_HTML))


@sentiment_bp.route("/static/<path:filename>", methods=["GET"])
def sentiment_static(filename):
    return send_from_directory(str(_STATIC_DIR), filename)


@sentiment_bp.route("/health", methods=["GET"])
def sentiment_health():
    return jsonify({"status": "ok", "environment": settings.ENVIRONMENT})


@sentiment_bp.route("/api/dashboard", methods=["GET"])
def sentiment_dashboard_data():
    from sentiment_analysis.app.services.dashboard_service import build_dashboard_payload
    _ensure_tables()
    scope = request.args.get("scope", "My Social Media Include")
    keywords = request.args.get("keywords", "MST, MST Blockchain, MST Token")
    platforms_raw = request.args.get("platforms")
    platform_list = (
        [p.strip().lower() for p in platforms_raw.split(",") if p.strip()]
        if platforms_raw
        else None
    )
    db = SessionLocal()
    try:
        payload = build_dashboard_payload(
            db=db,
            scope=scope,
            keywords=keywords,
            platforms=platform_list,
        )
        return jsonify(payload)
    finally:
        db.close()


@sentiment_bp.route("/api/run-pipeline", methods=["POST"])
def sentiment_run_pipeline():
    from sentiment_analysis.app.services.orchestrator import OrchestratorService
    _ensure_tables()
    data = request.get_json(silent=True) or {}
    keywords = str(data.get("keywords", "MST, MST Blockchain, MST Token"))
    try:
        max_items = int(data.get("max_items", 50))
    except (TypeError, ValueError):
        max_items = 50
    require_token = bool(data.get("require_token", False))

    if require_token:
        token = (
            os.getenv("APIFY_TOKEN")
            or os.getenv("APIFY_API_TOKEN")
            or settings.APIFY_TOKEN
            or settings.APIFY_API_TOKEN
        )
        if not token or token == "your_apify_api_token_here":
            return (
                jsonify({"detail": "APIFY_TOKEN not set in .env. Please add it."}),
                400,
            )

    kw_list = (
        [kw.strip() for kw in keywords.split(",") if kw.strip()]
        if keywords
        else ["MST Blockchain"]
    )
    db = SessionLocal()
    try:
        result = OrchestratorService(db).run_pipeline(
            keywords=kw_list,
            max_items=max_items,
        )
        return jsonify({"status": "completed", "result": result})
    finally:
        db.close()


@sentiment_bp.route("/insights", methods=["GET"])
def sentiment_insights():
    from sentiment_analysis.app.agents.insight_generator import InsightGenerator
    _ensure_tables()
    db = SessionLocal()
    try:
        report = InsightGenerator(db).generate_report()
        return jsonify({"insights": report})
    finally:
        db.close()
