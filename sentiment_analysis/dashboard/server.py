"""Standalone ASGI entrypoint serving the HTML/CSS dashboard at `/` on port 8501."""

from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.main import app as api_app

_DASHBOARD_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _DASHBOARD_DIR / "static"
_INDEX_HTML = _DASHBOARD_DIR / "templates" / "index.html"

app = FastAPI(title="MST Blockchain Sentiment Analysis Dashboard")

if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_root():
    return FileResponse(str(_INDEX_HTML))


# Expose all API routes (/api/dashboard, /api/run-pipeline, /health, /collect, /insights, /dashboard)
app.mount("/", api_app)
