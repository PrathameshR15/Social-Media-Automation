import os
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, Depends, BackgroundTasks, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

from sentiment_analysis.app.config import settings
from sentiment_analysis.app.database.session import get_engine, get_db
from sentiment_analysis.app.database.models import Base
from sentiment_analysis.app.services.orchestrator import OrchestratorService
from sentiment_analysis.app.services.dashboard_service import build_dashboard_payload
from sentiment_analysis.app.agents.insight_generator import InsightGenerator

# Create tables
Base.metadata.create_all(bind=get_engine())

_DASHBOARD_DIR = Path(__file__).resolve().parents[1] / "dashboard"
_STATIC_DIR = _DASHBOARD_DIR / "static"
_INDEX_HTML = _DASHBOARD_DIR / "templates" / "index.html"

app = FastAPI(
    title="Social Media Sentiment Analysis API",
    description="API to trigger scraping, process data and return insights",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


class CollectionRequest(BaseModel):
    keywords: list[str]
    max_items: int = 50


class PipelineRunRequest(BaseModel):
    keywords: str = "MST, MST Blockchain, MST Token"
    max_items: int = 50
    require_token: bool = False


@app.get("/")
def root():
    return {"message": "Welcome to the MST Blockchain Sentiment Analysis API"}


@app.get("/health")
def health_check():
    return {"status": "ok", "environment": settings.ENVIRONMENT}


@app.post("/collect")
def collect_data(req: CollectionRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    orchestrator = OrchestratorService(db)
    # Run in background to avoid blocking
    background_tasks.add_task(orchestrator.run_pipeline, req.keywords, req.max_items)
    return {"message": "Data collection pipeline started in the background."}


@app.get("/insights")
def get_insights(db: Session = Depends(get_db)):
    generator = InsightGenerator(db)
    report = generator.generate_report()
    return {"insights": report}


@app.get("/dashboard", include_in_schema=False)
def dashboard_page():
    return FileResponse(str(_INDEX_HTML))


@app.get("/api/dashboard")
def get_dashboard_data(
    scope: str = Query(default="My Social Media Include"),
    keywords: str = Query(default="MST, MST Blockchain, MST Token"),
    platforms: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    platform_list = [p.strip().lower() for p in platforms.split(",") if p.strip()] if platforms else None
    return build_dashboard_payload(db=db, scope=scope, keywords=keywords, platforms=platform_list)


@app.post("/api/run-pipeline")
def run_pipeline_sync(req: PipelineRunRequest, db: Session = Depends(get_db)):
    if req.require_token:
        token = os.getenv("APIFY_TOKEN") or os.getenv("APIFY_API_TOKEN") or settings.APIFY_TOKEN or settings.APIFY_API_TOKEN
        if not token or token == "your_apify_api_token_here":
            raise HTTPException(status_code=400, detail="APIFY_TOKEN not set in .env. Please add it.")

    kw_list = [kw.strip() for kw in req.keywords.split(",") if kw.strip()] if req.keywords else ["MST Blockchain"]
    result = OrchestratorService(db).run_pipeline(keywords=kw_list, max_items=req.max_items)
    return {"status": "completed", "result": result}
