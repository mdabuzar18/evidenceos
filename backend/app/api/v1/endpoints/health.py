import os
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text, func, select
from sqlalchemy.orm import Session
from app.core.config import settings
from app.database.session import get_db
from app.schemas.health import HealthResponse, ServiceHealth
from app.models.entities import Dataset, ModelVersion, Alert, Investigation

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def check_health(db: Session = Depends(get_db)):
    # 1. Database check
    db_status = "healthy"
    db_msg = "SQLite database connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        db_status = "error"
        db_msg = f"Database error: {str(e)}"

    # 2. Storage check
    dirs = {
        "uploads": os.path.exists(settings.UPLOAD_DIR),
        "samples": os.path.exists(settings.SAMPLES_DIR),
        "models": os.path.exists(settings.MODEL_DIR),
        "reports": os.path.exists(settings.REPORT_DIR),
    }
    storage_ok = all(dirs.values())

    # 3. AI Service status
    has_gemini = bool(settings.GEMINI_API_KEY.strip())
    ai_status = {
        "status": "operational",
        "message": "Gemini API provider active" if has_gemini else "Deterministic local fallback active (offline-ready)",
        "details": {
            "provider": "gemini" if has_gemini else "deterministic_local",
            "model": settings.GEMINI_MODEL if has_gemini else "rule_based_correlator",
            "local_fallback_enabled": settings.USE_LOCAL_FALLBACK,
        }
    }

    # 4. Basic stats
    stats = {
        "datasets": db.query(func.count(Dataset.id)).scalar() or 0,
        "models": db.query(func.count(ModelVersion.id)).scalar() or 0,
        "alerts": db.query(func.count(Alert.id)).scalar() or 0,
        "investigations": db.query(func.count(Investigation.id)).scalar() or 0,
    }

    return HealthResponse(
        status="ok" if db_status == "healthy" else "degraded",
        project=settings.PROJECT_NAME,
        version=settings.PROJECT_VERSION,
        timestamp=datetime.now(timezone.utc),
        database=ServiceHealth(
            status=db_status,
            message=db_msg,
            details={"engine": "sqlite", "path": settings.DATABASE_URL}
        ),
        storage=ServiceHealth(
            status="healthy" if storage_ok else "warning",
            message="Storage directories verified" if storage_ok else "Some storage paths missing",
            details=dirs
        ),
        ai_service=ServiceHealth(
            status=ai_status["status"],
            message=ai_status["message"],
            details=ai_status["details"]
        ),
        stats=stats
    )
