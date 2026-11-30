import logging

from fastapi import Depends, FastAPI

from app import __version__
from app.advisor import llm
from app.config import get_settings
from app.ml.ml_analyzer import model_info
from app.ocr import engine
from app.ocr.preprocess import HAS_CV2
from app.routers import advisor, analyze, redact
from app.security import require_internal_key

settings = get_settings()
logging.basicConfig(level=settings.log_level.upper(), format="%(asctime)s %(levelname)s [%(name)s] %(message)s")

app = FastAPI(
    title="ScamShield AI — Analysis Service",
    version=__version__,
    description="Stateless PII redaction, scam scoring, screenshot OCR and incident-response advice. "
    "All /api/v1 routes require the X-Internal-Service-Key header.",
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
)

protected = [Depends(require_internal_key)]
app.include_router(redact.router, prefix="/api/v1", dependencies=protected)
app.include_router(analyze.router, prefix="/api/v1", dependencies=protected)
app.include_router(advisor.router, prefix="/api/v1", dependencies=protected)


@app.get("/health", tags=["health"])
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "version": __version__,
        "ocr": {"tesseract": engine.tesseract_available(), "opencv": HAS_CV2},
        "advisor_llm": llm.is_enabled(),
        "ml_model": model_info(),
    }
