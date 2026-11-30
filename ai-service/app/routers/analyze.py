import logging

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from app.analyzers.text_analyzer import analyze_text, analyze_url_request
from app.analyzers.url_analyzer import InvalidUrlError
from app.config import get_settings
from app.ocr import engine
from app.ocr.mapping import build_screenshot_result
from app.ocr.preprocess import InvalidImageError, detect_image_type
from app.schemas import AnalysisResult, Policy, ScreenshotAnalysisResult, TextAnalyzeRequest, UrlAnalyzeRequest

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/analyze", tags=["analysis"])


@router.post("/text", response_model=AnalysisResult)
def analyze_text_endpoint(req: TextAnalyzeRequest) -> AnalysisResult:
    return analyze_text(req.text, req.channel, req.policy or Policy())


@router.post("/url", response_model=AnalysisResult)
def analyze_url_endpoint(req: UrlAnalyzeRequest) -> AnalysisResult:
    try:
        return analyze_url_request(req.url, req.policy or Policy())
    except InvalidUrlError as exc:
        raise HTTPException(422, detail=str(exc)) from exc


@router.post("/screenshot", response_model=ScreenshotAnalysisResult)
async def analyze_screenshot_endpoint(
    file: UploadFile = File(..., description="PNG, JPG or WEBP screenshot (max 10 MB)"),
    policy: str | None = Form(default=None, description="Policy JSON"),
) -> ScreenshotAnalysisResult:
    settings = get_settings()

    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, detail="Screenshot exceeds the 10 MB limit")
    if not data:
        raise HTTPException(400, detail="Empty file")
    if detect_image_type(data) is None:
        raise HTTPException(415, detail="Only PNG, JPG and WEBP screenshots are supported")

    try:
        parsed_policy = Policy.model_validate_json(policy) if policy else Policy()
    except ValidationError as exc:
        raise HTTPException(422, detail="Invalid policy JSON") from exc

    try:
        ocr_output, size = await run_in_threadpool(engine.recognize, data)
    except InvalidImageError as exc:
        raise HTTPException(415, detail=str(exc)) from exc
    except engine.OcrUnavailableError as exc:
        logger.error("OCR unavailable: %s", exc)
        raise HTTPException(503, detail="OCR engine is not available") from exc

    return build_screenshot_result(ocr_output, size, parsed_policy)
