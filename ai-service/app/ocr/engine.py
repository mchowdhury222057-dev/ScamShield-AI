"""OCR engines: Tesseract first, EasyOCR fallback when mean confidence is low (and easyocr is installed).

All functions here are synchronous / CPU-bound — call `recognize` via `run_in_threadpool`.
"""

import logging
from dataclasses import dataclass, field
from functools import lru_cache

import numpy as np
from PIL import Image

from app.config import get_settings
from app.ocr.preprocess import load_image, preprocess

logger = logging.getLogger(__name__)


class OcrUnavailableError(RuntimeError):
    pass


@dataclass
class RawLine:
    text: str
    confidence: float  # 0–100
    left: float  # pixel coordinates in the ORIGINAL image
    top: float
    width: float
    height: float


@dataclass
class OcrOutput:
    engine: str
    lines: list[RawLine] = field(default_factory=list)
    mean_confidence: float = 0.0


@lru_cache
def tesseract_available() -> bool:
    try:
        import pytesseract

        cmd = get_settings().tesseract_cmd
        if cmd:
            pytesseract.pytesseract.tesseract_cmd = cmd
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        logger.warning("Tesseract binary not found; OCR will rely on the EasyOCR fallback if installed")
        return False


def run_tesseract(processed: Image.Image, scale: float) -> OcrOutput:
    import pytesseract
    from pytesseract import Output

    data = pytesseract.image_to_data(
        processed, lang=get_settings().ocr_languages, config="--oem 3 --psm 3", output_type=Output.DICT
    )
    groups: dict[tuple[int, int, int], list[int]] = {}
    for i, word in enumerate(data["text"]):
        try:
            conf = float(data["conf"][i])
        except (TypeError, ValueError):
            conf = -1.0
        if conf < 0 or not str(word).strip():
            continue
        key = (int(data["block_num"][i]), int(data["par_num"][i]), int(data["line_num"][i]))
        groups.setdefault(key, []).append(i)

    lines: list[RawLine] = []
    word_confs: list[float] = []
    for idx in groups.values():
        lefts = [data["left"][i] for i in idx]
        tops = [data["top"][i] for i in idx]
        rights = [data["left"][i] + data["width"][i] for i in idx]
        bottoms = [data["top"][i] + data["height"][i] for i in idx]
        confs = [float(data["conf"][i]) for i in idx]
        word_confs.extend(confs)
        lines.append(
            RawLine(
                text=" ".join(str(data["text"][i]).strip() for i in idx),
                confidence=round(sum(confs) / len(confs), 1),
                left=min(lefts) / scale,
                top=min(tops) / scale,
                width=(max(rights) - min(lefts)) / scale,
                height=(max(bottoms) - min(tops)) / scale,
            )
        )
    lines.sort(key=lambda ln: (round(ln.top / 8), ln.left))
    mean = round(sum(word_confs) / len(word_confs), 1) if word_confs else 0.0
    return OcrOutput(engine="tesseract", lines=lines, mean_confidence=mean)


@lru_cache
def _easyocr_reader():  # pragma: no cover - heavy optional dependency
    import easyocr  # type: ignore[import-not-found]

    return easyocr.Reader(["en"], gpu=False, verbose=False)


def run_easyocr(original: Image.Image) -> OcrOutput | None:
    """Returns None when easyocr is not installed (it is an optional extra)."""
    try:
        reader = _easyocr_reader()
    except ImportError:
        logger.info("easyocr not installed; skipping OCR fallback")
        return None
    results = reader.readtext(np.asarray(original), detail=1, paragraph=False)
    lines: list[RawLine] = []
    for points, text, conf in results:
        if not str(text).strip():
            continue
        xs = [p[0] for p in points]
        ys = [p[1] for p in points]
        lines.append(
            RawLine(
                text=str(text).strip(),
                confidence=round(float(conf) * 100, 1),
                left=float(min(xs)),
                top=float(min(ys)),
                width=float(max(xs) - min(xs)),
                height=float(max(ys) - min(ys)),
            )
        )
    lines.sort(key=lambda ln: (round(ln.top / 8), ln.left))
    mean = round(sum(ln.confidence for ln in lines) / len(lines), 1) if lines else 0.0
    return OcrOutput(engine="easyocr", lines=lines, mean_confidence=mean)


def recognize(data: bytes) -> tuple[OcrOutput, tuple[int, int]]:
    """Decode → preprocess → Tesseract → (EasyOCR if confidence < threshold). Returns (output, (width, height))."""
    settings = get_settings()
    original = load_image(data, settings.max_image_pixels)
    processed, scale = preprocess(original)

    primary: OcrOutput | None = run_tesseract(processed, scale) if tesseract_available() else None
    result = primary
    if primary is None or primary.mean_confidence < settings.ocr_fallback_threshold:
        fallback = run_easyocr(original)
        if fallback is not None and (primary is None or fallback.mean_confidence > primary.mean_confidence):
            result = fallback
    if result is None:
        raise OcrUnavailableError("No OCR engine is available (install Tesseract or the easyocr extra)")
    return result, (original.width, original.height)
