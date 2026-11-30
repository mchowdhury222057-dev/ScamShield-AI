"""Turns raw OCR lines into a screenshot analysis: redaction, scoring and line ↔ red-flag mapping."""

from app.analyzers.scoring import build_result
from app.analyzers.text_analyzer import analyze_sanitized
from app.ocr.engine import OcrOutput, RawLine
from app.redaction import redact
from app.schemas import BBox, OcrLine, OcrResult, Policy, ScreenshotAnalysisResult


def _clamp(v: float) -> float:
    return round(min(max(v, 0.0), 1.0), 4)


def normalize_bbox(line: RawLine, width: int, height: int) -> BBox:
    x = _clamp(line.left / width)
    y = _clamp(line.top / height)
    return BBox(x=x, y=y, w=_clamp(min(line.width / width, 1 - x)), h=_clamp(min(line.height / height, 1 - y)))


def build_screenshot_result(ocr: OcrOutput, size: tuple[int, int], policy: Policy) -> ScreenshotAnalysisResult:
    width, height = size
    raw_lines = [ln.text.replace("\n", " ") for ln in ocr.lines]
    raw_text = "\n".join(raw_lines)

    # Redact the whole transcript at once so context on neighbouring words still works.
    # PII patterns never span "\n", so sanitized lines stay aligned 1:1 with raw lines.
    red = redact(raw_text, policy.redaction.enabled())
    sanitized_lines = red.sanitized_text.split("\n") if raw_lines else []
    if len(sanitized_lines) != len(raw_lines):  # defensive — should never happen
        sanitized_lines = [redact(t, policy.redaction.enabled()).sanitized_text for t in raw_lines]

    analysis = analyze_sanitized(red.sanitized_text, policy)
    base = build_result(
        sanitized_text=red.sanitized_text,
        counts_by_type=red.counts_by_type,
        findings=analysis.findings,
        policy=policy,
        url_features={"urls": analysis.urls} if analysis.urls else None,
        score_override=100 if analysis.blocklisted else None,
    )

    # Character ranges of each sanitized line inside the sanitized transcript
    ranges: list[tuple[int, int]] = []
    pos = 0
    for s in sanitized_lines:
        ranges.append((pos, pos + len(s)))
        pos += len(s) + 1

    lines: list[OcrLine] = []
    for i, (raw_line, sanitized) in enumerate(zip(ocr.lines, sanitized_lines, strict=True)):
        lo, hi = ranges[i]
        flag_ids = [
            f.id
            for f in analysis.findings
            if f.start is not None and f.end is not None and f.start < hi and f.end > lo
        ]
        lines.append(
            OcrLine(
                index=i,
                raw_text=raw_line.text,
                sanitized_text=sanitized,
                confidence=raw_line.confidence,
                bbox=normalize_bbox(raw_line, width, height),
                flag_ids=sorted(set(flag_ids)),
            )
        )

    return ScreenshotAnalysisResult(
        **base.model_dump(),
        ocr=OcrResult(
            engine=ocr.engine,
            mean_confidence=ocr.mean_confidence,
            width=width,
            height=height,
            lines=lines,
        ),
    )
