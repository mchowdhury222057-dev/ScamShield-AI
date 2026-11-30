from fastapi import APIRouter

from app.redaction import redact
from app.schemas import Policy, RedactionSpan, RedactRequest, RedactResponse

router = APIRouter(tags=["redaction"])


@router.post("/redact", response_model=RedactResponse)
def redact_text(req: RedactRequest) -> RedactResponse:
    policy = req.policy or Policy()
    result = redact(req.text, policy.redaction.enabled())
    return RedactResponse(
        sanitized_text=result.sanitized_text,
        counts_by_type=result.counts_by_type,
        spans=[RedactionSpan(type=s.type, start=s.start, end=s.end, replacement=s.replacement) for s in result.spans],  # type: ignore[arg-type]
    )
