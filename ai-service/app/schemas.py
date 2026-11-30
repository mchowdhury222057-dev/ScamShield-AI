from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

PiiType = Literal["OTP", "PHONE", "FINANCIAL_ACCOUNT", "NATIONAL_ID", "EMAIL"]
Verdict = Literal["SAFE", "SUSPICIOUS", "HIGH_RISK_SCAM"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


# ---------- Policy (sent by the backend with every request; this service is stateless) ----------


class RedactionToggles(BaseModel):
    OTP: bool = True
    PHONE: bool = True
    FINANCIAL_ACCOUNT: bool = True
    NATIONAL_ID: bool = True
    EMAIL: bool = True

    def enabled(self) -> set[str]:
        return {k for k, v in self.model_dump().items() if v}


class Policy(BaseModel):
    safe_max_score: int = Field(29, ge=0, le=98)
    high_risk_min_score: int = Field(70, ge=1, le=100)
    allowlist: list[str] = Field(default_factory=list, max_length=500)
    blocklist: list[str] = Field(default_factory=list, max_length=500)
    redaction: RedactionToggles = Field(default_factory=RedactionToggles)

    @model_validator(mode="after")
    def _thresholds(self) -> "Policy":
        if self.safe_max_score >= self.high_risk_min_score:
            raise ValueError("safe_max_score must be lower than high_risk_min_score")
        self.allowlist = [d.strip().lower().rstrip(".") for d in self.allowlist if d.strip()]
        self.blocklist = [d.strip().lower().rstrip(".") for d in self.blocklist if d.strip()]
        return self


# ---------- Redaction ----------


class RedactRequest(BaseModel):
    text: str = Field(max_length=50_000)
    policy: Policy | None = None


class RedactionSpan(BaseModel):
    type: PiiType
    start: int
    end: int
    replacement: str


class RedactResponse(BaseModel):
    sanitized_text: str
    counts_by_type: dict[str, int]
    spans: list[RedactionSpan]


# ---------- Analysis ----------


class TextAnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    channel: str | None = Field(default=None, max_length=30)
    policy: Policy | None = None


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    policy: Policy | None = None


class RedFlag(BaseModel):
    id: str
    label: str
    category: str
    severity: Severity
    weight: float
    matched_excerpt: str | None
    explanation: str


class RedactionSummary(BaseModel):
    counts_by_type: dict[str, int]


class AnalysisResult(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    threat_category: str
    sanitized_text: str
    redaction: RedactionSummary
    red_flags: list[RedFlag]
    recommendations: list[str]
    engine_version: str
    url_features: dict[str, Any] | None = None


class BBox(BaseModel):
    """Normalized to the original image size (0.0–1.0)."""

    x: float = Field(ge=0, le=1)
    y: float = Field(ge=0, le=1)
    w: float = Field(ge=0, le=1)
    h: float = Field(ge=0, le=1)


class OcrLine(BaseModel):
    index: int
    raw_text: str
    sanitized_text: str
    confidence: float
    bbox: BBox
    flag_ids: list[str]


class OcrResult(BaseModel):
    engine: str
    mean_confidence: float
    width: int
    height: int
    lines: list[OcrLine]


class ScreenshotAnalysisResult(AnalysisResult):
    ocr: OcrResult


# ---------- Advisor ----------


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class FlagRef(BaseModel):
    id: str
    label: str


class ScanContext(BaseModel):
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    threat_category: str
    red_flags: list[FlagRef] = Field(default_factory=list, max_length=50)


class AdvisorRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    scan_context: ScanContext
    messages: list[ChatMessage] = Field(min_length=1, max_length=30)


class AdvisorResponse(BaseModel):
    reply: str
    playbook_id: str
    actions: list[str]
    source: Literal["playbook", "llm"]
