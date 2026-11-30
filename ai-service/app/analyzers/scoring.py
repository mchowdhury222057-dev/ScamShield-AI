"""Deterministic weighted scoring: noisy-OR combination of independent signals."""

from typing import Any

from app.analyzers.signals import SEVERITY_RANK, Finding
from app.schemas import AnalysisResult, Policy, RedactionSummary

ENGINE_VERSION = "heuristics-1.0.0"


def noisy_or(weights: list[float]) -> int:
    """score = 100 × (1 − Π(1 − wᵢ)). Each signal independently raises the probability of fraud."""
    remaining = 1.0
    for w in weights:
        remaining *= 1.0 - min(max(w, 0.0), 1.0)
    return round(100 * (1.0 - remaining))


def verdict_for(score: int, policy: Policy) -> str:
    if score <= policy.safe_max_score:
        return "SAFE"
    if score >= policy.high_risk_min_score:
        return "HIGH_RISK_SCAM"
    return "SUSPICIOUS"


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.w, -SEVERITY_RANK[f.sev], f.id))


VERDICT_RECOMMENDATIONS: dict[str, list[str]] = {
    "HIGH_RISK_SCAM": [
        "Do not reply, click links, or call numbers in this message.",
        "Block the sender and report the message to the Community Scam Radar.",
    ],
    "SUSPICIOUS": [
        "Verify the sender through an official channel before acting.",
        "Do not share personal or financial details until the request is confirmed.",
    ],
    "SAFE": [
        "No strong scam indicators were found. Stay alert for unexpected requests for money, codes or personal details.",
    ],
}

CATEGORY_RECOMMENDATIONS: dict[str, list[str]] = {
    "FINANCIAL_WALLET_FRAUD": [
        "Open your bKash / Nagad / Rocket app and check your real balance — fake “Cash In” SMS trick you into "
        "“returning” money that never arrived.",
        "Never send money back to a personal number or share your PIN/OTP. Genuine receipts come from the provider's "
        "official sender, not an 01X number. Call the official helpline (bKash 16247, Nagad 16167, Rocket 16216) if unsure.",
    ],
    "SPAM": ["Treat unexpected messages like this with caution — don't reply, click links or share any details."],
    "OTP_HARVESTING": [
        "Never share OTPs, PINs or passwords — no legitimate bank, wallet or company will ask for them.",
        "If you already shared a code, contact your provider immediately to lock the account and change your PIN.",
    ],
    "CREDENTIAL_HARVESTING": [
        "Do not enter passwords, card or ID details on pages opened from messages — type the official address yourself.",
    ],
    "ACCOUNT_THREAT": ["Check your account status in the official app; real providers do not threaten suspension by SMS."],
    "URGENCY": ["Take your time — urgency is a pressure tactic. Legitimate organizations allow you to verify."],
    "ADVANCE_FEE": ["Never pay a fee, tax or deposit to receive a prize, loan, job or inheritance."],
    "PAYMENT_FRAUD": ["Never pay with gift cards or cryptocurrency on request — these payments cannot be reversed."],
    "INVESTMENT_FRAUD": ["Treat guaranteed or very high returns as fraud; check the platform with your financial regulator."],
    "DELIVERY_SCAM": ["Track parcels only in the courier's official app or website using your own tracking number."],
    "IMPERSONATION": ["Call the person or organization back on a number you already know to confirm the request."],
    "BRAND_IMPERSONATION": ["Contact the company through its official app or website instead of using links in the message."],
    "TECH_SUPPORT": ["Do not call numbers from pop-ups or install remote-access apps (AnyDesk, TeamViewer) for strangers."],
    "SOCIAL_ENGINEERING": ["Talk to someone you trust before sending money or keeping a request secret."],
    "PHISHING_URL": ["Do not open the link. If you did, do not enter any information and close the page."],
    "SUSPICIOUS_URL": ["Inspect the full link before opening it; when in doubt, navigate to the site manually."],
}


def recommendations_for(verdict: str, findings: list[Finding]) -> list[str]:
    out: list[str] = list(VERDICT_RECOMMENDATIONS[verdict])
    if verdict != "SAFE":
        for f in rank(findings):
            for rec in CATEGORY_RECOMMENDATIONS.get(f.signal.category, []):
                if rec not in out:
                    out.append(rec)
    return out[:6]


def build_result(
    *,
    sanitized_text: str,
    counts_by_type: dict[str, int],
    findings: list[Finding],
    policy: Policy,
    url_features: dict[str, Any] | None = None,
    score_override: int | None = None,
    score_cap: int | None = None,
) -> AnalysisResult:
    ranked = rank(findings)
    score = noisy_or([f.w for f in ranked]) if score_override is None else score_override
    if score_cap is not None:
        score = min(score, score_cap)
    verdict = verdict_for(score, policy)
    # The ML classifier says *that* a message looks like spam, not *what kind* of scam it is,
    # so the threat category comes from the strongest rule-based signal whenever one exists.
    typed = [f for f in ranked if f.id != "ml_spam_pattern"]
    lead = (typed or ranked)[0] if ranked else None
    category = lead.signal.category if lead and verdict != "SAFE" else "NONE"
    return AnalysisResult(
        risk_score=score,
        verdict=verdict,  # type: ignore[arg-type]
        threat_category=category,
        sanitized_text=sanitized_text,
        redaction=RedactionSummary(counts_by_type=counts_by_type),
        red_flags=[f.to_red_flag() for f in ranked],
        recommendations=recommendations_for(verdict, ranked),
        engine_version=ENGINE_VERSION,
        url_features=url_features,
    )
