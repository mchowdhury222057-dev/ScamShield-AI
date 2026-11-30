"""Lexical / NLP heuristics over *sanitized* text (PII already redacted, so excerpts never leak it)."""

import re
from dataclasses import dataclass, field
from typing import Any

from app.analyzers.brands import RISKY_TLDS, TEXT_BRAND_RE
from app.analyzers.scoring import build_result
from app.analyzers.signals import Finding, dedupe, finding
from app.analyzers.url_analyzer import InvalidUrlError, analyze_url
from app.redaction import redact
from app.schemas import AnalysisResult, Policy

I = re.IGNORECASE
# Sentence-internal gap (may cross OCR line breaks and decimals like "0.05", never sentence punctuation)
GAP = r"(?:[^.!?]|\.(?=\d)){0,40}?"

NEGATION_RE = re.compile(
    r"\b(do not|don't|dont|never|not|no one|nobody|won't|will never|should not|shouldn't)\b[^.!?]{0,25}$", I
)


@dataclass(frozen=True)
class Rule:
    signal_id: str
    pattern: re.Pattern[str]
    negatable: bool = False


RULES: tuple[Rule, ...] = (
    Rule("otp_harvesting", re.compile(
        rf"\b(share|send|give|tell|provide|forward|reply with|read out|confirm|disclose)\b{GAP}"
        r"\b(otp|one[- ]time (?:password|passcode|code|pin)|verification code|security code|pin|passcode|code)\b"
        r"(?:\s*\[OTP_REDACTED\])?", I), negatable=True),
    Rule("otp_harvesting", re.compile(
        rf"\[OTP_REDACTED\]{GAP}\b(to|with) (us|our|the) (agent|officer|representative|team|caller|executive)", I),
        negatable=True),
    Rule("credential_request", re.compile(
        rf"\b(confirm|verify|update|provide|send|share|submit|reply with|enter|re-?enter|give)\b{GAP}"
        r"\b(password|passcode|login details|credentials|card (?:number|details)|cvv|cvc|expiry date|"
        r"bank (?:details|information)|account (?:details|information|number)|billing (?:details|information|info)|"
        r"personal (?:details|information)|nid|national id|ssn|social security(?: number)?|date of birth)\b", I),
        negatable=True),
    Rule("info_update_request", re.compile(
        r"\b(update|verify|confirm|validate|re-?activate)\s+(?:your\s+)?(?:account\s+|billing\s+|personal\s+|"
        r"delivery\s+|shipping\s+|kyc\s+)?(details|information|info|address|kyc)\b", I), negatable=True),
    Rule("account_threat", re.compile(
        rf"\b(account|card|wallet|sim|service|membership|subscription|profile|number)\b{GAP}"
        r"\b(blocked|suspended|locked|deactivated|disabled|closed|on hold|restricted|terminated|frozen|"
        r"compromised|unauthori[sz]ed)\b", I)),
    Rule("artificial_urgency", re.compile(
        r"\b(urgent(?:ly)?|immediately|right away|asap|act now|final (?:notice|warning|reminder)|last chance|"
        r"expires? (?:today|soon|tonight)|limited (?:time|slots?|offer)|within \d+\s?(?:minutes?|mins?|hours?|hrs?|h)\b|"
        r"in the next \d+\s?(?:minutes?|mins?|hours?|hrs?)|before (?:midnight|it'?s too late)|today only)", I)),
    Rule("prize_lure", re.compile(
        r"\b(congratulations?|you(?:'ve| have)? won|winner|lottery|jackpot|lucky draw|prize|inheritance|"
        r"beneficiary|compensation fund|unclaimed (?:funds?|money)|cash reward)\b", I)),
    Rule("upfront_fee", re.compile(
        r"\b(processing|release|clearance|handling|registration|activation|transfer|delivery|customs|insurance|"
        r"verification|training)\s+(fee|charge|tax|cost|deposit)s?\b|"
        rf"\bpay\b{GAP}\b(small |one[- ]time |refundable )?(fee|charge|deposit|tax)\b", I)),
    Rule("gift_card_payment", re.compile(
        r"\b(gift ?cards?|itunes cards?|google play (?:cards?|codes?|gift)|steam (?:cards?|wallet codes?)|"
        r"amazon (?:gift )?cards?|vouchers? codes?)\b", I)),
    Rule("crypto_payment", re.compile(
        rf"\b(send|transfer|deposit|pay|invest)\b{GAP}\b(btc|bitcoin|eth|ethereum|usdt|tether|crypto(?:currency)?|"
        r"wallet address)\b", I)),
    Rule("guaranteed_returns", re.compile(
        r"\b(guaranteed (?:returns?|profits?|income|payout)|\d+\s?% (?:daily|weekly|monthly)? ?(?:returns?|profits?)|"
        r"\d+\s?% (?:daily|per day|a day|weekly)|double your (?:money|investment|bitcoin)|risk[- ]free (?:investment|profit|returns?)|"
        r"withdraw anytime)", I)),
    Rule("delivery_lure", re.compile(
        rf"\b(parcel|package|shipment|delivery|courier|consignment)\b{GAP}"
        r"(failed|could not be delivered|couldn'?t be delivered|unable to deliver|on hold|held at|incomplete address|"
        r"redelivery|re-delivery|customs|unpaid|pending)", I)),
    Rule("authority_impersonation", re.compile(
        r"\b(this is (?:your|the) (?:manager|boss|ceo|director|bank|police|tax office|hr)|"
        r"(?:irs|police|customs|tax authority|government|court|fbi|cid|rab)\b[^.!?]{0,40}"
        r"\b(?:arrest|warrant|penalty|fine|legal action|case against you))", I)),
    Rule("tech_support", re.compile(
        rf"\b((?:virus|infected|malware|hacked|trojan)\b{GAP}\b(?:call|contact|dial)|"
        r"install (?:anydesk|teamviewer|quick ?support|remote (?:access|desktop))|"
        r"(?:microsoft|apple|windows) (?:support|technician|security) (?:team|alert|department))", I)),
    Rule("secrecy_request", re.compile(
        r"\b(don'?t tell (?:anyone|anybody|your)|keep (?:this|it) (?:secret|confidential|between us)|"
        r"do not (?:inform|tell) (?:anyone|your bank|the bank))", I)),
    Rule("emergency_money", re.compile(
        rf"\b((?:stuck|stranded|detained|arrested|in hospital|had an accident)\b{GAP}\b(?:send|need|transfer)\b|"
        rf"\b(?:send|need|transfer)\b{GAP}\b(?:money|funds|cash)\b{GAP}\b(?:ticket|flight|hospital|emergency|bail|surgery))", I)),
    Rule("job_fee", re.compile(
        rf"\b((?:work from home|data entry|part[- ]time job|online job|job offer)\b[^.!?]{{0,80}}?\b(?:fee|deposit|registration|pay)|"
        r"earn \$?\d[\d,]*\s?(?:per|a|/) ?(?:day|hour|week))\b", I)),
)

COMMON_TLDS = frozenset(
    {"com", "net", "org", "io", "co", "info", "biz", "me", "app", "dev", "ai", "bd", "in", "uk", "us", "ly", "gl",
     "ru", "cn", "de", "fr", "br", "au", "ca", "pk", "ng", "edu", "gov", "tv", "cc", "ws", "to", "page", "id", "pw"}
) | RISKY_TLDS

URL_IN_TEXT_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'`]+"
    r"|(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})"
    r"(?::\d{2,5})?(?:/[^\s<>\"'`]*)?",
    I,
)
TRAILING_PUNCT = ".,;:!?)]}'\""

CAPS_WORD_RE = re.compile(r"\b[A-Z]{4,}\b")

# ---- Bangladesh MFS (bKash / Nagad / Rocket / Upay) fake transaction receipts ----
MFS_RECEIPT_TERMS_RE = re.compile(
    r"\b(cash[\s-]?in|cash[\s-]?out|send[\s-]?money|received?\s+money|money\s+received|you\s+have\s+received|"
    r"trx\s?id|txn\s?id|balance\s*:?\s*(?:tk|bdt)|fee\s*:?\s*(?:tk|bdt))\b",
    I,
)
# A personal 11-digit local number (or its redaction token) presented as the sender / source of the money
PERSONAL_NUMBER = r"(?:\[PHONE_REDACTED\]|(?:\+?88)?01[3-9]\d{8}\b|(?:\+?88)?01[3-9]\d{2}-\d{6}\b)"
MFS_PHONE_SOURCE_RE = re.compile(rf"\b(?:from|by|sender|sent\s+by|texting\s+with)\s*:?\s*{PERSONAL_NUMBER}", I)
# Real receipts end "TrxID XXXXXXXX at 01/12/2026 10:30"; copied templates are often cut off: "TrxID XXXXXXXX at."
MFS_TRUNCATED_RECEIPT_RE = re.compile(r"\btrx\s?id\s*:?\s*[A-Z0-9]{6,14}\s+at\s*(?:\.|$|(?=[^\s\d/]))", I | re.M)
# "Sent by mistake, please return it" — the follow-up pressure of the fake Cash-In scam (English + romanised Bangla)
MFS_RETURN_PRESSURE_RE = re.compile(
    r"\b(?:return|send\s+(?:it\s+|the\s+money\s+)?back|refund|by\s+mistake|mistakenly|wrong\s+number|"
    r"ferot|ferat|phirot|bhul\s+kore|vul\s+kore)\b",
    I,
)
# Weight when the only evidence is a personal number as the source: genuine Cash In receipts also show the
# agent's 01X number, so on its own this raises a message to SUSPICIOUS, not HIGH_RISK_SCAM.
MFS_UNCORROBORATED_WEIGHT = 0.40


def _mfs_fake_receipt(text: str, *, malformed_link: bool) -> Finding | None:
    """Fake MFS receipt: receipt wording plus (a) a truncated template, or (b) a personal 01X number as the
    source. (b) only reaches full weight when corroborated by a malformed brand link or "return the money"
    pressure; otherwise it is reported at reduced weight because genuine receipts look similar."""
    term = MFS_RECEIPT_TERMS_RE.search(text)
    if not term:
        return None
    truncated = MFS_TRUNCATED_RECEIPT_RE.search(text)
    source = MFS_PHONE_SOURCE_RE.search(text)
    if not (truncated or source):
        return None
    pressure = MFS_RETURN_PRESSURE_RE.search(text)
    corroborated = bool(truncated or malformed_link or pressure)

    anchor = source or truncated
    assert anchor is not None
    start = min(term.start(), anchor.start())
    end = max(term.end(), anchor.end())
    if end - start > 160:  # keep the excerpt focused on the decisive evidence
        start, end = anchor.start(), anchor.end()

    reasons = []
    if source:
        reasons.append("it names a personal 01X mobile number as the sender/source of the money")
    if truncated:
        reasons.append("the TrxID line is cut off with no date/time (“at.”), a hallmark of copied templates")
    if malformed_link:
        reasons.append("it links to a malformed brand address instead of the official app")
    if pressure:
        reasons.append("it pushes you to return or resend money")

    if corroborated:
        explanation = (
            "This looks like a fake mobile-money receipt: " + "; ".join(reasons) + ". Genuine bKash/Nagad/Rocket "
            "receipts come from the provider's official sender — check your balance in the official app before acting."
        )
        return finding("mfs_fake_receipt", text[start:end], start, end, explanation)

    explanation = (
        "This is a mobile-money receipt that names a personal 01X number as the source. Genuine Cash In receipts "
        "show the agent's number too, so this alone is not proof of fraud — but fake receipts look exactly like this. "
        "Check the sender is the official bKash/Nagad/Rocket name and confirm the balance in the official app "
        "before sending anything back."
    )
    return finding("mfs_fake_receipt", text[start:end], start, end, explanation,
                   weight=MFS_UNCORROBORATED_WEIGHT, severity="MEDIUM")


@dataclass
class TextAnalysis:
    findings: list[Finding] = field(default_factory=list)
    urls: list[dict[str, Any]] = field(default_factory=list)
    blocklisted: bool = False


def _negated(text: str, start: int) -> bool:
    return bool(NEGATION_RE.search(text[max(0, start - 40) : start]))


def _first_match(rule: Rule, text: str) -> re.Match[str] | None:
    for m in rule.pattern.finditer(text):
        if rule.negatable and _negated(text, m.start()):
            continue
        return m
    return None


def extract_urls(text: str) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for m in URL_IN_TEXT_RE.finditer(text):
        url = m.group(0).rstrip(TRAILING_PUNCT)
        if not url:
            continue
        if not re.match(r"(?:https?://|www\.)", url, I):
            host = url.split("/")[0].split(":")[0].lower()
            tld = host.rsplit(".", 1)[-1]
            if tld not in COMMON_TLDS and not tld.startswith("xn--"):
                continue
        out.append((url, m.start()))
    return out


def analyze_sanitized(text: str, policy: Policy, *, use_ml: bool = True) -> TextAnalysis:
    result = TextAnalysis()
    findings: list[Finding] = []

    for rule in RULES:
        m = _first_match(rule, text)
        if m:
            findings.append(finding(rule.signal_id, m.group(0), m.start(), m.end()))

    ids = {f.id for f in findings}
    if "credential_request" in ids:
        findings = [f for f in findings if f.id != "info_update_request"]

    caps = CAPS_WORD_RE.findall(text)
    if len([w for w in caps if w not in {"OTP", "PIN", "NID", "CVV", "HTTP", "HTTPS", "REDACTED"}]) >= 3 or "!!!" in text:
        m = CAPS_WORD_RE.search(text) or re.search(r"!!!", text)
        if m:
            findings.append(finding("shouting", m.group(0), m.start(), m.end()))

    for url, start in extract_urls(text):
        try:
            ua = analyze_url(url, allowlist=policy.allowlist, blocklist=policy.blocklist, excerpt_offset=start, display=url)
        except InvalidUrlError:
            continue
        result.urls.append({**ua.features, "url": url})
        if ua.blocklisted:
            result.blocklisted = True
        if ua.allowlisted and not ua.blocklisted:
            continue
        findings.extend(ua.findings)

    # MFS receipt check runs after URL analysis: a malformed brand link corroborates a personal-number source
    mfs = _mfs_fake_receipt(text, malformed_link=any(f.id == "malformed_brand_url" for f in findings))
    if mfs:
        findings.append(mfs)

    # Brand mention only counts as impersonation when combined with other meaningful signals
    supporting = [f for f in findings if f.w >= 0.15 and f.id != "shouting"]
    # Ignore brand names that are part of another finding (e.g. "Google Play gift cards")
    brand = next(
        (
            m
            for m in TEXT_BRAND_RE.finditer(text)
            if not any(f.start is not None and f.end is not None and f.start < m.end() and f.end > m.start()
                       for f in findings)
        ),
        None,
    )
    if brand and supporting:
        findings.append(finding("brand_impersonation", brand.group(0), brand.start(), brand.end(),
                                f"The message invokes “{brand.group(0)}” alongside other scam signals."))

    # Statistical second opinion — added after the brand check so it never "supports" impersonation by itself
    if use_ml:
        from app.ml.ml_analyzer import ml_finding  # local import: keeps sklearn off the import path of pure rules

        ml = ml_finding(text)
        if ml:
            findings.append(ml)

    result.findings = dedupe(findings)
    return result


def analyze_text(text: str, channel: str | None, policy: Policy) -> AnalysisResult:
    red = redact(text, policy.redaction.enabled())
    analysis = analyze_sanitized(red.sanitized_text, policy)
    url_features = {"urls": analysis.urls} if analysis.urls else None
    return build_result(
        sanitized_text=red.sanitized_text,
        counts_by_type=red.counts_by_type,
        findings=analysis.findings,
        policy=policy,
        url_features=url_features,
        score_override=100 if analysis.blocklisted else None,
    )


def analyze_url_request(url: str, policy: Policy) -> AnalysisResult:
    red = redact(url, policy.redaction.enabled())
    ua = analyze_url(url, allowlist=policy.allowlist, blocklist=policy.blocklist, display=red.sanitized_text)
    enabled = policy.redaction.enabled()
    for f in ua.findings:
        if f.excerpt:
            f.excerpt = redact(f.excerpt, enabled).sanitized_text
    return build_result(
        sanitized_text=red.sanitized_text,
        counts_by_type=red.counts_by_type,
        findings=ua.findings,
        policy=policy,
        url_features=ua.features,
        score_override=100 if ua.blocklisted else None,
        score_cap=policy.safe_max_score if ua.allowlisted and not ua.blocklisted else None,
    )
