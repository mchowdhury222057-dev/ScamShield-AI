"""PII candidate patterns.

Pass 1 (this module) proposes candidates from regexes and from keyword context around bare digit runs.
Pass 2 (redactor.py) resolves overlaps by priority and applies replacements right-to-left.

Patterns deliberately never match across a newline so that redacted text keeps a 1:1 line mapping
with the original (required for OCR line alignment).
"""

import re
from dataclasses import dataclass

REPLACEMENTS: dict[str, str] = {
    "OTP": "[OTP_REDACTED]",
    "PHONE": "[PHONE_REDACTED]",
    "FINANCIAL_ACCOUNT": "[ACCOUNT_REDACTED]",
    "NATIONAL_ID": "[NID_REDACTED]",
    "EMAIL": "[EMAIL_REDACTED]",
}

REDACTION_TOKEN_RE = re.compile(r"\[(?:OTP|PHONE|ACCOUNT|NID|EMAIL)_REDACTED\]")


@dataclass(frozen=True)
class Candidate:
    type: str
    start: int
    end: int
    priority: int


# ---------- Structural patterns ----------

EMAIL_RE = re.compile(r"(?<![\w.+%-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")

# 13–19 digit card numbers, optionally grouped by spaces / hyphens (Luhn-validated)
CARD_RE = re.compile(r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])")

# IBAN (mod-97 validated)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")

# US SSN format
SSN_RE = re.compile(r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])")

PHONE_RES: tuple[re.Pattern[str], ...] = (
    # Bangladesh mobile: 01XXXXXXXXX, +8801XXXXXXXXX, 880 1XXX-XXXXXX
    re.compile(r"(?<![\w+])(?:\+?880[ -]?|0)1[3-9]\d{2}[ -]?\d{6}(?!\d)"),
    # International E.164-ish with separators: +44 20 7946 0958, +1 (415) 555-0100
    re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?![\w])"),
    # North American: (415) 555-0100, 415-555-0100, 415.555.0100
    re.compile(r"(?<![\w(])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"),
)

# Bare digit runs (optionally hyphenated) that are classified by surrounding keywords
DIGIT_RUN_RE = re.compile(r"(?<![\w.,])\d(?:-?\d){3,21}(?![\w]|[.,]\d)")

# ---------- Context keywords (pass 2 classification of digit runs) ----------

OTP_CTX = re.compile(
    r"\b(?:otp|one[- ]?time(?: pass(?:word|code)?| code| pin)?|verification(?: code)?|security code|"
    r"auth(?:entication)? code|confirmation code|passcode|pin|code|2fa|token)\b",
    re.IGNORECASE,
)
ACCOUNT_CTX = re.compile(
    r"(?:\ba/c\b|\b(?:account|acct|acc|iban|card|routing|sort code|bank|wallet account)\b)",
    re.IGNORECASE,
)
NID_CTX = re.compile(
    r"\b(?:nid|national id(?:entity)?|national identification|ssn|social security|aadhaa?r|cnic|"
    r"passport|tax id|tin|birth registration|id card|identity card)\b",
    re.IGNORECASE,
)

CONTEXT_WINDOW_BEFORE = 40
CONTEXT_WINDOW_AFTER = 25

# (type, keyword regex, min digits, max digits, priority, allow keyword after the number)
CONTEXT_RULES: tuple[tuple[str, re.Pattern[str], int, int, int, bool], ...] = (
    ("NATIONAL_ID", NID_CTX, 9, 17, 96, False),
    ("OTP", OTP_CTX, 4, 8, 95, True),
    ("FINANCIAL_ACCOUNT", ACCOUNT_CTX, 8, 20, 94, False),
)


def _digits(s: str) -> str:
    return "".join(ch for ch in s if ch.isdigit())


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in _digits(number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_valid(value: str) -> bool:
    s = value.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def _same_line_before(text: str, start: int) -> str:
    window = text[max(0, start - CONTEXT_WINDOW_BEFORE) : start]
    nl = window.rfind("\n")
    return window[nl + 1 :] if nl >= 0 else window


def _same_line_after(text: str, end: int) -> str:
    window = text[end : end + CONTEXT_WINDOW_AFTER]
    nl = window.find("\n")
    return window[:nl] if nl >= 0 else window


def _keyword_distance(pattern: re.Pattern[str], before: str, after: str | None) -> int | None:
    """Distance (in chars) from the number to the nearest keyword, or None if absent.

    A keyword only describes the number next to it: if another number sits between the keyword and
    this one ("NID 1990… and 0171…"), the keyword belongs to that other number and is ignored.
    """
    best: int | None = None
    for m in pattern.finditer(before):
        if any(ch.isdigit() for ch in before[m.end() :]):
            continue
        d = len(before) - m.end()
        best = d if best is None else min(best, d)
    if after is not None:
        m = pattern.search(after)
        if m and not any(ch.isdigit() for ch in after[: m.start()]):
            best = m.start() if best is None else min(best, m.start())
    return best


def find_candidates(text: str) -> list[Candidate]:
    out: list[Candidate] = []

    for m in EMAIL_RE.finditer(text):
        out.append(Candidate("EMAIL", m.start(), m.end(), 100))

    for m in CARD_RE.finditer(text):
        if luhn_valid(m.group()):
            out.append(Candidate("FINANCIAL_ACCOUNT", m.start(), m.end(), 90))

    for m in IBAN_RE.finditer(text):
        if iban_valid(m.group()):
            out.append(Candidate("FINANCIAL_ACCOUNT", m.start(), m.end(), 90))

    for m in SSN_RE.finditer(text):
        out.append(Candidate("NATIONAL_ID", m.start(), m.end(), 85))

    for pattern in PHONE_RES:
        for m in pattern.finditer(text):
            n = len(_digits(m.group()))
            if 8 <= n <= 15:
                out.append(Candidate("PHONE", m.start(), m.end(), 60))

    # Context-classified digit runs: the nearest keyword wins (e.g. "account" vs "NID").
    for m in DIGIT_RUN_RE.finditer(text):
        n = len(_digits(m.group()))
        before = _same_line_before(text, m.start())
        after = _same_line_after(text, m.end())
        best: tuple[int, str, int] | None = None
        for pii_type, ctx, lo, hi, priority, allow_after in CONTEXT_RULES:
            if not lo <= n <= hi:
                continue
            dist = _keyword_distance(ctx, before, after if allow_after else None)
            if dist is None:
                continue
            if best is None or dist < best[0]:
                best = (dist, pii_type, priority)
        if best is not None:
            out.append(Candidate(best[1], m.start(), m.end(), best[2]))

    return out
