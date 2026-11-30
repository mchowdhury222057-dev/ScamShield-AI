import pytest

from app.redaction import redact
from app.redaction.patterns import iban_valid, luhn_valid


def types_of(text: str, enabled=None) -> list[str]:
    return [s.type for s in redact(text, enabled).spans]


# ---------- Each PII type ----------


@pytest.mark.parametrize(
    "text,expected_type,secret",
    [
        ("Your OTP is 482913, do not share", "OTP", "482913"),
        ("482913 is your verification code", "OTP", "482913"),
        ("Use security code 7731 to continue", "OTP", "7731"),
        ("Call me on 01712345678 now", "PHONE", "01712345678"),
        ("Call +8801712345678 now", "PHONE", "+8801712345678"),
        ("US support: (415) 555-0100", "PHONE", "(415) 555-0100"),
        ("UK office +44 20 7946 0958", "PHONE", "+44 20 7946 0958"),
        ("Card 4111 1111 1111 1111 was charged", "FINANCIAL_ACCOUNT", "4111 1111 1111 1111"),
        ("Pay to account 0123456789012 today", "FINANCIAL_ACCOUNT", "0123456789012"),
        ("Send to A/C 1234567890", "FINANCIAL_ACCOUNT", "1234567890"),
        ("IBAN GB82 WEST 1234 5698 7654 32 for transfer", "FINANCIAL_ACCOUNT", "GB82 WEST 1234 5698 7654 32"),
        ("Reply with your NID 1990123456789", "NATIONAL_ID", "1990123456789"),
        ("National ID: 1234567890", "NATIONAL_ID", "1234567890"),
        ("SSN 123-45-6789 on file", "NATIONAL_ID", "123-45-6789"),
        ("Email claims.office@lotto-winners.org now", "EMAIL", "claims.office@lotto-winners.org"),
    ],
)
def test_detects_each_pii_type(text: str, expected_type: str, secret: str) -> None:
    result = redact(text)
    assert [s.type for s in result.spans] == [expected_type]
    assert secret not in result.sanitized_text
    span = result.spans[0]
    assert text[span.start : span.end] == secret  # spans use ORIGINAL offsets
    assert result.counts_by_type == {expected_type: 1}


def test_replacement_tokens() -> None:
    text = "OTP 482913, call 01712345678, a/c 1234567890, NID 1990123456789, mail a.b@example.com"
    out = redact(text).sanitized_text
    for token in ("[OTP_REDACTED]", "[PHONE_REDACTED]", "[ACCOUNT_REDACTED]", "[NID_REDACTED]", "[EMAIL_REDACTED]"):
        assert token in out
    assert not any(ch.isdigit() for ch in out.replace("a.b", ""))


def test_multiple_values_right_to_left_offsets_stay_valid() -> None:
    text = "Share the OTP 482913 sent to 01712345678 or 01812345678 and email x@y.io"
    result = redact(text)
    assert result.counts_by_type == {"OTP": 1, "PHONE": 2, "EMAIL": 1}
    # Every span must point at the original value, even though replacements change lengths
    for s in result.spans:
        assert not text[s.start : s.end].startswith("[")
    assert result.spans == sorted(result.spans, key=lambda s: s.start)
    rebuilt = text
    for s in reversed(result.spans):
        rebuilt = rebuilt[: s.start] + s.replacement + rebuilt[s.end :]
    assert rebuilt == result.sanitized_text


# ---------- Context resolution ----------


def test_context_resolution_prefers_nearest_keyword() -> None:
    text = "Pay the fee to account 0123456789012 and send NID 1990123456789"
    assert types_of(text) == ["FINANCIAL_ACCOUNT", "NATIONAL_ID"]


def test_context_classification_beats_weaker_phone_pattern() -> None:
    # A number labelled as an account should be redacted as an account, not double-counted as a phone
    result = redact("bank account 01712345678")
    assert [s.type for s in result.spans] == ["FINANCIAL_ACCOUNT"]


def test_email_wins_over_digits_inside_it() -> None:
    result = redact("contact 01712345678@mail.example.com")
    assert [s.type for s in result.spans] == ["EMAIL"]


# ---------- False positives ----------


@pytest.mark.parametrize(
    "text",
    [
        "The meeting is at 10:30 in room 4B",
        "You have won $850,000 in the lottery",
        "Offer expires in 2026 for all members",
        "Send 0.05 BTC to start",
        "It expires in 10 minutes",
        "Card ending 4111 1111 1111 1112",  # fails Luhn; 4-digit groups are too short for account context
    ],
)
def test_no_false_positives(text: str) -> None:
    result = redact(text)
    assert result.spans == []
    assert result.sanitized_text == text


def test_luhn_and_iban_validators() -> None:
    assert luhn_valid("4111 1111 1111 1111")
    assert not luhn_valid("4111 1111 1111 1112")
    assert iban_valid("GB82 WEST 1234 5698 7654 32")
    assert not iban_valid("GB00 WEST 1234 5698 7654 32")


# ---------- Toggles, lines, idempotence ----------


def test_disabled_types_are_left_visible_not_relabelled() -> None:
    text = "OTP 482913 and NID 1990123456789 and 01712345678"
    result = redact(text, enabled_types={"OTP", "PHONE"})
    assert "1990123456789" in result.sanitized_text
    assert result.counts_by_type == {"OTP": 1, "PHONE": 1}


def test_all_types_disabled_returns_original() -> None:
    text = "OTP 482913 call 01712345678"
    assert redact(text, enabled_types=set()).sanitized_text == text


def test_patterns_never_cross_newlines() -> None:
    text = "Line one ends 0171\n2345678 continues\nOTP\n123456"
    out = redact(text).sanitized_text
    assert out.count("\n") == text.count("\n")


def test_redaction_is_idempotent() -> None:
    once = redact("Share OTP 482913 with 01712345678, mail a@b.co").sanitized_text
    assert redact(once).sanitized_text == once
    assert redact(once).spans == []


# ---------- Endpoint ----------


def test_redact_endpoint(client, auth) -> None:
    res = client.post(
        "/api/v1/redact",
        json={"text": "OTP 482913 to 01712345678", "policy": {"redaction": {"PHONE": False}}},
        headers=auth,
    )
    assert res.status_code == 200
    body = res.json()
    assert body["sanitized_text"] == "OTP [OTP_REDACTED] to 01712345678"
    assert body["counts_by_type"] == {"OTP": 1}
    assert body["spans"] == [{"type": "OTP", "start": 4, "end": 10, "replacement": "[OTP_REDACTED]"}]


def test_redact_endpoint_requires_service_key(client) -> None:
    assert client.post("/api/v1/redact", json={"text": "x"}).status_code == 401
    assert client.post("/api/v1/redact", json={"text": "x"}, headers={"X-Internal-Service-Key": "wrong"}).status_code == 401


def test_health_is_public(client) -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


# ---------- Bangladesh MFS screenshots: hyphenated and contiguous local numbers ----------


@pytest.mark.parametrize(
    "text,number",
    [
        ("Texting with 01955-049533 (SMS/MMS)", "01955-049533"),
        ("Cash In Tk 19,500.00 from 01955049533 successful.", "01955049533"),
        ("Call +880 1955-049533 now", "+880 1955-049533"),
    ],
)
def test_hyphenated_and_contiguous_bd_numbers_are_redacted_cleanly(text: str, number: str) -> None:
    result = redact(text)
    assert [s.type for s in result.spans] == ["PHONE"]
    span = result.spans[0]
    assert text[span.start : span.end] == number  # whole number, hyphen included — no leftover digits
    assert result.sanitized_text == text.replace(number, "[PHONE_REDACTED]")


def test_mfs_receipt_keywords_survive_redaction() -> None:
    text = "Cash In Tk 19,500.00 from 01955049533 successful. Fee Tk 0.00. Balance Tk 19,500.00. TrxID DGG3FV8PJF at."
    out = redact(text).sanitized_text
    assert out == (
        "Cash In Tk 19,500.00 from [PHONE_REDACTED] successful. Fee Tk 0.00. Balance Tk 19,500.00. TrxID DGG3FV8PJF at."
    )
