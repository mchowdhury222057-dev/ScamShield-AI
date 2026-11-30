import pytest

from app.analyzers.entropy import looks_random, shannon_entropy
from app.analyzers.levenshtein import levenshtein
from app.analyzers.scoring import noisy_or, verdict_for
from app.analyzers.text_analyzer import analyze_text, analyze_url_request, extract_urls
from app.schemas import Policy

POLICY = Policy(allowlist=["google.com", "github.com"], blocklist=["evil.xyz"])

BKASH_OTP = (
    "Dear customer, your bKash account will be BLOCKED within 2 hours. Share the OTP 482913 sent to "
    "01712345678 to verify: http://bkash-verify-secure.xyz/login"
)
LOTTERY = (
    "CONGRATULATIONS! You have won $850,000 in the International Mobile Lottery. To release your prize pay a "
    "processing fee of $250 to account 0123456789012 and reply with your NID 1990123456789 to claims@lotto-winners.org"
)
DELIVERY = "Your parcel could not be delivered due to an incomplete address. Update details here: https://bit.ly/3xPkgUpd"
MEETING = "Hi team, the quarterly all-hands is moved to Thursday 3pm in Room 4B. Agenda attached in the shared drive."
LEGIT_OTP = "Your verification code is 731904. It expires in 10 minutes. Do not share this code with anyone."
CRYPTO = "Earn 30% daily returns guaranteed! Join our crypto signal group. Send 0.05 BTC to start, withdraw anytime. Limited slots!!!"


def flag_ids(result) -> list[str]:
    return [f.id for f in result.red_flags]


# ---------- Unit helpers ----------


@pytest.mark.parametrize(
    "a,b,d", [("paypal", "paypal", 0), ("paypa1", "paypal", 1), ("micros0ft", "microsoft", 1), ("kitten", "sitting", 3), ("", "abc", 3)]
)
def test_levenshtein(a: str, b: str, d: int) -> None:
    assert levenshtein(a, b) == d


def test_levenshtein_early_exit() -> None:
    assert levenshtein("abcdefgh", "zzzzzzzz", max_distance=2) == 3


def test_entropy() -> None:
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert looks_random("k8f3qz7x2m")
    assert not looks_random("secure")
    assert not looks_random("dashboard")


def test_noisy_or_and_thresholds() -> None:
    assert noisy_or([]) == 0
    assert noisy_or([0.5, 0.5]) == 75
    assert noisy_or([1.0, 0.1]) == 100
    p = Policy(safe_max_score=20, high_risk_min_score=60)
    assert [verdict_for(s, p) for s in (20, 21, 59, 60)] == ["SAFE", "SUSPICIOUS", "SUSPICIOUS", "HIGH_RISK_SCAM"]


def test_policy_rejects_inverted_thresholds() -> None:
    with pytest.raises(ValueError):
        Policy(safe_max_score=70, high_risk_min_score=40)


# ---------- Golden text samples ----------


def test_otp_harvesting_sms_is_high_risk() -> None:
    r = analyze_text(BKASH_OTP, "SMS", POLICY)
    assert r.verdict == "HIGH_RISK_SCAM"
    assert r.risk_score >= 85
    assert r.threat_category == "OTP_HARVESTING"
    ids = flag_ids(r)
    for expected in ("otp_harvesting", "account_threat", "artificial_urgency", "brand_keyword_domain", "risky_tld"):
        assert expected in ids
    assert "high_entropy_subdomain" not in ids  # hyphenated words are not random labels


def test_red_flags_are_ranked_by_weight() -> None:
    weights = [f.weight for f in analyze_text(BKASH_OTP, None, POLICY).red_flags]
    assert weights == sorted(weights, reverse=True)


def test_excerpts_and_output_never_contain_pii() -> None:
    r = analyze_text(LOTTERY, "EMAIL", POLICY)
    blob = r.model_dump_json()
    for secret in ("0123456789012", "1990123456789", "claims@lotto-winners.org"):
        assert secret not in blob
    assert r.redaction.counts_by_type == {"FINANCIAL_ACCOUNT": 1, "NATIONAL_ID": 1, "EMAIL": 1}


def test_advance_fee_lottery_is_high_risk() -> None:
    r = analyze_text(LOTTERY, "EMAIL", POLICY)
    assert r.verdict == "HIGH_RISK_SCAM"
    assert r.threat_category == "ADVANCE_FEE"
    assert {"upfront_fee", "prize_lure", "credential_request"} <= set(flag_ids(r))


def test_delivery_lure_is_suspicious() -> None:
    r = analyze_text(DELIVERY, "SMS", POLICY)
    assert r.verdict == "SUSPICIOUS"
    assert r.threat_category == "DELIVERY_SCAM"
    assert "url_shortener" in flag_ids(r)


def test_crypto_investment_scam_handles_decimal_amounts() -> None:
    r = analyze_text(CRYPTO, None, POLICY)
    assert {"guaranteed_returns", "crypto_payment", "artificial_urgency"} <= set(flag_ids(r))
    assert r.verdict == "HIGH_RISK_SCAM"


@pytest.mark.parametrize("text", [MEETING, LEGIT_OTP, "Reminder: your dentist appointment is tomorrow at 10:30. Reply C to confirm."])
def test_benign_messages_are_safe(text: str) -> None:
    r = analyze_text(text, None, POLICY)
    assert r.verdict == "SAFE"
    assert r.risk_score == 0
    assert r.threat_category == "NONE"
    assert r.red_flags == []


def test_negation_prevents_false_otp_flag() -> None:
    r = analyze_text("We will never ask you to share your OTP or PIN.", None, POLICY)
    assert "otp_harvesting" not in flag_ids(r)


def test_brand_inside_other_finding_is_not_impersonation() -> None:
    r = analyze_text("This is your manager, please buy Google Play gift cards and send me the codes.", None, POLICY)
    assert "gift_card_payment" in flag_ids(r)
    assert "brand_impersonation" not in flag_ids(r)


def test_recommendations_match_category() -> None:
    r = analyze_text(BKASH_OTP, None, POLICY)
    assert any("OTP" in rec for rec in r.recommendations)
    assert 1 <= len(r.recommendations) <= 6


def test_policy_thresholds_change_the_verdict() -> None:
    lenient = Policy(safe_max_score=80, high_risk_min_score=95)
    assert analyze_text(DELIVERY, None, lenient).verdict == "SAFE"


def test_blocklisted_link_in_text_forces_max_score() -> None:
    r = analyze_text("Hello, see the document at https://evil.xyz/doc", None, POLICY)
    assert r.risk_score == 100
    assert r.verdict == "HIGH_RISK_SCAM"
    assert "policy_blocklist" in flag_ids(r)


def test_allowlisted_link_in_text_adds_no_url_flags() -> None:
    r = analyze_text("Join the call at http://meet.google.com/abc-defg-hij", None, POLICY)
    assert r.red_flags == []


def test_extract_urls_ignores_filenames_and_tokens() -> None:
    urls = [u for u, _ in extract_urls("See report.pdf, [EMAIL_REDACTED], and paypa1-login.com/verify. Also www.example.com!")]
    assert urls == ["paypa1-login.com/verify", "www.example.com"]


# ---------- URL analysis ----------


def test_punycode_homograph() -> None:
    r = analyze_url_request("https://xn--pypal-4ve.com/signin", POLICY)
    assert r.verdict == "HIGH_RISK_SCAM"
    assert {"punycode_homograph", "typosquatting"} <= set(flag_ids(r))
    assert r.url_features["is_punycode"] is True
    assert r.url_features["decoded_hostname"] == "pаypal.com"
    assert r.url_features["typosquat_target"] == "paypal.com"


@pytest.mark.parametrize(
    "url,target",
    [("paypa1-login.com/verify", "paypal.com"), ("http://secure.micros0ft-support.top/reset", "microsoft.com"), ("netfllx.com", "netflix.com")],
)
def test_typosquatting(url: str, target: str) -> None:
    r = analyze_url_request(url, POLICY)
    assert "typosquatting" in flag_ids(r)
    assert r.url_features["typosquat_target"] == target
    assert r.url_features["levenshtein_distance"] >= 1
    assert r.verdict != "SAFE"


def test_high_entropy_subdomain_and_risky_tld() -> None:
    r = analyze_url_request("http://k8f3qz7x2m.secure-login.micros0ft-support.top/reset", POLICY)
    assert {"high_entropy_subdomain", "risky_tld", "no_https", "typosquatting"} <= set(flag_ids(r))
    assert r.verdict == "HIGH_RISK_SCAM"


def test_ip_host_and_userinfo_trick() -> None:
    assert "ip_host" in flag_ids(analyze_url_request("http://192.168.4.20/bank/login", POLICY))
    r = analyze_url_request("https://paypal.com@evil-host.ru/x", POLICY)
    assert {"userinfo_trick", "brand_keyword_domain"} <= set(flag_ids(r))
    assert r.verdict == "SUSPICIOUS"


@pytest.mark.parametrize(
    "url", ["https://www.google.com/maps", "https://github.com/login", "https://www.amazon.com/gp/cart", "https://finance.yahoo.com", "https://en.wikipedia.org/wiki/Phishing"]
)
def test_legitimate_urls_are_safe(url: str) -> None:
    r = analyze_url_request(url, POLICY)
    assert r.verdict == "SAFE", flag_ids(r)


def test_common_words_near_brands_are_not_typosquats() -> None:
    for url in ("https://finance-news.com", "https://stream-tv.com", "https://apply-now.com"):
        assert "typosquatting" not in flag_ids(analyze_url_request(url, POLICY))


def test_blocklist_override() -> None:
    r = analyze_url_request("https://sub.evil.xyz/a", POLICY)
    assert r.risk_score == 100
    assert r.url_features["blocklisted"] is True
    assert r.red_flags[0].id == "policy_blocklist"


def test_allowlist_caps_score_at_safe_threshold() -> None:
    policy = Policy(allowlist=["k8f3qz7x2m-corp.top"])
    r = analyze_url_request("http://k8f3qz7x2m-corp.top/login", policy)
    assert r.url_features["allowlisted"] is True
    assert r.risk_score <= policy.safe_max_score
    assert r.verdict == "SAFE"


def test_url_query_pii_is_redacted() -> None:
    r = analyze_url_request("https://paypa1-login.com/verify?email=victim@example.com", POLICY)
    assert "victim@example.com" not in r.model_dump_json()
    assert "[EMAIL_REDACTED]" in r.sanitized_text


# ---------- Endpoints ----------


def test_analyze_text_endpoint(client, auth) -> None:
    res = client.post("/api/v1/analyze/text", json={"text": BKASH_OTP, "channel": "SMS"}, headers=auth)
    assert res.status_code == 200
    body = res.json()
    assert body["verdict"] == "HIGH_RISK_SCAM"
    assert body["engine_version"]
    assert set(body["red_flags"][0]) == {"id", "label", "category", "severity", "weight", "matched_excerpt", "explanation"}


def test_analyze_url_endpoint_validation(client, auth) -> None:
    assert client.post("/api/v1/analyze/url", json={"url": "http://"}, headers=auth).status_code == 422
    assert client.post("/api/v1/analyze/text", json={"text": ""}, headers=auth).status_code == 422
    assert client.post("/api/v1/analyze/text", json={"text": "hi"}).status_code == 401
    bad_policy = {"text": "hi", "policy": {"safe_max_score": 80, "high_risk_min_score": 50}}
    assert client.post("/api/v1/analyze/text", json=bad_policy, headers=auth).status_code == 422


# ---------- Bangladesh MFS fake receipts & malformed brand links (regression: real-world Cash-In scam) ----------

MFS_CASH_IN_SCAM = (
    "Cash In Tk 19,500.00 from 01955049533 successful. Fee Tk 0.00. Balance Tk 19,500.00. "
    "TrxID DGG3FV8PJF at. Download App: https://bkash/8app"
)


def test_fake_mfs_cash_in_receipt_is_high_risk_wallet_fraud() -> None:
    r = analyze_text(MFS_CASH_IN_SCAM, "SMS", Policy())
    assert r.risk_score >= 70
    assert r.verdict == "HIGH_RISK_SCAM"
    assert r.threat_category == "FINANCIAL_WALLET_FRAUD"
    ids = flag_ids(r)
    assert ids[0] == "mfs_fake_receipt"  # highest-weight signal leads the breakdown
    assert "malformed_brand_url" in ids
    top = r.red_flags[0]
    assert top.weight == 0.75 and top.category == "FINANCIAL_WALLET_FRAUD"
    assert "01955049533" not in r.model_dump_json()
    assert "from [PHONE_REDACTED]" in r.sanitized_text  # receipt keywords survive redaction
    assert any("bKash" in rec or "16247" in rec for rec in r.recommendations)


def test_fake_receipt_with_sender_header_and_hyphenated_number() -> None:
    text = "Texting with 01955-049533 (SMS/MMS)\n" + MFS_CASH_IN_SCAM
    r = analyze_text(text, "SMS", Policy())
    assert r.verdict == "HIGH_RISK_SCAM"
    assert r.threat_category == "FINANCIAL_WALLET_FRAUD"
    assert r.redaction.counts_by_type == {"PHONE": 2}
    assert "01955-049533" not in r.sanitized_text


@pytest.mark.parametrize(
    "text",
    [
        # truncated template ("at." with no timestamp), no phone number at all
        "Cash In Tk 9,000.00 successful. Balance Tk 9,000.00. TrxID QA7WS8ED9 at.",
        # personal number as the source of a "Received Money" receipt
        "Received Money Tk 12,000.00 from 01556-677889. Balance Tk 12,100.00. Please return it.",
    ],
)
def test_mfs_fake_receipt_variants(text: str) -> None:
    r = analyze_text(text, "SMS", Policy())
    flag = next(f for f in r.red_flags if f.id == "mfs_fake_receipt")
    assert flag.weight == 0.75 and flag.severity == "CRITICAL"  # corroborated → full weight
    assert r.verdict == "HIGH_RISK_SCAM"


def test_genuine_timestamped_cash_in_receipt_is_only_suspicious() -> None:
    # Real Cash In receipts also show the agent's 01X number; without corroboration it must not be HIGH_RISK.
    text = "Cash In Tk 1,000.00 from 01712345678 successful. Fee Tk 0.00. Balance Tk 1,050.00. TrxID 9AB7CD3EF at 01/12/2026 10:30"
    r = analyze_text(text, "SMS", Policy())
    flag = next(f for f in r.red_flags if f.id == "mfs_fake_receipt")
    assert flag.weight == 0.40 and flag.severity == "MEDIUM"
    assert "official" in flag.explanation
    assert r.verdict == "SUSPICIOUS"
    assert r.threat_category == "FINANCIAL_WALLET_FRAUD"


@pytest.mark.parametrize(
    "extra",
    [" Download app: https://bkash/8app", " Vai bhul kore pathiyechi, please ferot din."],
)
def test_personal_number_receipt_is_corroborated_by_link_or_return_pressure(extra: str) -> None:
    base = "Cash In Tk 7,000.00 from 01712345678 successful. Balance Tk 7,000.00. TrxID 9AB7CD3EF at 01/12/2026 10:30."
    r = analyze_text(base + extra, "SMS", Policy())
    flag = next(f for f in r.red_flags if f.id == "mfs_fake_receipt")
    assert flag.weight == 0.75
    assert r.verdict == "HIGH_RISK_SCAM"


def test_receipt_words_without_personal_source_or_truncation_do_not_trigger() -> None:
    text = "Payment Tk 450.00 to Daraz successful. Balance Tk 1,200.00. TrxID 4RT5YU6IO at 29/11/2026 18:42"
    assert "mfs_fake_receipt" not in flag_ids(analyze_text(text, "SMS", Policy()))


@pytest.mark.parametrize("url,brand", [("https://bkash/8app", "bKash"), ("http://nagad/app", "Nagad"), ("https://upay_bd/reward", "Upay")])
def test_malformed_brand_urls(url: str, brand: str) -> None:
    r = analyze_url_request(url, Policy())
    flag = next(f for f in r.red_flags if f.id == "malformed_brand_url")
    assert flag.weight == 0.65 and flag.category == "BRAND_IMPERSONATION"
    assert brand in flag.explanation
    assert r.url_features["malformed_host"] is True
    assert r.verdict != "SAFE"


@pytest.mark.parametrize("url", ["https://www.bkash.com/en", "https://nagad.com.bd", "https://github.com/login"])
def test_valid_hosts_are_not_malformed(url: str) -> None:
    r = analyze_url_request(url, Policy())
    assert "malformed_brand_url" not in flag_ids(r)
    assert r.url_features["malformed_host"] is False


# ---------- ML classifier ----------


def test_ml_flags_unseen_scam_and_spares_unseen_legit_message() -> None:
    from app.ml.ml_analyzer import ml_finding, spam_probability

    scam = "Apnar Nagad account e 15000 taka bonus. Pete PIN diye login korun http://nagad-gift.top ekhoni"
    legit = "Hi, the lab report is ready, you can collect it from reception after 5 PM today."
    p_scam, p_legit = spam_probability(scam), spam_probability(legit)
    assert p_scam is not None and p_legit is not None
    assert p_scam >= 0.55 > p_legit
    flag = ml_finding(scam)
    assert flag is not None and flag.id == "ml_spam_pattern"
    assert 0.15 <= flag.w <= 0.35  # ML alone can reach SUSPICIOUS, never HIGH_RISK_SCAM
    assert ml_finding(legit) is None


def test_ml_flag_appears_in_text_analysis() -> None:
    r = analyze_text("Apnar Nagad account e 15000 taka bonus. Pete PIN diye login korun ekhoni", None, Policy())
    assert "ml_spam_pattern" in flag_ids(r)
    flag = next(f for f in r.red_flags if f.id == "ml_spam_pattern")
    assert flag.matched_excerpt is None and "likely" in flag.explanation


def test_ml_weight_scales_with_probability() -> None:
    from app.ml.ml_analyzer import weight_for

    assert weight_for(0.55, 0.55) == 0.15
    assert weight_for(1.0, 0.55) == 0.35
    assert 0.15 < weight_for(0.8, 0.55) < 0.35
