"""Signal catalogue: every red flag the engine can raise, with its weight and plain-language explanation."""

from dataclasses import dataclass

from app.schemas import RedFlag


@dataclass(frozen=True)
class SignalDef:
    id: str
    label: str
    category: str
    severity: str
    weight: float
    explanation: str


def _s(id: str, label: str, category: str, severity: str, weight: float, explanation: str) -> SignalDef:
    return SignalDef(id, label, category, severity, weight, explanation)


SIGNALS: dict[str, SignalDef] = {
    s.id: s
    for s in (
        # ---- Text / NLP signals ----
        _s("otp_harvesting", "Requests a one-time password or PIN", "OTP_HARVESTING", "CRITICAL", 0.45,
           "Legitimate banks, wallets and apps never ask you to share an OTP or PIN. Sharing it lets attackers take over your account."),
        _s("credential_request", "Asks for passwords, card or identity details", "CREDENTIAL_HARVESTING", "HIGH", 0.35,
           "Requests for credentials, card numbers or ID documents over SMS/email are a hallmark of phishing."),
        _s("info_update_request", "Asks you to update or verify details", "CREDENTIAL_HARVESTING", "MEDIUM", 0.20,
           "\"Verify/update your details\" prompts usually lead to forms that harvest personal or card data."),
        _s("account_threat", "Threatens to block or suspend an account", "ACCOUNT_THREAT", "HIGH", 0.30,
           "Threats of suspension are used to frighten you into acting before you can verify the message."),
        _s("artificial_urgency", "Artificial urgency or deadline", "URGENCY", "MEDIUM", 0.25,
           "Short deadlines and pressure tactics are designed to stop you from thinking the request through."),
        _s("prize_lure", "Unexpected prize, lottery or windfall", "ADVANCE_FEE", "HIGH", 0.30,
           "You cannot win a lottery or prize you never entered."),
        _s("upfront_fee", "Requests an upfront fee to release money", "ADVANCE_FEE", "CRITICAL", 0.40,
           "Real prizes, loans and refunds never require a processing, release or tax fee in advance."),
        _s("gift_card_payment", "Asks for gift cards as payment", "PAYMENT_FRAUD", "HIGH", 0.40,
           "Gift cards are untraceable and non-refundable, which is why scammers demand them."),
        _s("crypto_payment", "Asks for a cryptocurrency transfer", "PAYMENT_FRAUD", "MEDIUM", 0.25,
           "Crypto transfers are irreversible and anonymous — a favourite of fraudsters."),
        _s("guaranteed_returns", "Promises guaranteed or unrealistic returns", "INVESTMENT_FRAUD", "HIGH", 0.40,
           "No legitimate investment guarantees high returns. This is typical of Ponzi and pig-butchering schemes."),
        _s("delivery_lure", "Fake delivery / parcel problem", "DELIVERY_SCAM", "MEDIUM", 0.30,
           "Failed-delivery notices are one of the most common SMS phishing lures."),
        _s("authority_impersonation", "Impersonates a boss, official or authority", "IMPERSONATION", "MEDIUM", 0.25,
           "Scammers pose as managers, police or officials to make unusual requests seem legitimate."),
        _s("brand_impersonation", "Uses a well-known brand to gain trust", "BRAND_IMPERSONATION", "HIGH", 0.30,
           "The message invokes a trusted brand together with other scam signals — a classic impersonation pattern."),
        _s("tech_support", "Fake tech-support or remote-access request", "TECH_SUPPORT", "HIGH", 0.35,
           "Real companies do not cold-contact you about viruses or ask you to install remote-access tools."),
        _s("secrecy_request", "Asks you to keep it secret", "SOCIAL_ENGINEERING", "MEDIUM", 0.20,
           "Requests for secrecy isolate you from people who could warn you."),
        _s("emergency_money", "Emergency money request", "SOCIAL_ENGINEERING", "HIGH", 0.30,
           "Sudden emergencies requiring money transfers are common in romance and family-impersonation scams."),
        _s("job_fee", "Job or income offer with fees", "ADVANCE_FEE", "HIGH", 0.30,
           "Genuine employers never charge registration, training or equipment fees."),
        _s("shouting", "Excessive capitals or exclamation marks", "URGENCY", "LOW", 0.10,
           "Shouting and excitement are typical of lure messages."),
        _s("mfs_fake_receipt", "Fake mobile-money (MFS) transaction receipt", "FINANCIAL_WALLET_FRAUD", "CRITICAL", 0.75,
           "The message imitates a bKash/Nagad/Rocket transaction receipt but comes from or names a personal 01X number. "
           "Genuine receipts are sent by the provider's official sender, never a personal phone number. Scammers use fake "
           "“Cash In” messages to make you “return” money that never arrived."),
        _s("ml_spam_pattern", "Matches known scam message patterns (ML)", "SPAM", "MEDIUM", 0.25,
           "A text classifier trained on known scam and legitimate messages rates this message as likely spam or fraud."),
        # ---- URL signals ----
        _s("policy_blocklist", "Domain is on the security blocklist", "PHISHING_URL", "CRITICAL", 1.0,
           "Your security team has blocklisted this domain as malicious."),
        _s("malformed_brand_url", "Malformed link with no real domain", "BRAND_IMPERSONATION", "HIGH", 0.65,
           "The link has no valid web domain (for example “https://bkash/8app” has no .com/.bd ending), so it cannot be an "
           "official site. Malformed brand links are used to look official in SMS while pointing somewhere else."),
        _s("punycode_homograph", "Punycode / homograph domain", "PHISHING_URL", "CRITICAL", 0.45,
           "The domain uses look-alike Unicode characters to imitate a trusted brand."),
        _s("typosquatting", "Typosquatted brand domain", "BRAND_IMPERSONATION", "HIGH", 0.50,
           "The domain is a near-miss spelling of a well-known brand."),
        _s("brand_keyword_domain", "Brand name on an unofficial domain", "BRAND_IMPERSONATION", "HIGH", 0.30,
           "The link contains a brand name but is not hosted on that brand's official domain."),
        _s("ip_host", "Link points to a raw IP address", "SUSPICIOUS_URL", "HIGH", 0.35,
           "Legitimate services use domain names, not bare IP addresses."),
        _s("userinfo_trick", "'@' trick hides the real destination", "PHISHING_URL", "HIGH", 0.40,
           "Everything before '@' in a URL is ignored by the browser — the real site is after it."),
        _s("high_entropy_subdomain", "Random-looking domain label", "SUSPICIOUS_URL", "MEDIUM", 0.20,
           "Machine-generated labels are typical of throwaway phishing infrastructure."),
        _s("risky_tld", "High-abuse top-level domain", "SUSPICIOUS_URL", "LOW", 0.15,
           "This top-level domain is disproportionately used for phishing and malware."),
        _s("deep_subdomains", "Excessive subdomain nesting", "SUSPICIOUS_URL", "LOW", 0.15,
           "Long chains of subdomains are used to push the real domain out of view on mobile screens."),
        _s("url_shortener", "Shortened link hides the destination", "SUSPICIOUS_URL", "MEDIUM", 0.15,
           "Link shorteners conceal where you will actually land."),
        _s("no_https", "Link does not use HTTPS", "SUSPICIOUS_URL", "LOW", 0.10,
           "Anything typed on a non-HTTPS page can be intercepted."),
        _s("credential_path", "Login / verification path on a suspicious host", "CREDENTIAL_HARVESTING", "MEDIUM", 0.15,
           "Phishing pages mimic sign-in, verify and reset pages."),
        _s("nonstandard_port", "Unusual network port", "SUSPICIOUS_URL", "LOW", 0.10,
           "Legitimate websites rarely use custom ports."),
    )
}

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass
class Finding:
    signal: SignalDef
    excerpt: str | None = None
    start: int | None = None  # offsets into the sanitized text (used for OCR line mapping)
    end: int | None = None
    explanation: str | None = None  # optional, more specific explanation
    weight: float | None = None  # optional per-finding weight (e.g. scaled by ML probability)
    severity: str | None = None  # optional per-finding severity (e.g. a weaker, uncorroborated variant)

    @property
    def id(self) -> str:
        return self.signal.id

    @property
    def w(self) -> float:
        """Effective weight used by the scorer."""
        return self.signal.weight if self.weight is None else self.weight

    @property
    def sev(self) -> str:
        return self.severity or self.signal.severity

    def to_red_flag(self) -> RedFlag:
        excerpt = " ".join(self.excerpt.split())[:160] if self.excerpt else None
        return RedFlag(
            id=self.signal.id,
            label=self.signal.label,
            category=self.signal.category,
            severity=self.sev,  # type: ignore[arg-type]
            weight=round(self.w, 2),
            matched_excerpt=excerpt,
            explanation=self.explanation or self.signal.explanation,
        )


def finding(signal_id: str, excerpt: str | None = None, start: int | None = None, end: int | None = None,
            explanation: str | None = None, weight: float | None = None, severity: str | None = None) -> Finding:
    return Finding(SIGNALS[signal_id], excerpt, start, end, explanation, weight, severity)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Keeps the first finding per signal id (callers add higher-value evidence first)."""
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            out.append(f)
    return out
