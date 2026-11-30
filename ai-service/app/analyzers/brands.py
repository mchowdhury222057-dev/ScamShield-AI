"""Brands commonly impersonated in phishing, their official registrable domains, and look-alike tables."""

import re

BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com", "gmail.com", "youtube.com", "google.co.uk", "google.com.bd"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "sharepoint.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "meta.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "linkedin": ("linkedin.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "citibank": ("citibank.com", "citi.com"),
    "bkash": ("bkash.com",),
    "nagad": ("nagad.com.bd",),
    "dutchbanglabank": ("dutchbanglabank.com",),
    "sonalibank": ("sonalibank.com.bd",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
}

# Brand names as they appear in message text (for impersonation detection)
TEXT_BRAND_RE = re.compile(
    r"\b(paypal|google|gmail|microsoft|outlook|office ?365|apple|icloud|amazon|netflix|facebook|instagram|"
    r"whatsapp|linkedin|dhl|fedex|usps|ups|royal mail|binance|coinbase|chase|wells fargo|bank of america|"
    r"hsbc|citi(?:bank)?|bkash|nagad|rocket|upay|dutch[- ]bangla|sonali bank|irs|hmrc|steam|dropbox|docusign)\b",
    re.IGNORECASE,
)

# Bangladesh mobile-financial-service (MFS) and bank names → display name (for malformed-link explanations)
MFS_BANK_BRANDS: dict[str, str] = {
    "bkash": "bKash",
    "nagad": "Nagad",
    "rocket": "Rocket",
    "upay": "Upay",
    "dutchbangla": "Dutch-Bangla Bank",
    "dbbl": "Dutch-Bangla Bank",
    "sonalibank": "Sonali Bank",
    "bracbank": "BRAC Bank",
    "islamibank": "Islami Bank",
    "citybank": "City Bank",
}

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
        "tiny.cc", "rebrand.ly", "buff.ly", "s.id", "t.ly", "v.gd", "lnkd.in", "shorte.st", "bl.ink",
    }
)

RISKY_TLDS: frozenset[str] = frozenset(
    {
        "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "work", "click", "link", "rest", "fit", "icu", "cam",
        "monster", "zip", "mov", "country", "kim", "loan", "win", "bid", "review", "party", "date", "racing",
        "stream", "download", "support", "live", "online", "site", "club", "vip", "shop", "cyou", "sbs", "cfd",
    }
)

# Second-level public suffixes we treat as part of the TLD when finding the registrable domain
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in", "org.in",
        "com.bd", "net.bd", "org.bd", "gov.bd", "edu.bd", "ac.bd", "co.jp", "com.br", "com.sg", "com.my",
        "co.nz", "co.za", "com.pk", "com.ng", "com.tr", "com.mx", "co.id",
    }
)

# Characters attackers substitute for Latin letters (Cyrillic/Greek homoglyphs + leetspeak)
CONFUSABLES: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ν": "v", "ω": "w", "α": "a", "ο": "o",
    "ρ": "p", "τ": "t", "κ": "k", "ι": "i", "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "@": "a", "$": "s", "!": "i",
}


def skeleton(value: str) -> str:
    """Maps look-alike characters to their Latin equivalents and collapses common multi-char tricks."""
    mapped = "".join(CONFUSABLES.get(ch, ch) for ch in value.lower())
    return mapped.replace("rn", "m").replace("vv", "w")


def official_domains() -> set[str]:
    return {d for domains in BRANDS.values() for d in domains}
