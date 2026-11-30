"""URL heuristics: punycode/homographs, typosquatting, entropy, risky TLDs, structural tricks, policy lists."""

import codecs
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.analyzers.brands import BRANDS, MFS_BANK_BRANDS, MULTI_LABEL_SUFFIXES, RISKY_TLDS, URL_SHORTENERS, skeleton
from app.analyzers.entropy import looks_random, shannon_entropy
from app.analyzers.levenshtein import levenshtein
from app.analyzers.signals import Finding, finding

CREDENTIAL_WORDS_RE = re.compile(
    r"(login|log-in|signin|sign-in|verify|verification|account|update|secure|banking|wallet|password|reset|"
    r"unlock|confirm|billing|auth)",
    re.IGNORECASE,
)

# A public hostname: dot-separated LDH labels ending in an alphabetic (or punycode) TLD.
VALID_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")

GENERIC_TOKENS = frozenset({"www", "secure", "login", "account", "support", "verify", "update", "service", "online", "my", "app", "mail"})


class InvalidUrlError(ValueError):
    pass


@dataclass
class UrlAnalysis:
    findings: list[Finding] = field(default_factory=list)
    features: dict[str, Any] = field(default_factory=dict)
    blocklisted: bool = False
    allowlisted: bool = False


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE):
        url = "http://" + url
    return url


def _decode_host(host: str) -> tuple[str, bool]:
    """Returns (unicode hostname, contains punycode/non-ascii)."""
    labels = host.split(".")
    decoded: list[str] = []
    special = False
    for label in labels:
        if label.startswith("xn--"):
            special = True
            try:
                decoded.append(codecs.decode(label[4:].encode("ascii"), "punycode"))
            except (UnicodeError, ValueError):
                decoded.append(label)
        else:
            if any(ord(ch) > 127 for ch in label):
                special = True
            decoded.append(label)
    return ".".join(decoded), special


def _to_ascii(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def registrable_parts(host: str) -> tuple[str, str, list[str]]:
    """Naive public-suffix split → (registrable domain, tld/suffix, subdomain labels)."""
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        suffix, reg_label, subs = ".".join(labels[-2:]), labels[-3], labels[:-3]
    elif len(labels) >= 2:
        suffix, reg_label, subs = labels[-1], labels[-2], labels[:-2]
    else:
        return host, "", []
    return f"{reg_label}.{suffix}", suffix, subs


def _domain_matches(host: str, domains: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _is_official(host: str) -> bool:
    return any(_domain_matches(host, list(domains)) for domains in BRANDS.values())


# Real words that sit one edit away from a brand (avoid flagging finance.com as "binance")
COMMON_WORDS = frozenset(
    {"finance", "romance", "balance", "advance", "stream", "chose", "chaser", "apply", "apples", "maple",
     "amazing", "amazed", "goggle", "steal", "steak"}
)


def _brand_lookalike(tokens: list[str]) -> tuple[str, int, str] | None:
    """Finds (brand, distance, token) for the closest brand look-alike among domain tokens.

    Homoglyph/leet substitutions (skeleton match) are flagged for every brand; plain edit-distance
    matches only for brands of 6+ letters, where accidental collisions with real words are rare.
    """
    best: tuple[str, int, str] | None = None
    for token in tokens:
        if len(token) < 3 or token in GENERIC_TOKENS:
            continue
        skel = skeleton(token)
        for brand in BRANDS:
            if token == brand:
                continue  # exact brand token handled as brand_keyword_domain
            if skel == brand:
                d = max(1, levenshtein(token, brand))
            elif len(brand) >= 6 and token not in COMMON_WORDS and abs(len(token) - len(brand)) <= 2:
                max_d = 1 if len(brand) <= 7 else 2
                d = levenshtein(skel, brand, max_distance=max_d)
                if d > max_d:
                    continue
            else:
                continue
            if best is None or d < best[1]:
                best = (brand, d, token)
    return best


def analyze_url(raw_url: str, *, allowlist: list[str], blocklist: list[str], excerpt_offset: int | None = None,
                display: str | None = None) -> UrlAnalysis:
    """Analyzes one URL. `excerpt_offset`/`display` let callers anchor findings inside a larger text."""
    url = normalize(raw_url)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise InvalidUrlError(f"Malformed URL: {exc}") from exc
    raw_host = (parts.hostname or "").strip(".").lower()
    if not raw_host:
        raise InvalidUrlError("URL has no hostname")

    decoded_host, has_special = _decode_host(raw_host)
    ascii_host = _to_ascii(decoded_host) if any(ord(c) > 127 for c in decoded_host) else raw_host
    shown = display if display is not None else raw_url
    start = excerpt_offset
    end = excerpt_offset + len(shown) if excerpt_offset is not None else None

    def add(signal_id: str, excerpt: str | None = None, explanation: str | None = None) -> None:
        result.findings.append(finding(signal_id, excerpt or shown, start, end, explanation))

    result = UrlAnalysis()

    is_ip = False
    try:
        ipaddress.ip_address(raw_host.strip("[]"))
        is_ip = True
    except ValueError:
        pass

    reg_domain, tld, subdomains = registrable_parts(ascii_host) if not is_ip else (raw_host, "", [])
    features: dict[str, Any] = {
        "hostname": ascii_host,
        "decoded_hostname": decoded_host if has_special else None,
        "registered_domain": reg_domain,
        "tld": tld,
        "is_punycode": has_special,
        "is_ip": is_ip,
        "uses_https": parts.scheme.lower() == "https",
        "subdomain_count": len(subdomains),
        "subdomain_entropy": round(max((shannon_entropy(s) for s in subdomains), default=0.0), 2),
        "is_shortener": reg_domain in URL_SHORTENERS or ascii_host in URL_SHORTENERS,
        "typosquat_target": None,
        "levenshtein_distance": None,
        "allowlisted": False,
        "blocklisted": False,
        "malformed_host": False,
    }
    result.features = features

    # ---- Policy overrides ----
    if _domain_matches(ascii_host, blocklist):
        features["blocklisted"] = True
        result.blocklisted = True
        add("policy_blocklist", ascii_host)
    if _domain_matches(ascii_host, allowlist):
        features["allowlisted"] = True
        result.allowlisted = True

    official = _is_official(ascii_host) and not has_special

    # ---- Malformed host: a link with no valid public domain (e.g. "https://bkash/8app", "http://nagad/app") ----
    if not is_ip and not VALID_HOST_RE.match(ascii_host):
        features["malformed_host"] = True
        squashed = re.sub(r"[^a-z0-9]", "", skeleton(ascii_host))
        brand = next((name for key, name in MFS_BANK_BRANDS.items() if key in squashed), None)
        brand = brand or next((b for b in BRANDS if b in squashed), None)
        add("malformed_brand_url", shown,
            f"“{raw_host}” is not a real web address (it has no valid domain ending such as .com or .bd)"
            + (f", yet the link borrows the {brand} name to look official." if brand else ", so the link cannot be an official site."))

    # ---- Structural tricks ----
    if parts.username or "@" in parts.netloc:
        add("userinfo_trick", parts.netloc)
        userinfo = (parts.username or "").lower()
        spoofed = next((b for b in BRANDS if b in re.sub(r"[^a-z0-9]", "", skeleton(userinfo))), None)
        if spoofed:
            features["typosquat_target"] = BRANDS[spoofed][0]
            add("brand_keyword_domain", parts.username,
                f"The part before '@' pretends to be {BRANDS[spoofed][0]}, but the browser actually opens {raw_host}.")
    if is_ip:
        add("ip_host", raw_host)
    if has_special:
        add("punycode_homograph", raw_host,
            f"The domain decodes to “{decoded_host}”, which uses look-alike characters to imitate a trusted site.")
    if port is not None and port not in (80, 443):
        add("nonstandard_port", f"{raw_host}:{port}")

    # ---- Brand look-alikes ----
    if not is_ip and not official:
        reg_label = reg_domain.split(".")[0]
        tokens = [t for label in [*subdomains, reg_label] for t in re.split(r"[-_]", label) if t]
        decoded_tokens = [t for label in decoded_host.split(".")[:-1] for t in re.split(r"[-_]", label) if t]
        lookalike = _brand_lookalike(list(dict.fromkeys(tokens + decoded_tokens)))
        if lookalike:
            brand, distance, token = lookalike
            target = BRANDS[brand][0]
            features["typosquat_target"] = target
            features["levenshtein_distance"] = distance
            add("typosquatting", token,
                f"“{token}” is {distance} edit{'s' if distance != 1 else ''} away from “{brand}” — imitating {target}.")
        else:
            exact = next((t for t in tokens if t in BRANDS), None)
            if exact:
                features["typosquat_target"] = BRANDS[exact][0]
                add("brand_keyword_domain", ascii_host,
                    f"The link mentions “{exact}” but is not hosted on {BRANDS[exact][0]}.")

    # ---- Domain reputation heuristics ----
    if not is_ip:
        # Check hyphen-separated tokens so word compounds like "bkash-verify-secure" are not "random"
        label_tokens = [
            tok
            for lbl in [*subdomains, reg_domain.split(".")[0]]
            if lbl != "www" and not lbl.startswith("xn--")
            for tok in lbl.split("-")
        ]
        random_labels = [tok for tok in label_tokens if looks_random(tok)]
        if random_labels:
            add("high_entropy_subdomain", random_labels[0])
        if tld in RISKY_TLDS:
            add("risky_tld", f".{tld}")
        if len(subdomains) >= 3:
            add("deep_subdomains", ascii_host)
    if features["is_shortener"]:
        add("url_shortener", shown)
    if not features["uses_https"] and not features["is_shortener"]:
        add("no_https", f"{parts.scheme}://")

    # Credential-looking paths only matter on hosts that already look suspicious
    if result.findings and not official:
        target = f"{'.'.join(subdomains)}/{parts.path}"
        m = CREDENTIAL_WORDS_RE.search(target)
        if m:
            add("credential_path", m.group(0))

    if official and not result.blocklisted:
        # Official brand domains: drop weak structural noise (e.g. http:// on a real site)
        result.findings = [f for f in result.findings if f.id in {"userinfo_trick", "nonstandard_port"}]

    return result
