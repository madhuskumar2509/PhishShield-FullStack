import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qs, urlparse

SUSPICIOUS_TLDS = {
    "xyz", "top", "icu", "tk", "ml", "gq", "cf", "ga", "click", "buzz",
    "shop", "work", "lat", "sbs", "cyou", "vip", "loan", "mom", "fit",
    "monster", "bid", "cam", "support", "rest", "cfd", "zip", "mov",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "bl.ink",
    "clk.sh", "s.id", "v.gd", "t.ly",
}

REDIRECT_PARAM_KEYS = {
    "redirect", "redirect_uri", "redirect_url", "redir", "url", "next",
    "dest", "destination", "goto", "continue", "return", "returnurl",
    "return_to", "target", "out", "u", "link",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "banking", "password", "otp", "pin", "ssn", "cvv", "billing", "invoice",
    "refund", "reward", "winner", "claim", "urgent", "suspended", "locked",
    "unlock", "wallet", "seed", "phrase", "kyc", "redirect", "oauth", "webscr",
    "reset", "alert",
]

BRAND_TOKENS = [
    "amazon", "paypal", "stripe", "shopify", "apple", "microsoft", "google",
    "chase", "bankofamerica", "wellsfargo", "citibank", "ebay", "walmart",
    "target", "bestbuy", "netflix", "dhl", "fedex", "ups", "coinbase",
    "revolut", "wise", "klarna", "venmo", "cashapp", "hsbc", "barclays",
    "usps", "royalmail", "binance", "metamask", "shieldmart",
]

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "digit_ratio",
    "special_char_count",
    "has_ip_host",
    "is_https",
    "has_at_symbol",
    "has_double_slash_redirect",
    "redirect_param_count",
    "pct_encoded_count",
    "is_url_shortener",
    "suspicious_tld",
    "suspicious_keyword_count",
    "brand_token_in_subdomain",
    "punycode_or_non_ascii",
    "shannon_entropy",
]

FEATURE_DESCRIPTIONS = {
    "url_length": "Total URL character length",
    "host_length": "Hostname length",
    "path_length": "Path and query string length",
    "subdomain_count": "Number of nested subdomain labels",
    "dot_count": "Dot separator count in hostname",
    "hyphen_count": "Hyphen count in hostname",
    "digit_ratio": "Proportion of numeric characters in URL",
    "special_char_count": "Special delimiter/obfuscation characters",
    "has_ip_host": "Raw IP literal used instead of domain name",
    "is_https": "HTTPS scheme (transport encryption only, not proof of safety)",
    "has_at_symbol": "Embedded @ credential/authority delimiter",
    "has_double_slash_redirect": "Extra // sequence in path or query",
    "redirect_param_count": "Open-redirect query parameter count or embedded target URLs",
    "pct_encoded_count": "URL percent-encoding (%XX) sequences",
    "is_url_shortener": "Known URL shortening service hiding final destination",
    "suspicious_tld": "High-abuse disposable top-level domain",
    "suspicious_keyword_count": "Phishing & credential-harvesting lure keywords",
    "brand_token_in_subdomain": "Known brand token placed inside spoofed subdomain or lookalike host",
    "punycode_or_non_ascii": "Punycode (xn--) or non-ASCII homograph characters",
    "shannon_entropy": "Character randomness (Shannon entropy) of hostname",
}

IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

PRIVATE_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
}


def validate_external_url_syntax(raw_url: str) -> tuple[bool, str, str]:
    """Validate syntax and block private/loopback/metadata targets (SSRF safeguard)."""
    trimmed = (raw_url or "").strip()
    if not trimmed or len(trimmed) > 2048:
        return False, "", "URL must be between 1 and 2048 characters."

    candidate = trimmed if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", trimmed) else f"http://{trimmed}"
    try:
        parsed = urlparse(candidate)
    except Exception:
        return False, "", "Malformed URL syntax."

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, "", f"Unsupported protocol '{scheme}'. Only http and https are allowed."

    host = (parsed.hostname or "").lower().strip("[]")
    if not host:
        return False, "", "URL is missing a valid hostname."

    if (
        host in PRIVATE_HOSTNAMES
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".localhost")
    ):
        return False, "", "Access to loopback, internal, or metadata hostnames is blocked."

    try:
        ip_obj = ipaddress.ip_address(host)
        # Allow RFC 5737 TEST-NET ranges used in academic datasets? Only block real private/loopback/link-local
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            # Permit RFC 5737 documentation test nets (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
            doc_nets = (
                ipaddress.ip_network("192.0.2.0/24"),
                ipaddress.ip_network("198.51.100.0/24"),
                ipaddress.ip_network("203.0.113.0/24"),
            )
            if not any(ip_obj in net for net in doc_nets):
                return False, "", "Access to private, loopback, or reserved IP ranges is blocked."
    except ValueError:
        pass

    return True, candidate, ""


def get_root_domain(host: str) -> str:
    clean = (host or "").lower().strip(".")
    if not clean:
        return ""
    if IPV4_RE.match(clean):
        return clean
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    # Common 2-part public suffixes
    multi_tlds = {"co.uk", "com.au", "com.ar", "co.jp", "org.uk", "ac.uk", "gov.uk"}
    tail2 = ".".join(parts[-2:])
    if tail2 in multi_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_features(raw_url: str) -> dict[str, float]:
    url = (raw_url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip("[]")
    path_and_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")

    labels = [p for p in host.split(".") if p]
    tld = labels[-1] if labels else ""
    root_domain = get_root_domain(host)

    is_ip = 1.0 if IPV4_RE.match(host) else 0.0
    if not is_ip and ":" in host:
        is_ip = 1.0

    subdomain_count = float(max(0, len(labels) - 2)) if not is_ip else 0.0
    subdomain_part = ".".join(labels[:-2]) if len(labels) > 2 else ""

    digits = sum(1 for ch in url if ch.isdigit())
    digit_ratio = digits / max(1, len(url))

    special_chars = sum(1 for ch in url if ch in "@!$*+,;~?&=%")
    pct_encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url))

    lower_url = url.lower()
    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    # Check brand token in subdomain OR brand impersonation outside official domain
    brand_in_sub = 0.0
    if any(b in subdomain_part for b in BRAND_TOKENS):
        brand_in_sub = 1.0
    else:
        for b in BRAND_TOKENS:
            if b in host and not root_domain.startswith(b + "."):
                brand_in_sub = 1.0
                break

    has_punycode = 1.0 if ("xn--" in host or any(ord(c) > 127 for c in host)) else 0.0

    after_proto = url.split("://", 1)[1] if "://" in url else url
    has_double_slash = 1.0 if "//" in after_proto else 0.0

    # Redirect query parameters & embedded URLs in query string
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    redirect_hits = 0
    for key, values in query_params.items():
        lk = key.lower()
        joined_val = " ".join(values).lower()
        if lk in REDIRECT_PARAM_KEYS or "http://" in joined_val or "https://" in joined_val:
            redirect_hits += 1
    embedded_http_count = len(re.findall(r"https?://", parsed.query or "", flags=re.IGNORECASE))
    redirect_param_count = float(max(redirect_hits, embedded_http_count))

    is_shortener = 1.0 if (host in URL_SHORTENERS or root_domain in URL_SHORTENERS) else 0.0

    return {
        "url_length": float(len(url)),
        "host_length": float(len(host)),
        "path_length": float(len(path_and_query)),
        "subdomain_count": subdomain_count,
        "dot_count": float(host.count(".")),
        "hyphen_count": float(host.count("-")),
        "digit_ratio": round(digit_ratio, 4),
        "special_char_count": float(special_chars),
        "has_ip_host": is_ip,
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_at_symbol": 1.0 if "@" in url else 0.0,
        "has_double_slash_redirect": has_double_slash,
        "redirect_param_count": redirect_param_count,
        "pct_encoded_count": float(pct_encoded),
        "is_url_shortener": is_shortener,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "suspicious_keyword_count": float(kw_count),
        "brand_token_in_subdomain": brand_in_sub,
        "punycode_or_non_ascii": has_punycode,
        "shannon_entropy": round(shannon_entropy(host or url), 4),
    }


def extract_feature_vector(raw_url: str) -> list[float]:
    feat_map = extract_url_features(raw_url)
    return [feat_map[name] for name in FEATURE_NAMES]


def extract_suspicious_components(raw_url: str) -> list[dict[str, str]]:
    """Identify specific structural URL components driving phishing risk."""
    url = (raw_url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip("[]")
    labels = [p for p in host.split(".") if p]
    tld = labels[-1] if labels else ""
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
    feats = extract_url_features(url)
    components: list[dict[str, str]] = []

    if feats["has_ip_host"] == 1.0:
        components.append({"component": "host", "value": host, "reason": "Raw IP address host"})
    if feats["punycode_or_non_ascii"] == 1.0:
        components.append({"component": "host", "value": host, "reason": "Punycode / homograph characters"})
    if feats["is_url_shortener"] == 1.0:
        components.append({"component": "shortener", "value": host, "reason": "URL shortening service obscures final destination"})
    if feats["brand_token_in_subdomain"] == 1.0 and subdomain:
        components.append({"component": "subdomain", "value": subdomain, "reason": "Known brand token placed inside subdomain"})
    if feats["suspicious_tld"] == 1.0:
        components.append({"component": "tld", "value": f".{tld}", "reason": "High-abuse disposable top-level domain"})
    if feats["redirect_param_count"] >= 1.0 and parsed.query:
        components.append({"component": "query", "value": parsed.query[:120], "reason": "Open-redirect / chained URL query parameters"})
    if feats["has_at_symbol"] == 1.0:
        components.append({"component": "authority", "value": "@", "reason": "Authority obfuscation via @ symbol"})
    if feats["has_double_slash_redirect"] == 1.0:
        components.append({"component": "path", "value": "//", "reason": "Extra double-slash path redirect"})
    if feats["is_https"] == 0.0:
        components.append({"component": "scheme", "value": parsed.scheme or "http", "reason": "Unencrypted HTTP transport"})

    matched_kws = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
    if matched_kws:
        components.append({
            "component": "keywords",
            "value": ", ".join(matched_kws[:6]),
            "reason": f"{len(matched_kws)} credential/urgency keyword(s) detected",
        })

    return components
