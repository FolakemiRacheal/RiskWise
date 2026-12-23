import hashlib
import re
import time
from urllib.parse import urlparse

from django.db.models import F

from .models import ClickedLinkRecord, SecurityAlert, ThreatSignature

PROTECTED_BRANDS = [
    "paypal",
    "microsoft",
    "microsoftonline",
    "google",
    "apple",
    "amazon",
    "github",
    "coinbase",
    "binance",
    "chase",
    "bankofamerica",
    "wellsfargo",
    "docusign",
    "dropbox",
    "okta",
    "stripe",
    "linkedin",
    "netflix",
    "cloudflare",
    "telegram",
]

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "click", "xyz", "buzz", "pw", "ws", "icu",
}

EXECUTABLE_EXTENSIONS = (".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".apk", ".dmg")

SENSITIVE_KEYWORDS = (
    "login", "signin", "verify", "account", "password", "secure",
    "update", "wallet", "recovery", "oauth", "auth", "invoice", "billing", "confirm", "session",
)

TRUSTED_ALLOWLIST_DOMAINS = {
    "google.com", "google.co.uk", "github.com", "docs.djangoproject.com", "djangoproject.com",
    "django-rest-framework.org", "python.org", "pypi.org", "developer.mozilla.org",
    "mozilla.org", "microsoft.com", "apple.com", "paypal.com", "amazon.com",
    "coinbase.com", "binance.com", "stripe.com", "okta.com", "dropbox.com",
    "docusign.com", "cloudflare.com", "linkedin.com", "netflix.com",
}

SEVERITY_POINTS = {"CRITICAL": 85, "HIGH": 65, "MEDIUM": 45, "LOW": 25}


def _levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
    return dp[m][n]


def _is_trusted_domain(hostname: str) -> bool:
    clean = hostname.lower()
    return any(clean == t or clean.endswith("." + t) for t in TRUSTED_ALLOWLIST_DOMAINS)


def normalize_url(raw_url: str) -> tuple[str, str, str, str, str, str]:
    candidate = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate) and not candidate.startswith(("javascript:", "data:")):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    try:
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError("Invalid URL hostname.") from exc
    domain = (hostname or "invalid-url").lower()
    sha256_url = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    return candidate, domain, sha256_url, parsed.scheme.lower(), parsed.username or "", path_and_query


def scan_and_record_url(
    *,
    raw_url: str,
    source_page_url: str = "",
    anchor_text: str = "",
    client_source: str = "browser_extension",
    protection_enabled: bool = True,
    auto_block: bool = True,
) -> dict:
    start = time.perf_counter()
    normalized_url, domain, sha256_url, scheme, username, path_and_query = normalize_url(raw_url)
    full_lower = normalized_url.lower()

    matched_threats = []
    matched_ids = []
    heuristic_flags = []

    for threat in ThreatSignature.objects.filter(is_active=True):
        ind_lower = threat.indicator.lower()
        is_match = False

        if threat.match_type == "exact_domain":
            is_match = domain == ind_lower
        elif threat.match_type == "domain_suffix":
            is_match = domain == ind_lower or domain.endswith("." + ind_lower)
        elif threat.match_type == "ip_address":
            is_match = domain == ind_lower
        elif threat.match_type == "sha256_hash":
            is_match = sha256_url == ind_lower or threat.sha256_hash == sha256_url
        elif threat.match_type == "url_pattern":
            try:
                is_match = bool(re.search(threat.indicator, normalized_url, re.IGNORECASE))
            except re.error:
                is_match = ind_lower in full_lower

        if is_match:
            matched_ids.append(threat.id)
            matched_threats.append(
                {
                    "id": threat.id,
                    "indicator": threat.indicator,
                    "match_type": threat.match_type,
                    "threat_type": threat.threat_type,
                    "severity": threat.severity,
                    "source_feed": threat.source_feed,
                    "description": threat.description,
                }
            )

    trusted = _is_trusted_domain(domain)

    if raw_url.lower().startswith(("javascript:", "data:text/html")):
        heuristic_flags.append({
            "code": "DANGEROUS_SCHEME",
            "label": "Executable URI Scheme",
            "severity": "CRITICAL",
            "points": 85,
            "detail": "Link attempts to execute inline script or HTML payload via URI scheme.",
        })

    if username:
        heuristic_flags.append({
            "code": "AT_AUTHORITY_OBFUSCATION",
            "label": "Authority Spoofing (@ Symbol)",
            "severity": "HIGH",
            "points": 50,
            "detail": f'URL embeds "{username}@" before real destination host "{domain}".',
        })

    if "xn--" in domain:
        heuristic_flags.append({
            "code": "PUNYCODE_IDN_HOMOGRAPH",
            "label": "Punycode / IDN Homograph",
            "severity": "HIGH",
            "points": 45,
            "detail": "Hostname uses Punycode encoding (xn--), common in lookalike character spoofing.",
        })

    is_ipv4 = bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", domain))
    if is_ipv4:
        heuristic_flags.append({
            "code": "RAW_IP_HOST",
            "label": "Raw IPv4 Hostname",
            "severity": "HIGH",
            "points": 35,
            "detail": "URL resolves directly to an IPv4 address rather than an audited domain.",
        })

    labels = [lbl for lbl in domain.split(".") if lbl]
    tld = labels[-1] if labels else ""
    has_sensitive = any(kw in domain or kw in path_and_query for kw in SENSITIVE_KEYWORDS)

    if scheme == "http" and has_sensitive and domain not in ("localhost", "127.0.0.1"):
        heuristic_flags.append({
            "code": "INSECURE_HTTP_AUTH",
            "label": "Unencrypted Credential Path",
            "severity": "MEDIUM",
            "points": 25,
            "detail": "Sensitive login or verification keywords detected over unencrypted HTTP.",
        })

    if tld in HIGH_RISK_TLDS and (has_sensitive or matched_threats):
        heuristic_flags.append({
            "code": "HIGH_RISK_TLD_AUTH",
            "label": "High-Abuse TLD + Auth Lure",
            "severity": "MEDIUM",
            "points": 25,
            "detail": f'Domain uses high-abuse ".{tld}" TLD alongside authentication keywords.',
        })

    if len(labels) >= 5 and not trusted:
        heuristic_flags.append({
            "code": "EXCESSIVE_SUBDOMAINS",
            "label": "Excessive Subdomain Depth",
            "severity": "MEDIUM",
            "points": 25,
            "detail": f"Hostname contains {len(labels)} labels, commonly used to conceal true root domain.",
        })

    parsed_path = urlparse(normalized_url).path.lower()
    if any(parsed_path.endswith(ext) for ext in EXECUTABLE_EXTENSIONS) and not trusted:
        heuristic_flags.append({
            "code": "EXECUTABLE_PAYLOAD_LINK",
            "label": "Direct Executable Download",
            "severity": "HIGH",
            "points": 50,
            "detail": "Link points directly to an executable or installer binary.",
        })

    if not trusted and domain and not is_ipv4:
        sld = labels[-2] if len(labels) >= 2 else domain
        domain_parts = [part for part in sld.split("-") if part]
        for domain_part in domain_parts:
            normalized_part = domain_part.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m")
            brand_match_found = False
            for brand in PROTECTED_BRANDS:
                if domain_part == brand:
                    heuristic_flags.append({
                        "code": "BRAND_KEYWORD_IMPERSONATION",
                        "label": "Brand Name on Unverified Domain",
                        "severity": "HIGH",
                        "points": 35,
                        "detail": f'Domain label component "{domain_part}" uses protected brand "{brand}" outside a trusted domain.',
                    })
                    brand_match_found = True
                    break
                if abs(len(normalized_part) - len(brand)) <= 2 and len(brand) >= 5:
                    dist = _levenshtein(normalized_part, brand)
                    if dist <= 2 and (dist > 0 or domain_part != brand):
                        heuristic_flags.append({
                            "code": "TYPOSQUAT_LOOKALIKE",
                            "label": "Typosquatting Similarity",
                            "severity": "HIGH",
                            "points": 45,
                            "detail": f'Domain label component "{domain_part}" closely resembles "{brand}" (edit distance {dist}).',
                        })
                        brand_match_found = True
                        break
            if brand_match_found:
                break

    risk_score = max((SEVERITY_POINTS.get(m["severity"], 50) for m in matched_threats), default=0)
    heuristic_sum = sum(f["points"] for f in heuristic_flags)
    if matched_threats:
        risk_score = min(100, risk_score + round(heuristic_sum * 0.35))
    else:
        risk_score = min(100, heuristic_sum)

    if matched_threats or risk_score >= 70:
        verdict = "MALICIOUS"
    elif risk_score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    action_taken = "ALLOWED"
    if protection_enabled:
        if verdict == "MALICIOUS":
            action_taken = "BLOCKED" if auto_block else "WARNED"
        elif verdict == "SUSPICIOUS":
            action_taken = "WARNED"

    duration_ms = round((time.perf_counter() - start) * 1000, 2)

    record = ClickedLinkRecord.objects.create(
        url=raw_url,
        normalized_url=normalized_url,
        domain=domain,
        sha256_url=sha256_url,
        source_page_url=source_page_url,
        anchor_text=anchor_text[:512],
        client_source=client_source,
        verdict=verdict,
        risk_score=risk_score,
        action_taken=action_taken,
        matched_threats=matched_threats,
        heuristic_flags=heuristic_flags,
        scan_duration_ms=duration_ms,
    )

    if matched_ids:
        ThreatSignature.objects.filter(id__in=matched_ids).update(hit_count=F("hit_count") + 1)

    alert = None
    if verdict in ("MALICIOUS", "SUSPICIOUS"):
        primary = matched_threats[0] if matched_threats else None
        top_flag = heuristic_flags[0] if heuristic_flags else None
        alert_severity = (
            primary["severity"] if primary else (top_flag["severity"] if top_flag else "MEDIUM")
        )
        threat_type = primary["threat_type"] if primary else (top_flag["label"] if top_flag else "Suspicious URL")
        title = (
            f'{"Blocked" if action_taken == "BLOCKED" else "Detected"} {threat_type} on {domain}'
            if verdict == "MALICIOUS"
            else f"Suspicious link flagged on {domain}"
        )
        message = (
            primary["description"]
            if primary
            else (top_flag["detail"] if top_flag else f"Risk score {risk_score}/100")
        )
        alert = SecurityAlert.objects.create(
            clicked_link=record,
            url=raw_url,
            domain=domain,
            severity=alert_severity,
            verdict=verdict,
            risk_score=risk_score,
            title=title,
            message=message,
            threat_type=threat_type,
        )

    return {
        "record": record,
        "alert": alert,
        "should_block": action_taken == "BLOCKED",
        "should_notify": verdict != "SAFE",
    }
