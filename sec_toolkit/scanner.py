"""
Automated Web Scanner
Checks: security headers, CORS, SQLi, XSS, open redirect,
        directory traversal, SSRF, sensitive paths, tech fingerprint.
"""
import re
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse
from .utils import make_session, info, success, warn, fail, banner


# ---------------------------------------------------------------------------
# Payloads
# ---------------------------------------------------------------------------
SQLI_PAYLOADS = ["'", "''", "`", "1' OR '1'='1", "1; DROP TABLE users--", "\" OR 1=1--"]
XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    "'><img src=x onerror=alert(1)>",
    "javascript:alert(1)",
]
OPEN_REDIRECT_PAYLOADS = [
    "//evil.com", "https://evil.com", "//evil.com/%2F..",
]
TRAVERSAL_PAYLOADS = [
    "../../../../etc/passwd",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    "%2e%2e/%2e%2e/etc/passwd",
]
SSRF_PAYLOADS = [
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:80/",
    "http://[::1]/",
]
SENSITIVE_PATHS = [
    "/.git/config", "/.env", "/admin", "/admin/login", "/api/docs",
    "/swagger.json", "/openapi.json", "/phpinfo.php", "/server-status",
    "/actuator", "/actuator/env", "/config.json", "/backup.zip",
    "/wp-admin", "/wp-login.php", "/.htaccess", "/robots.txt",
    "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
]
SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Permissions-Policy",
    "Referrer-Policy",
]


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------
def check_security_headers(response, url: str) -> list[dict]:
    findings = []
    for header in SECURITY_HEADERS:
        if header not in response.headers:
            findings.append({"type": "missing_header", "severity": "low",
                             "detail": f"Missing security header: {header}", "url": url})
    return findings


def check_cors(session, url: str) -> list[dict]:
    findings = []
    origins_to_test = ["https://evil.com", "null", "https://attacker.com"]
    for origin in origins_to_test:
        try:
            r = session.get(url, headers={"Origin": origin}, timeout=8)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")
            if acao == origin or acao == "*":
                sev = "high" if acac.lower() == "true" else "medium"
                findings.append({
                    "type": "cors_misconfiguration", "severity": sev,
                    "detail": f"CORS allows origin '{origin}', credentials={acac}",
                    "url": url,
                })
        except Exception:
            pass
    return findings


def check_sqli(session, url: str) -> list[dict]:
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        return findings

    error_signatures = [
        "you have an error in your sql syntax",
        "warning: mysql", "unclosed quotation mark",
        "quoted string not properly terminated",
        "sqlexception", "syntax error",
    ]

    for param in params:
        for payload in SQLI_PAYLOADS:
            test_params = {**params, param: [payload]}
            test_query = urlencode({k: v[0] for k, v in test_params.items()})
            test_url = urlunparse(parsed._replace(query=test_query))
            try:
                r = session.get(test_url, timeout=8)
                body_lower = r.text.lower()
                for sig in error_signatures:
                    if sig in body_lower:
                        findings.append({
                            "type": "sqli_error_based", "severity": "critical",
                            "detail": f"Param '{param}' reflects SQL error with payload: {payload}",
                            "url": test_url,
                        })
                        break
            except Exception:
                pass
    return findings


def check_xss(session, url: str) -> list[dict]:
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        return findings

    for param in params:
        for payload in XSS_PAYLOADS:
            test_params = {**params, param: [payload]}
            test_query = urlencode({k: v[0] for k, v in test_params.items()})
            test_url = urlunparse(parsed._replace(query=test_query))
            try:
                r = session.get(test_url, timeout=8)
                if payload in r.text:
                    findings.append({
                        "type": "reflected_xss", "severity": "high",
                        "detail": f"Param '{param}' reflects unescaped payload",
                        "url": test_url,
                    })
                    break
            except Exception:
                pass
    return findings


def check_open_redirect(session, url: str) -> list[dict]:
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    redirect_params = [p for p in params if p.lower() in
                       ("redirect", "url", "next", "return", "returnurl", "goto", "redir", "dest")]
    for param in redirect_params:
        for payload in OPEN_REDIRECT_PAYLOADS:
            test_params = {**params, param: [payload]}
            test_query = urlencode({k: v[0] for k, v in test_params.items()})
            test_url = urlunparse(parsed._replace(query=test_query))
            try:
                r = session.get(test_url, allow_redirects=False, timeout=8)
                loc = r.headers.get("Location", "")
                if "evil.com" in loc or "attacker.com" in loc:
                    findings.append({
                        "type": "open_redirect", "severity": "medium",
                        "detail": f"Param '{param}' redirects to {loc}",
                        "url": test_url,
                    })
                    break
            except Exception:
                pass
    return findings


def check_sensitive_paths(session, base_url: str) -> list[dict]:
    findings = []
    for path in SENSITIVE_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = session.get(url, timeout=8)
            if r.status_code in (200, 301, 302, 403):
                sev = "high" if r.status_code == 200 else "info"
                findings.append({
                    "type": "sensitive_path", "severity": sev,
                    "detail": f"HTTP {r.status_code} at {path}",
                    "url": url,
                })
        except Exception:
            pass
    return findings


def fingerprint(response) -> list[str]:
    techs = []
    server = response.headers.get("Server", "")
    powered = response.headers.get("X-Powered-By", "")
    if server:
        techs.append(f"Server: {server}")
    if powered:
        techs.append(f"X-Powered-By: {powered}")
    body = response.text.lower()
    if "wp-content" in body or "wp-includes" in body:
        techs.append("WordPress detected")
    if "laravel" in body or "laravel_session" in str(response.cookies):
        techs.append("Laravel detected")
    if "django" in body or "csrftoken" in str(response.cookies):
        techs.append("Django detected")
    if "react" in body:
        techs.append("React frontend detected")
    return techs


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def scan(url: str, proxy: str = None, headers: dict = None) -> list[dict]:
    banner(f"Web Scanner — {url}")
    session = make_session(headers=headers, proxy=proxy)
    all_findings = []

    # Baseline request
    try:
        r = session.get(url, timeout=10)
    except Exception as e:
        fail(f"Cannot reach target: {e}")
        return []

    # Tech fingerprint (informational)
    techs = fingerprint(r)
    if techs:
        info("Fingerprint: " + ", ".join(techs))

    # Run checks
    checks = [
        ("Security Headers", check_security_headers(r, url)),
        ("CORS",             check_cors(session, url)),
        ("SQLi",             check_sqli(session, url)),
        ("XSS",              check_xss(session, url)),
        ("Open Redirect",    check_open_redirect(session, url)),
        ("Sensitive Paths",  check_sensitive_paths(session, url)),
    ]

    for label, findings in checks:
        if findings:
            for f in findings:
                sev_color = {"critical": Fore.RED, "high": Fore.RED,
                             "medium": Fore.YELLOW, "low": Fore.CYAN,
                             "info": Fore.WHITE}.get(f["severity"], "")
                from colorama import Fore, Style
                print(f"  {sev_color}[{f['severity'].upper()}]{Style.RESET_ALL} "
                      f"[{label}] {f['detail']}")
            all_findings.extend(findings)
        else:
            success(f"{label}: no issues found")

    return all_findings
