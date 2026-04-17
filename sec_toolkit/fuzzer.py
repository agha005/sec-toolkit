"""
Fuzzer
Fuzz URL query params, JSON body fields, and HTTP headers
to find crashes, unexpected errors, or information leakage.
"""
import json
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from .utils import make_session, info, success, warn, fail, banner

# ---------------------------------------------------------------------------
# Payload sets
# ---------------------------------------------------------------------------
COMMON_PAYLOADS = [
    # Boundary / format
    "", " ", "\t", "\n", "\r\n",
    "A" * 500, "A" * 5000,
    "0", "-1", "2147483647", "-2147483648", "9999999999",
    "1.7976931348623157e+308", "NaN", "Infinity", "-Infinity",
    "null", "undefined", "None", "true", "false",
    # Injection hints (lightweight — scanner does deep injection)
    "'", '"', "`", "<", ">", "&", "||", "&&",
    # Format strings
    "%s", "%d", "%n", "%x%x%x",
    # Path traversal fragments
    "../", "..\\", "%2e%2e%2f",
    # Unicode / encoding
    "\x00", "\xff", "\u0000", "é", "日本語",
    # Template injection
    "{{7*7}}", "${7*7}", "<%= 7*7 %>",
]

INTERESTING_STATUS = {400, 500, 502, 503}  # signals worth flagging
ERROR_SIGNATURES = [
    "exception", "traceback", "stacktrace", "undefined method",
    "syntaxerror", "typeerror", "valueerror", "null pointer",
    "segmentation fault", "internal server error", "fatal error",
    "sqlexception", "pdoexception", "mongoose",
]


def _flag(findings, ftype, severity, detail, url, payload):
    findings.append({
        "type": ftype, "severity": severity,
        "detail": detail, "url": url, "payload": repr(payload),
    })


# ---------------------------------------------------------------------------
# Fuzz modes
# ---------------------------------------------------------------------------
def fuzz_query_params(session, url: str, findings: list) -> None:
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        info("No query parameters found to fuzz.")
        return

    info(f"Fuzzing {len(params)} query param(s) with {len(COMMON_PAYLOADS)} payloads each…")
    for param in params:
        for payload in COMMON_PAYLOADS:
            test_params = {**params, param: [payload]}
            test_query = urlencode({k: v[0] for k, v in test_params.items()})
            test_url = urlunparse(parsed._replace(query=test_query))
            try:
                r = session.get(test_url, timeout=8)
                body_lower = r.text.lower()
                if r.status_code in INTERESTING_STATUS:
                    _flag(findings, "fuzz_error_status", "medium",
                          f"Param '{param}' → HTTP {r.status_code}", test_url, payload)
                for sig in ERROR_SIGNATURES:
                    if sig in body_lower:
                        _flag(findings, "fuzz_error_leak", "high",
                              f"Param '{param}' leaks '{sig}' in response", test_url, payload)
                        break
            except Exception as e:
                _flag(findings, "fuzz_connection_error", "low",
                      f"Param '{param}' caused connection error: {e}", test_url, payload)


def fuzz_json_body(session, url: str, sample_body: dict, findings: list) -> None:
    info(f"Fuzzing {len(sample_body)} JSON field(s) with {len(COMMON_PAYLOADS)} payloads each…")
    headers = {"Content-Type": "application/json"}
    for field in sample_body:
        for payload in COMMON_PAYLOADS:
            test_body = {**sample_body, field: payload}
            try:
                r = session.post(url, data=json.dumps(test_body),
                                 headers=headers, timeout=8)
                body_lower = r.text.lower()
                if r.status_code in INTERESTING_STATUS:
                    _flag(findings, "fuzz_json_error_status", "medium",
                          f"Field '{field}' → HTTP {r.status_code}", url, payload)
                for sig in ERROR_SIGNATURES:
                    if sig in body_lower:
                        _flag(findings, "fuzz_json_error_leak", "high",
                              f"Field '{field}' leaks '{sig}' in response", url, payload)
                        break
            except Exception as e:
                _flag(findings, "fuzz_json_connection_error", "low",
                      f"Field '{field}' caused error: {e}", url, payload)


def fuzz_headers(session, url: str, findings: list) -> None:
    target_headers = ["User-Agent", "Referer", "X-Forwarded-For",
                      "X-Forwarded-Host", "Host", "Content-Type"]
    info(f"Fuzzing {len(target_headers)} header(s)…")
    for header in target_headers:
        for payload in COMMON_PAYLOADS[:20]:   # subset — header fuzzing is noisy
            try:
                r = session.get(url, headers={header: payload}, timeout=8)
                body_lower = r.text.lower()
                if r.status_code in INTERESTING_STATUS:
                    _flag(findings, "fuzz_header_error_status", "medium",
                          f"Header '{header}' → HTTP {r.status_code}", url, payload)
                for sig in ERROR_SIGNATURES:
                    if sig in body_lower:
                        _flag(findings, "fuzz_header_error_leak", "high",
                              f"Header '{header}' leaks '{sig}'", url, payload)
                        break
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def fuzz(url: str, mode: str = "all", json_body: dict = None,
         proxy: str = None, headers: dict = None) -> list[dict]:
    """
    mode: 'params' | 'json' | 'headers' | 'all'
    json_body: sample dict when mode includes 'json'
    """
    banner(f"Fuzzer — {url}  [mode={mode}]")
    session = make_session(headers=headers, proxy=proxy)
    findings = []

    if mode in ("params", "all"):
        fuzz_query_params(session, url, findings)
    if mode in ("json", "all") and json_body:
        fuzz_json_body(session, url, json_body, findings)
    if mode in ("headers", "all"):
        fuzz_headers(session, url, findings)

    if findings:
        warn(f"Fuzzer found {len(findings)} issue(s).")
    else:
        success("Fuzzer found no issues.")

    return findings
