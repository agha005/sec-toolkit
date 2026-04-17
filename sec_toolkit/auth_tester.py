"""
Auth Tester
Tests: default credentials, brute force, JWT weaknesses,
       IDOR, missing auth on endpoints.
"""
import json
import base64
import hmac
import hashlib
import time
from .utils import make_session, info, success, warn, fail, banner

# ---------------------------------------------------------------------------
# Default credential lists
# ---------------------------------------------------------------------------
DEFAULT_CREDENTIALS = [
    ("admin",     "admin"),
    ("admin",     "password"),
    ("admin",     "123456"),
    ("admin",     "admin123"),
    ("admin",     ""),
    ("root",      "root"),
    ("root",      "toor"),
    ("test",      "test"),
    ("user",      "user"),
    ("guest",     "guest"),
    ("superuser", "superuser"),
    ("admin",     "letmein"),
]

WEAK_JWT_SECRETS = [
    "secret", "password", "123456", "admin", "key",
    "test", "mysecret", "jwt_secret", "your-256-bit-secret",
    "", "null", "changeme", "supersecret",
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _b64url_decode(data: str) -> bytes:
    data += "=" * (4 - len(data) % 4)
    return base64.urlsafe_b64decode(data)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def parse_jwt(token: str) -> tuple[dict, dict, str]:
    """Returns (header, payload, signature_part) or raises ValueError."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Not a valid JWT (expected 3 parts)")
    header  = json.loads(_b64url_decode(parts[0]))
    payload = json.loads(_b64url_decode(parts[1]))
    return header, payload, parts[2]


# ---------------------------------------------------------------------------
# Auth checks
# ---------------------------------------------------------------------------
def test_default_credentials(session, login_url: str,
                              user_field: str = "username",
                              pass_field: str = "password",
                              success_indicator: str = None) -> list[dict]:
    findings = []
    info(f"Testing {len(DEFAULT_CREDENTIALS)} default credential pairs…")

    for username, password in DEFAULT_CREDENTIALS:
        try:
            r = session.post(login_url, json={user_field: username, pass_field: password},
                             timeout=8, allow_redirects=True)
            # Heuristic: 200 + no "invalid"/"error" in body, or explicit indicator
            body_lower = r.text.lower()
            failed_keywords = ["invalid", "incorrect", "wrong", "failed",
                               "unauthorized", "denied", "error"]
            looks_ok = r.status_code == 200 and not any(k in body_lower for k in failed_keywords)
            if success_indicator:
                looks_ok = success_indicator in r.text
            if looks_ok or r.status_code in (302, 303):
                findings.append({
                    "type": "default_credentials", "severity": "critical",
                    "detail": f"Login succeeded with {username}:{password}",
                    "url": login_url,
                })
                warn(f"  Default cred worked: {username}:{password}")
        except Exception as e:
            fail(f"  Error testing {username}: {e}")

    return findings


def test_jwt(token: str) -> list[dict]:
    findings = []
    info("Analysing JWT…")
    try:
        header, payload, sig = parse_jwt(token)
    except ValueError as e:
        fail(f"JWT parse error: {e}")
        return findings

    alg = header.get("alg", "")
    info(f"  Algorithm: {alg}")
    info(f"  Payload keys: {list(payload.keys())}")

    # Check 1: none algorithm
    if alg.lower() == "none":
        findings.append({
            "type": "jwt_none_algorithm", "severity": "critical",
            "detail": "JWT uses 'none' algorithm — no signature verification",
            "token": token,
        })

    # Check 2: try none bypass
    forged_header = {**header, "alg": "none"}
    fh_enc = _b64url_encode(json.dumps(forged_header, separators=(",", ":")).encode())
    fp_enc = _b64url_encode(json.dumps(payload,       separators=(",", ":")).encode())
    none_token = f"{fh_enc}.{fp_enc}."
    findings.append({
        "type": "jwt_none_bypass_token", "severity": "info",
        "detail": "Forged 'none'-algorithm token (test manually)",
        "token": none_token,
    })

    # Check 3: weak secret brute-force (HS256 only)
    if alg == "HS256":
        info(f"  Brute-forcing {len(WEAK_JWT_SECRETS)} weak HS256 secrets…")
        parts = token.split(".")
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        orig_sig = _b64url_decode(parts[2])
        for secret in WEAK_JWT_SECRETS:
            computed = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
            if computed == orig_sig:
                findings.append({
                    "type": "jwt_weak_secret", "severity": "critical",
                    "detail": f"JWT signed with weak secret: '{secret}'",
                    "token": token,
                })
                warn(f"  Weak secret found: {secret}")
                break

    # Check 4: expiry
    exp = payload.get("exp")
    if exp is None:
        findings.append({
            "type": "jwt_no_expiry", "severity": "medium",
            "detail": "JWT has no 'exp' claim — token never expires",
            "token": token,
        })
    elif exp < time.time():
        findings.append({
            "type": "jwt_expired", "severity": "info",
            "detail": "JWT is expired (server should reject it)",
            "token": token,
        })

    return findings


def test_idor(session, endpoint_template: str,
              id_range: range = range(1, 20)) -> list[dict]:
    """
    endpoint_template: e.g. 'https://example.com/api/users/{id}'
    Tests sequential IDs looking for unexpected 200 responses.
    """
    findings = []
    info(f"Testing IDOR on {endpoint_template} for IDs {id_range.start}–{id_range.stop - 1}…")
    for i in id_range:
        url = endpoint_template.format(id=i)
        try:
            r = session.get(url, timeout=8)
            if r.status_code == 200:
                findings.append({
                    "type": "idor_candidate", "severity": "high",
                    "detail": f"ID {i} returns HTTP 200 — verify if it belongs to another user",
                    "url": url,
                })
        except Exception:
            pass
    return findings


def test_missing_auth(session, endpoints: list[str]) -> list[dict]:
    """Check a list of endpoints for unauthenticated access (no auth headers)."""
    findings = []
    info(f"Testing {len(endpoints)} endpoint(s) for missing authentication…")
    clean_session = make_session()  # no auth headers
    for url in endpoints:
        try:
            r = clean_session.get(url, timeout=8)
            if r.status_code == 200:
                findings.append({
                    "type": "missing_auth", "severity": "high",
                    "detail": f"Endpoint accessible without authentication (HTTP 200)",
                    "url": url,
                })
            elif r.status_code == 403:
                success(f"  {url} → 403 (protected)")
            elif r.status_code == 401:
                success(f"  {url} → 401 (protected)")
        except Exception as e:
            fail(f"  Error checking {url}: {e}")
    return findings


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def test_auth(login_url: str = None, jwt_token: str = None,
              idor_template: str = None, protected_endpoints: list[str] = None,
              user_field: str = "username", pass_field: str = "password",
              proxy: str = None, headers: dict = None) -> list[dict]:
    banner("Auth Tester")
    session = make_session(headers=headers, proxy=proxy)
    all_findings = []

    if login_url:
        all_findings += test_default_credentials(session, login_url, user_field, pass_field)

    if jwt_token:
        all_findings += test_jwt(jwt_token)

    if idor_template:
        all_findings += test_idor(session, idor_template)

    if protected_endpoints:
        all_findings += test_missing_auth(session, protected_endpoints)

    if all_findings:
        warn(f"Auth tester found {len(all_findings)} issue(s).")
    else:
        success("No auth issues found.")

    return all_findings
