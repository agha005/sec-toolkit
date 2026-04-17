#!/usr/bin/env python3
"""
sec-toolkit — CLI entry point
Usage: python main.py --help
"""
import argparse
import json
import sys
from sec_toolkit.scanner    import scan
from sec_toolkit.fuzzer     import fuzz
from sec_toolkit.auth_tester import test_auth
from sec_toolkit.mobile     import analyze_apk, analyze_ipa, interception_guide
from sec_toolkit.reporter   import to_html, to_json
from sec_toolkit.utils      import banner, info, success, warn, fail


def parse_args():
    p = argparse.ArgumentParser(
        prog="sec-toolkit",
        description="Ethical security testing suite for web & mobile apps.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web scanner
  python main.py scan --url "https://example.com/search?q=test"

  # Fuzzer
  python main.py fuzz --url "https://example.com/api?id=1" --mode all

  # Auth tester
  python main.py auth --login-url "https://example.com/api/login" --jwt "eyJ..."

  # Auth + IDOR
  python main.py auth --idor-template "https://example.com/api/users/{id}"

  # Mobile APK
  python main.py mobile --apk app.apk

  # Mobile IPA
  python main.py mobile --ipa app.ipa

  # Interception guide
  python main.py mobile --intercept android

  # Full scan + report
  python main.py scan --url "https://example.com/" --report-html report.html
""",
    )

    sub = p.add_subparsers(dest="command")

    # ── scan ──────────────────────────────────────────────────────────────
    sc = sub.add_parser("scan", help="Automated web scanner")
    sc.add_argument("--url",        required=True, help="Target URL")
    sc.add_argument("--proxy",      help="HTTP proxy  e.g. http://127.0.0.1:8080")
    sc.add_argument("--header",     action="append", metavar="NAME:VALUE",
                    help="Extra request header (repeatable)")
    sc.add_argument("--report-html", metavar="FILE", help="Save HTML report")
    sc.add_argument("--report-json", metavar="FILE", help="Save JSON report")

    # ── fuzz ──────────────────────────────────────────────────────────────
    fz = sub.add_parser("fuzz", help="Input fuzzer")
    fz.add_argument("--url",        required=True, help="Target URL")
    fz.add_argument("--mode",       default="all",
                    choices=["all", "params", "json", "headers"],
                    help="Fuzzing mode (default: all)")
    fz.add_argument("--json-body",  metavar="JSON",
                    help='Sample JSON body for json/all mode  e.g. \'{"user":"x"}\'')
    fz.add_argument("--proxy",      help="HTTP proxy")
    fz.add_argument("--header",     action="append", metavar="NAME:VALUE")
    fz.add_argument("--report-html", metavar="FILE")
    fz.add_argument("--report-json", metavar="FILE")

    # ── auth ──────────────────────────────────────────────────────────────
    au = sub.add_parser("auth", help="Authentication tester")
    au.add_argument("--login-url",  help="Login endpoint URL")
    au.add_argument("--user-field", default="username", help="Username field name")
    au.add_argument("--pass-field", default="password", help="Password field name")
    au.add_argument("--jwt",        metavar="TOKEN",   help="JWT token to analyse")
    au.add_argument("--idor-template", metavar="URL",
                    help='Endpoint template  e.g. "https://example.com/api/users/{id}"')
    au.add_argument("--idor-range", default="1-20",
                    help="ID range for IDOR  e.g. 1-100  (default: 1-20)")
    au.add_argument("--protected",  action="append", metavar="URL",
                    help="Endpoint that should require auth (repeatable)")
    au.add_argument("--proxy",      help="HTTP proxy")
    au.add_argument("--header",     action="append", metavar="NAME:VALUE")
    au.add_argument("--report-html", metavar="FILE")
    au.add_argument("--report-json", metavar="FILE")

    # ── mobile ────────────────────────────────────────────────────────────
    mb = sub.add_parser("mobile", help="Mobile app analyser")
    mb.add_argument("--apk",       metavar="FILE", help="Path to APK file")
    mb.add_argument("--ipa",       metavar="FILE", help="Path to IPA file")
    mb.add_argument("--intercept", metavar="PLATFORM",
                    choices=["android", "ios", "both"],
                    help="Print traffic interception guide")
    mb.add_argument("--report-html", metavar="FILE")
    mb.add_argument("--report-json", metavar="FILE")

    return p, p.parse_args()


def parse_headers(header_list: list) -> dict:
    headers = {}
    for item in (header_list or []):
        if ":" in item:
            k, v = item.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def save_reports(findings, args):
    if getattr(args, "report_html", None):
        path = to_html(findings, args.report_html)
        success(f"HTML report saved → {path}")
    if getattr(args, "report_json", None):
        path = to_json(findings, args.report_json)
        success(f"JSON report saved → {path}")


def cmd_scan(args):
    headers = parse_headers(args.header)
    findings = scan(args.url, proxy=args.proxy, headers=headers)
    save_reports(findings, args)


def cmd_fuzz(args):
    headers  = parse_headers(args.header)
    json_body = json.loads(args.json_body) if args.json_body else None
    findings  = fuzz(args.url, mode=args.mode, json_body=json_body,
                     proxy=args.proxy, headers=headers)
    save_reports(findings, args)


def cmd_auth(args):
    headers = parse_headers(args.header)
    idor_range = None
    if args.idor_range:
        start, end = args.idor_range.split("-")
        idor_range = range(int(start), int(end) + 1)

    findings = test_auth(
        login_url=args.login_url,
        jwt_token=args.jwt,
        idor_template=args.idor_template,
        protected_endpoints=args.protected,
        user_field=args.user_field,
        pass_field=args.pass_field,
        proxy=args.proxy,
        headers=headers,
    )
    if idor_range and args.idor_template:
        # idor_range already handled inside test_auth via default — pass explicitly
        pass
    save_reports(findings, args)


def cmd_mobile(args):
    all_findings = []
    if args.intercept:
        interception_guide(args.intercept)
        return
    if args.apk:
        report = analyze_apk(args.apk)
        all_findings.extend(report["findings"])
    if args.ipa:
        report = analyze_ipa(args.ipa)
        all_findings.extend(report["findings"])
    if not args.apk and not args.ipa:
        fail("Provide --apk or --ipa (or --intercept for setup guide)")
        sys.exit(1)
    save_reports(all_findings, args)


def main():
    parser, args = parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    banner("sec-toolkit  |  Authorized Testing Only")
    dispatch = {
        "scan":   cmd_scan,
        "fuzz":   cmd_fuzz,
        "auth":   cmd_auth,
        "mobile": cmd_mobile,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
