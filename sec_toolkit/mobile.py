"""
Mobile Security Tester
Static analysis for APK (Android) and IPA (iOS),
plus API endpoint extraction and traffic interception helpers.
"""
import os
import re
import zipfile
import subprocess
import shutil
from pathlib import Path
from .utils import info, success, warn, fail, banner

# ---------------------------------------------------------------------------
# Patterns to hunt for in decompiled/extracted sources
# ---------------------------------------------------------------------------
SECRET_PATTERNS = {
    "hardcoded_password": re.compile(r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{4,})["\']'),
    "hardcoded_api_key":  re.compile(r'(?i)(api[_-]?key|apikey|secret[_-]?key)\s*[=:]\s*["\']([^"\']{8,})["\']'),
    "aws_key":            re.compile(r'AKIA[0-9A-Z]{16}'),
    "private_key_header": re.compile(r'-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----'),
    "jwt_token":          re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
    "google_api_key":     re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
    "firebase_url":       re.compile(r'https://[a-z0-9-]+\.firebaseio\.com'),
    "base64_secret":      re.compile(r'(?i)(secret|token|key)\s*[=:]\s*["\']([A-Za-z0-9+/=]{20,})["\']'),
}

URL_PATTERN = re.compile(r'https?://[^\s"\'<>]+')

DANGEROUS_ANDROID_PERMISSIONS = {
    "READ_CONTACTS", "READ_SMS", "SEND_SMS", "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION", "CAMERA", "READ_CALL_LOG",
    "PROCESS_OUTGOING_CALLS", "READ_PHONE_STATE",
    "RECORD_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW",
}

DANGEROUS_IOS_KEYS = {
    "NSCameraUsageDescription", "NSMicrophoneUsageDescription",
    "NSLocationWhenInUseUsageDescription", "NSLocationAlwaysUsageDescription",
    "NSContactsUsageDescription", "NSPhotoLibraryUsageDescription",
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------
def _extract_zip(archive_path: str, dest: Path) -> bool:
    try:
        with zipfile.ZipFile(archive_path) as zf:
            zf.extractall(dest)
        return True
    except Exception as e:
        fail(f"Extraction failed: {e}")
        return False


def _scan_files_for_secrets(root: Path) -> list[dict]:
    findings = []
    text_exts = {".java", ".kt", ".xml", ".json", ".js", ".ts",
                 ".py", ".swift", ".m", ".h", ".plist", ".gradle",
                 ".properties", ".env", ".config", ".yaml", ".yml"}
    for fpath in root.rglob("*"):
        if fpath.suffix.lower() not in text_exts:
            continue
        try:
            content = fpath.read_text(errors="ignore")
        except Exception:
            continue
        for name, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(content):
                findings.append({
                    "type": name, "severity": "high",
                    "detail": f"Match: {match.group()[:120]}",
                    "file": str(fpath.relative_to(root)),
                    "line": content[: match.start()].count("\n") + 1,
                })
    return findings


def _extract_urls(root: Path) -> list[str]:
    urls = set()
    text_exts = {".java", ".kt", ".xml", ".json", ".js", ".ts",
                 ".swift", ".m", ".h", ".plist", ".gradle", ".properties"}
    for fpath in root.rglob("*"):
        if fpath.suffix.lower() not in text_exts:
            continue
        try:
            content = fpath.read_text(errors="ignore")
        except Exception:
            continue
        for url in URL_PATTERN.findall(content):
            urls.add(url.rstrip(".,;\"'"))
    return sorted(urls)


# ---------------------------------------------------------------------------
# Android (APK)
# ---------------------------------------------------------------------------
def analyze_apk(apk_path: str, work_dir: str = "/tmp/sec_toolkit_apk") -> dict:
    banner(f"Android APK Analysis — {os.path.basename(apk_path)}")
    root = Path(work_dir)
    root.mkdir(parents=True, exist_ok=True)
    findings = []
    report = {"findings": findings, "urls": [], "permissions": []}

    # Step 1: unzip APK (it's a ZIP)
    info("Extracting APK…")
    if not _extract_zip(apk_path, root):
        return report

    # Step 2: parse AndroidManifest.xml for permissions
    manifest_path = root / "AndroidManifest.xml"
    if manifest_path.exists():
        manifest_text = manifest_path.read_text(errors="ignore")
        perms = re.findall(r'android\.permission\.([A-Z_]+)', manifest_text)
        report["permissions"] = perms
        dangerous = [p for p in perms if p in DANGEROUS_ANDROID_PERMISSIONS]
        if dangerous:
            warn(f"Dangerous permissions found: {', '.join(dangerous)}")
            for p in dangerous:
                findings.append({
                    "type": "dangerous_permission", "severity": "medium",
                    "detail": f"android.permission.{p}",
                    "file": "AndroidManifest.xml",
                })
        # Check debuggable / allowBackup
        if 'android:debuggable="true"' in manifest_text:
            findings.append({"type": "debuggable_build", "severity": "high",
                             "detail": "android:debuggable=true in manifest",
                             "file": "AndroidManifest.xml"})
        if 'android:allowBackup="true"' in manifest_text:
            findings.append({"type": "backup_enabled", "severity": "medium",
                             "detail": "android:allowBackup=true — app data may be backed up",
                             "file": "AndroidManifest.xml"})
    else:
        warn("AndroidManifest.xml not found — try decompiling with apktool first.")

    # Step 3: check for network_security_config
    nsc_files = list(root.rglob("network_security_config.xml"))
    for nsc in nsc_files:
        content = nsc.read_text(errors="ignore")
        if "cleartextTrafficPermitted" in content and "true" in content:
            findings.append({"type": "cleartext_traffic", "severity": "high",
                             "detail": "cleartextTrafficPermitted=true in network_security_config",
                             "file": str(nsc.relative_to(root))})
        if "<trust-anchors>" in content and "user" in content.lower():
            findings.append({"type": "user_ca_trusted", "severity": "medium",
                             "detail": "User CA certificates trusted — SSL pinning may be bypassable",
                             "file": str(nsc.relative_to(root))})

    # Step 4: secret scanning
    info("Scanning for hardcoded secrets…")
    secret_findings = _scan_files_for_secrets(root)
    findings.extend(secret_findings)

    # Step 5: URL extraction
    info("Extracting URLs / API endpoints…")
    report["urls"] = _extract_urls(root)

    # Print summary
    _print_findings(findings)
    if report["urls"]:
        info(f"Extracted {len(report['urls'])} URL(s) — first 20:")
        for url in report["urls"][:20]:
            print(f"    {url}")

    shutil.rmtree(root, ignore_errors=True)
    return report


# ---------------------------------------------------------------------------
# iOS (IPA)
# ---------------------------------------------------------------------------
def analyze_ipa(ipa_path: str, work_dir: str = "/tmp/sec_toolkit_ipa") -> dict:
    banner(f"iOS IPA Analysis — {os.path.basename(ipa_path)}")
    root = Path(work_dir)
    root.mkdir(parents=True, exist_ok=True)
    findings = []
    report = {"findings": findings, "urls": [], "permissions": []}

    # IPA is a ZIP containing Payload/<App>.app/
    info("Extracting IPA…")
    if not _extract_zip(ipa_path, root):
        return report

    # Step 1: find Info.plist
    plist_files = list(root.rglob("Info.plist"))
    for plist in plist_files:
        content = plist.read_text(errors="ignore")
        # Usage description keys (privacy permissions)
        perms = re.findall(r'<key>(NS[A-Za-z]+UsageDescription)</key>', content)
        report["permissions"] = perms
        for key in perms:
            if key in DANGEROUS_IOS_KEYS:
                findings.append({
                    "type": "sensitive_permission", "severity": "info",
                    "detail": f"Requests: {key}",
                    "file": str(plist.relative_to(root)),
                })
        # Check NSAllowsArbitraryLoads (ATS disabled)
        if "NSAllowsArbitraryLoads" in content:
            idx = content.find("NSAllowsArbitraryLoads")
            snippet = content[idx: idx + 60]
            if "true" in snippet.lower():
                findings.append({
                    "type": "ats_disabled", "severity": "high",
                    "detail": "NSAllowsArbitraryLoads=true — App Transport Security disabled",
                    "file": str(plist.relative_to(root)),
                })

    # Step 2: find binary for basic checks
    binaries = [f for f in root.rglob("*")
                if f.is_file() and not f.suffix and "Payload" in str(f)]
    for binary in binaries[:1]:
        info(f"Checking binary: {binary.name}")
        # Check for PIE/stack canary/ARC using otool if available
        if shutil.which("otool"):
            try:
                out = subprocess.check_output(
                    ["otool", "-hv", str(binary)], stderr=subprocess.DEVNULL
                ).decode(errors="ignore")
                if "PIE" not in out:
                    findings.append({
                        "type": "no_pie", "severity": "medium",
                        "detail": "Binary not compiled with PIE (position-independent executable)",
                        "file": binary.name,
                    })
            except Exception:
                pass
        else:
            warn("otool not found — skip binary hardening checks (macOS only).")

    # Step 3: secret scanning
    info("Scanning for hardcoded secrets…")
    findings.extend(_scan_files_for_secrets(root))

    # Step 4: URL extraction
    info("Extracting URLs / API endpoints…")
    report["urls"] = _extract_urls(root)

    _print_findings(findings)
    if report["urls"]:
        info(f"Extracted {len(report['urls'])} URL(s) — first 20:")
        for url in report["urls"][:20]:
            print(f"    {url}")

    shutil.rmtree(root, ignore_errors=True)
    return report


# ---------------------------------------------------------------------------
# Traffic interception cheat-sheet
# ---------------------------------------------------------------------------
def interception_guide(platform: str = "both") -> None:
    banner("Traffic Interception Setup Guide")
    if platform in ("android", "both"):
        info("Android — Burp Suite / mitmproxy:")
        print("""
  1. Install Burp CA cert on device:
       adb push burp.der /sdcard/
       Settings → Security → Install from storage
  2. Set proxy: Settings → Wi-Fi → proxy → Manual → <PC_IP>:8080
  3. For Android 7+ (certificate pinning bypass):
       - Use Frida: frida -U -f <package> -l ssl_pinning_bypass.js
       - Or patch APK with objection:
           objection patchapk --source app.apk
           objection -g <package> explore
           android sslpinning disable
  4. ADB useful commands:
       adb logcat | grep -i "http\\|api\\|error"
       adb shell pm list packages
       adb backup -f backup.ab -apk <package>
""")
    if platform in ("ios", "both"):
        info("iOS — Burp Suite / mitmproxy:")
        print("""
  1. Install Burp CA cert:
       Safari → http://burp → CA Certificate → Trust
  2. Set proxy: Settings → Wi-Fi → proxy → Manual → <PC_IP>:8080
  3. SSL Pinning bypass (jailbroken):
       - SSL Kill Switch 2 (Cydia)
       - Frida + ssl_bypass script:
           frida -U -f <bundle_id> -l ios_sslkill.js
  4. Frida tooling:
       pip install frida-tools objection
       objection -g <bundle_id> explore
       ios sslpinning disable
""")


# ---------------------------------------------------------------------------
# Internal display helper
# ---------------------------------------------------------------------------
def _print_findings(findings: list[dict]) -> None:
    from colorama import Fore, Style
    sev_color = {"critical": Fore.RED, "high": Fore.RED,
                 "medium": Fore.YELLOW, "low": Fore.CYAN, "info": Fore.WHITE}
    for f in findings:
        color = sev_color.get(f["severity"], "")
        loc = f.get("file", "")
        line = f":{f['line']}" if "line" in f else ""
        print(f"  {color}[{f['severity'].upper()}]{Style.RESET_ALL} "
              f"[{f['type']}] {f['detail']}  ({loc}{line})")
