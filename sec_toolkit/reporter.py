"""Generate a simple HTML or text report from findings."""
import json
from datetime import datetime
from pathlib import Path


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_COLORS = {
    "critical": "#e74c3c", "high": "#e67e22",
    "medium":   "#f1c40f", "low":  "#3498db", "info": "#95a5a6",
}


def _sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.get("severity", "info"), 99))


def to_json(findings: list[dict], path: str = "report.json") -> str:
    out = Path(path)
    data = {
        "generated": datetime.utcnow().isoformat() + "Z",
        "total": len(findings),
        "findings": _sort_findings(findings),
    }
    out.write_text(json.dumps(data, indent=2))
    return str(out)


def to_html(findings: list[dict], path: str = "report.html", title: str = "Security Report") -> str:
    out = Path(path)
    findings = _sort_findings(findings)

    rows = ""
    for f in findings:
        color = _COLORS.get(f.get("severity", "info"), "#95a5a6")
        rows += (
            f'<tr>'
            f'<td style="color:{color};font-weight:bold">{f.get("severity","").upper()}</td>'
            f'<td>{f.get("type","")}</td>'
            f'<td>{f.get("detail","")}</td>'
            f'<td><a href="{f.get("url","")}">{f.get("url","") or f.get("file","")}</a></td>'
            f'</tr>\n'
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{title}</title>
  <style>
    body {{ font-family: monospace; background:#1a1a2e; color:#eee; padding:20px }}
    h1   {{ color:#e94560 }}
    table {{ border-collapse:collapse; width:100% }}
    th,td {{ border:1px solid #444; padding:8px 12px; text-align:left }}
    th {{ background:#16213e }}
    tr:nth-child(even) {{ background:#0f3460 }}
    a {{ color:#e94560 }}
  </style>
</head>
<body>
  <h1>{title}</h1>
  <p>Generated: {datetime.utcnow().isoformat()}Z &nbsp;|&nbsp; Total findings: {len(findings)}</p>
  <table>
    <tr><th>Severity</th><th>Type</th><th>Detail</th><th>Location</th></tr>
    {rows}
  </table>
</body>
</html>"""
    out.write_text(html)
    return str(out)
