"""
Report Generator — produces terminal, JSON, and HTML reports from ScanResult objects.
"""
import json
import os
from datetime import datetime
from core.base_scanner import ScanResult, Vulnerability


SEVERITY_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",   # bright red
    "HIGH":     "\033[31m",   # red
    "MEDIUM":   "\033[33m",   # yellow
    "LOW":      "\033[34m",   # blue
    "INFO":     "\033[37m",   # white
}
RESET = "\033[0m"
BOLD  = "\033[1m"


class ReportGenerator:

    def __init__(self, result: ScanResult):
        self.result = result
        # Sort vulnerabilities by severity
        self.vulns: list[Vulnerability] = sorted(
            result.vulnerabilities,
            key=lambda v: SEVERITY_ORDER.get(v.severity, 99)
        )

    # ── Terminal ─────────────────────────────

    def print_terminal(self):
        summary = self.result.summary()
        sep = "═" * 70

        print(f"\n{BOLD}{sep}{RESET}")
        print(f"{BOLD}  API SECURITY SCAN REPORT{RESET}")
        print(f"{sep}")
        print(f"  Target      : {summary['target']}")
        print(f"  Started     : {summary['started_at']}")
        print(f"  Finished    : {summary['finished_at'] or 'N/A'}")
        print(f"  Requests    : {summary['total_requests']}")
        print(f"  Modules     : {', '.join(summary['modules_run'])}")
        print(f"\n  {BOLD}Vulnerabilities Found: {summary['total_vulnerabilities']}{RESET}")

        sb = summary["severity_breakdown"]
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = sb.get(sev, 0)
            if count:
                color = SEVERITY_COLORS.get(sev, "")
                print(f"    {color}{BOLD}{sev:<10}{RESET}  {count}")

        print(f"\n{sep}")

        if not self.vulns:
            print(f"  {BOLD}No vulnerabilities found!{RESET}\n")
            return

        for i, v in enumerate(self.vulns, 1):
            color = SEVERITY_COLORS.get(v.severity, "")
            print(f"\n  [{i}] {color}{BOLD}{v.severity}{RESET}  —  {v.title}")
            print(f"      Category   : {v.category}")
            print(f"      Endpoint   : {v.endpoint}")
            if v.cwe:
                print(f"      CWE        : {v.cwe}")
            if v.cvss:
                print(f"      CVSS       : {v.cvss:.1f}")
            print(f"      Description: {v.description}")
            print(f"      Evidence   : {v.evidence}")
            print(f"      Fix        : {v.remediation}")

        print(f"\n{sep}\n")

    # ── JSON ─────────────────────────────────

    def to_json(self, path: str = "scan_report.json"):
        data = {
            "summary": self.result.summary(),
            "vulnerabilities": [v.to_dict() for v in self.vulns],
            "errors": self.result.errors,
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[+] JSON report saved: {os.path.abspath(path)}")
        return path

    # ── HTML ─────────────────────────────────

    def to_html(self, path: str = "scan_report.html"):
        summary = self.result.summary()
        sb = summary["severity_breakdown"]

        def badge(sev):
            colors = {
                "CRITICAL": "#dc2626",
                "HIGH":     "#ea580c",
                "MEDIUM":   "#ca8a04",
                "LOW":      "#2563eb",
                "INFO":     "#6b7280",
            }
            bg = colors.get(sev, "#6b7280")
            return (f'<span style="background:{bg};color:#fff;padding:2px 8px;'
                    f'border-radius:4px;font-size:0.8em;font-weight:bold">{sev}</span>')

        vuln_rows = ""
        for i, v in enumerate(self.vulns, 1):
            vuln_rows += f"""
            <tr>
              <td>{i}</td>
              <td>{badge(v.severity)}</td>
              <td><strong>{v.title}</strong><br>
                  <small style="color:#555">{v.category}</small></td>
              <td><code>{v.endpoint}</code></td>
              <td>{v.cwe or "—"}</td>
              <td>{f"{v.cvss:.1f}" if v.cvss else "—"}</td>
            </tr>
            <tr class="detail-row">
              <td colspan="6" style="background:#f9fafb;padding:12px 24px">
                <strong>Description:</strong> {v.description}<br>
                <strong>Evidence:</strong> <code>{v.evidence}</code><br>
                <strong>Remediation:</strong> {v.remediation}
              </td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>API Security Scan Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
          margin: 0; padding: 24px; background: #f3f4f6; color: #111827; }}
  h1   {{ color: #1f2937; }}
  .card {{ background: #fff; border-radius: 8px; padding: 24px;
            box-shadow: 0 1px 3px rgba(0,0,0,.12); margin-bottom: 24px; }}
  .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 16px; }}
  .stat {{ background: #f9fafb; border-radius: 6px; padding: 16px; text-align: center; }}
  .stat .value {{ font-size: 2em; font-weight: bold; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th    {{ background: #374151; color: #fff; padding: 10px 12px; text-align: left; }}
  td    {{ padding: 10px 12px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
  tr:hover {{ background: #f0f9ff; }}
  code  {{ background: #e5e7eb; padding: 1px 4px; border-radius: 3px; font-size: 0.85em; word-break: break-all; }}
  .detail-row {{ background: #f9fafb !important; }}
</style>
</head>
<body>
<h1>🔒 API Security Scan Report</h1>
<div class="card">
  <h2>Summary</h2>
  <p><strong>Target:</strong> {summary['target']} &nbsp;|&nbsp;
     <strong>Started:</strong> {summary['started_at']} &nbsp;|&nbsp;
     <strong>Modules:</strong> {', '.join(summary['modules_run'])}</p>
  <p><strong>Total Requests:</strong> {summary['total_requests']} &nbsp;|&nbsp;
     <strong>Total Findings:</strong> {summary['total_vulnerabilities']}</p>
  <div class="stat-grid">
    <div class="stat"><div class="value" style="color:#dc2626">{sb.get('CRITICAL',0)}</div>CRITICAL</div>
    <div class="stat"><div class="value" style="color:#ea580c">{sb.get('HIGH',0)}</div>HIGH</div>
    <div class="stat"><div class="value" style="color:#ca8a04">{sb.get('MEDIUM',0)}</div>MEDIUM</div>
    <div class="stat"><div class="value" style="color:#2563eb">{sb.get('LOW',0)}</div>LOW</div>
    <div class="stat"><div class="value" style="color:#6b7280">{sb.get('INFO',0)}</div>INFO</div>
  </div>
</div>
<div class="card">
  <h2>Findings</h2>
  {"<p>No vulnerabilities found.</p>" if not self.vulns else f'''
  <table>
    <thead>
      <tr><th>#</th><th>Severity</th><th>Title / Category</th>
          <th>Endpoint</th><th>CWE</th><th>CVSS</th></tr>
    </thead>
    <tbody>{vuln_rows}</tbody>
  </table>'''}
</div>
<footer style="text-align:center;color:#9ca3af;font-size:.8em;margin-top:24px">
  Generated by API Security Scanner &mdash; {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
</footer>
</body>
</html>"""

        with open(path, "w") as f:
            f.write(html)
        print(f"[+] HTML report saved: {os.path.abspath(path)}")
        return path
