"""
main.py — CLI entry point for the API Security Scanner

Usage examples:
    # Full scan with defaults
    python main.py --target http://localhost:5000

    # Select specific modules
    python main.py --target http://localhost:5000 --modules sqli auth idor

    # Supply a JWT token for auth tests
    python main.py --target http://localhost:5000 --modules auth --jwt eyJ...

    # Load endpoints from a JSON file
    python main.py --target http://localhost:5000 --endpoints endpoints.json

    # Show scan history
    python main.py --history

    # Compare two scans
    python main.py --compare 1 2
"""
import argparse
import json
import sys
import os
import requests
from datetime import datetime

# ── Path setup so sub-packages resolve correctly ──────────────────────
sys.path.insert(0, os.path.dirname(__file__))

from core.base_scanner import ScanResult
from scanners.sqli_scanner       import SQLiScanner
from scanners.auth_scanner       import AuthScanner
from scanners.idor_scanner       import IDORScanner
from scanners.rate_limit_scanner import RateLimitScanner
from report.report_generator     import ReportGenerator
from report.scan_history         import ScanHistory


# ─────────────────────────────────────────────
# Default endpoints (used when none provided)
# ─────────────────────────────────────────────

DEFAULT_ENDPOINTS = [
    {"path": "/api/users",         "method": "GET",  "auth_required": True},
    {"path": "/api/users/1",       "method": "GET",  "auth_required": True,  "params": {"id": "1"}},
    {"path": "/api/users/1",       "method": "PUT",  "auth_required": True,  "body": {"name": "test"}},
    {"path": "/api/products",      "method": "GET",  "auth_required": False, "params": {"search": "test"}},
    {"path": "/api/orders",        "method": "GET",  "auth_required": True},
    {"path": "/api/orders/1",      "method": "GET",  "auth_required": True,  "params": {"id": "1"}},
    {"path": "/api/posts",         "method": "GET",  "auth_required": False, "params": {"q": "hello"}},
    {"path": "/api/posts",         "method": "POST", "auth_required": True,  "body": {"title": "t", "body": "b"}},
    {"path": "/api/comments",      "method": "GET",  "auth_required": False, "params": {"post_id": "1"}},
    {"path": "/api/search",        "method": "GET",  "auth_required": False, "params": {"q": "test"}},
]


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def load_endpoints(path: str) -> list[dict]:
    with open(path) as f:
        return json.load(f)


def build_session(token: str | None) -> requests.Session:
    sess = requests.Session()
    sess.headers.update({"Content-Type": "application/json"})
    if token:
        sess.headers["Authorization"] = f"Bearer {token}"
    return sess


def run_scan(args) -> ScanResult:
    target    = args.target
    modules   = args.modules or ["sqli", "auth", "idor", "ratelimit"]
    jwt_token = getattr(args, "jwt", None)
    timeout   = getattr(args, "timeout", 10)
    delay     = getattr(args, "delay", 0.2)
    verbose   = getattr(args, "verbose", False)

    # Load endpoints
    if getattr(args, "endpoints", None):
        endpoints = load_endpoints(args.endpoints)
        print(f"[+] Loaded {len(endpoints)} endpoints from {args.endpoints}")
    else:
        endpoints = DEFAULT_ENDPOINTS
        print(f"[+] Using {len(endpoints)} default endpoint definitions")

    session = build_session(jwt_token)

    result = ScanResult(target=target, scan_modules=modules)
    print(f"\n{'═'*60}")
    print(f"  Target  : {target}")
    print(f"  Modules : {', '.join(modules)}")
    print(f"{'═'*60}\n")

    # ── SQLi module ──────────────────────────
    if "sqli" in modules:
        print("[*] Running SQL Injection scanner …")
        scanner = SQLiScanner(target, session=session,
                              timeout=timeout, delay=delay, verbose=verbose)
        vulns = scanner.run(endpoints)
        result.vulnerabilities.extend(vulns)
        result.total_requests += scanner.request_count
        print(f"    → {len(vulns)} finding(s)\n")

    # ── Auth module ──────────────────────────
    if "auth" in modules:
        print("[*] Running Authentication scanner …")
        scanner = AuthScanner(target, session=session,
                              timeout=timeout, delay=delay, verbose=verbose)
        vulns = scanner.run(
            endpoints,
            login_path="/api/login",
            login_body_template={"username": "", "password": ""},
            jwt_token=jwt_token,
        )
        result.vulnerabilities.extend(vulns)
        result.total_requests += scanner.request_count
        print(f"    → {len(vulns)} finding(s)\n")

    # ── IDOR module ──────────────────────────
    if "idor" in modules:
        print("[*] Running IDOR scanner …")
        scanner = IDORScanner(target, session=session,
                              timeout=timeout, delay=delay, verbose=verbose)
        vulns = scanner.run(endpoints, user_b_id=2)
        result.vulnerabilities.extend(vulns)
        result.total_requests += scanner.request_count
        print(f"    → {len(vulns)} finding(s)\n")

    # ── Rate Limit module ────────────────────
    if "ratelimit" in modules:
        print("[*] Running Rate Limit scanner …")
        scanner = RateLimitScanner(target, session=session,
                                   timeout=timeout, delay=0, verbose=verbose)
        vulns = scanner.run(
            endpoints,
            login_path="/api/login",
            login_body_template={"username": "testuser", "password": ""},
            burst_count=getattr(args, "burst", 30),
        )
        result.vulnerabilities.extend(vulns)
        result.total_requests += scanner.request_count
        print(f"    → {len(vulns)} finding(s)\n")

    result.finished_at = datetime.now().isoformat()
    return result


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="API Security Scanner — OWASP API Top 10",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--target",    help="Base URL of target API (e.g. http://localhost:5000)")
    parser.add_argument("--modules",   nargs="+",
                        choices=["sqli", "auth", "idor", "ratelimit"],
                        help="Modules to run (default: all)")
    parser.add_argument("--endpoints", help="Path to JSON file with endpoint definitions")
    parser.add_argument("--jwt",       help="Bearer JWT token to include in requests")
    parser.add_argument("--timeout",   type=int, default=10, help="Request timeout (s)")
    parser.add_argument("--delay",     type=float, default=0.2, help="Delay between requests (s)")
    parser.add_argument("--burst",     type=int, default=30, help="Burst count for rate limit tests")
    parser.add_argument("--verbose",   action="store_true", help="Print each request")
    parser.add_argument("--no-report", action="store_true", help="Skip writing report files")
    parser.add_argument("--history",   action="store_true", help="Show scan history and exit")
    parser.add_argument("--compare",   nargs=2, type=int, metavar=("ID_A", "ID_B"),
                        help="Compare two historical scans")
    return parser.parse_args()


def main():
    args = parse_args()
    history = ScanHistory()

    if args.history:
        history.print_history()
        return

    if args.compare:
        history.compare(args.compare[0], args.compare[1])
        return

    if not args.target:
        print("Error: --target is required unless using --history or --compare")
        sys.exit(1)

    result = run_scan(args)

    # ── Reports ──────────────────────────────
    reporter = ReportGenerator(result)
    reporter.print_terminal()

    if not args.no_report:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        reporter.to_json(f"scan_report_{ts}.json")
        reporter.to_html(f"scan_report_{ts}.html")

    # ── History ──────────────────────────────
    scan_id = history.record(result)
    print(f"[+] Scan saved to history as ID #{scan_id}")


if __name__ == "__main__":
    main()
