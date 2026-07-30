"""
Rate Limit Scanner — OWASP API4:2023 Unrestricted Resource Consumption

Tests for:
  - Missing or ineffective rate limiting on any endpoint
  - Login endpoint brute-force protection
  - Resource-intensive endpoints (pagination abuse, large payload)
  - Missing rate-limit response headers
  - Burst vs sustained rate limit detection
"""
import time
import threading
import statistics
from core.base_scanner import BaseScanner, Vulnerability


# ─────────────────────────────────────────────
# Configuration defaults
# ─────────────────────────────────────────────

RATE_LIMIT_HEADERS = [
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "Retry-After",
    "RateLimit-Limit",
    "RateLimit-Remaining",
    "RateLimit-Reset",
]

LARGE_PAGINATION_PARAMS = [
    {"page": 1, "limit": 10000},
    {"page": 1, "per_page": 10000},
    {"page": 1, "size": 10000},
    {"offset": 0, "count": 99999},
]

LARGE_BODY_FIELD = "data"
LARGE_BODY_SIZE  = 1_000_000   # 1 MB string


class RateLimitScanner(BaseScanner):
    MODULE_NAME = "RateLimitScanner"

    # ── helpers ──────────────────────────────

    def _has_rate_limit_headers(self, resp) -> bool:
        return any(h.lower() in [k.lower() for k in resp.headers] for h in RATE_LIMIT_HEADERS)

    def _fire_burst(self, method: str, path: str, count: int,
                    headers: dict, params: dict, body: dict) -> list:
        """Send `count` requests as fast as possible; return list of status codes."""
        results = []
        for _ in range(count):
            resp = self._request(method, path, headers=headers,
                                 params=params, json=body)
            results.append(resp.status_code if resp else 0)
        return results

    def _fire_concurrent(self, method: str, path: str, count: int,
                         headers: dict, params: dict) -> list:
        """Fire `count` concurrent requests using threads."""
        results = []
        lock = threading.Lock()

        def worker():
            resp = self._request(method, path, headers=headers, params=params)
            with lock:
                results.append(resp.status_code if resp else 0)

        threads = [threading.Thread(target=worker) for _ in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results

    # ── test strategies ──────────────────────

    def _test_basic_rate_limit(self, ep: dict, burst: int = 30):
        """
        Send `burst` sequential requests and check if any 429 is returned.
        Also checks for missing rate-limit headers.
        """
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        headers = ep.get("headers", {})
        params  = ep.get("params", {})
        body    = ep.get("body", {})

        status_codes = []
        header_found = False

        for i in range(burst):
            resp = self._request(method, path, headers=headers,
                                 params=params, json=body)
            if resp is None:
                continue
            status_codes.append(resp.status_code)
            if not header_found and self._has_rate_limit_headers(resp):
                header_found = True

        if not status_codes:
            return

        # Check: was rate limiting ever triggered?
        has_429 = 429 in status_codes
        # Check: did the endpoint consistently return success?
        success_rate = sum(1 for s in status_codes if 200 <= s < 300) / len(status_codes)

        if not has_429 and success_rate > 0.9:
            self._add_vuln(
                category="API4:2023 - Unrestricted Resource Consumption",
                severity="HIGH",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="No Rate Limiting Detected",
                description=(
                    f"Sent {burst} sequential requests — all succeeded (success rate {success_rate:.0%}). "
                    "No HTTP 429 was returned and no rate-limit response headers were observed."
                ),
                evidence=(
                    f"Status codes: {sorted(set(status_codes))} | "
                    f"Rate-limit headers present: {header_found}"
                ),
                remediation=(
                    "Implement rate limiting per IP/user/token (e.g., using Redis + token bucket). "
                    "Return HTTP 429 with Retry-After header when limits are exceeded. "
                    "Use an API gateway (Kong, AWS API Gateway, Nginx) for centralised rate limiting."
                ),
                cwe="CWE-770",
                cvss=7.5,
            )
        elif not header_found and has_429:
            # Rate limiting works but headers are missing
            self._add_vuln(
                category="API4:2023 - Unrestricted Resource Consumption",
                severity="LOW",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="Rate Limiting Active But Headers Missing",
                description=(
                    "Rate limiting is enforced (HTTP 429 received) but standard rate-limit "
                    "response headers are absent, making it hard for clients to back off gracefully."
                ),
                evidence=f"429 seen but no X-RateLimit-* / Retry-After headers",
                remediation=(
                    "Add X-RateLimit-Limit, X-RateLimit-Remaining, and Retry-After headers to 429 responses."
                ),
                cwe="CWE-799",
                cvss=3.1,
            )

    def _test_login_brute_force(self, login_path: str, login_body_template: dict,
                                attempts: int = 20):
        """
        Check if the login endpoint locks out or rate-limits after multiple failures.
        """
        lockout_detected = False
        status_codes = []

        for _ in range(attempts):
            body = {**login_body_template,
                    "password": f"wrong_password_{time.time()}"}
            resp = self._request("POST", login_path, json=body)
            if resp is None:
                continue
            status_codes.append(resp.status_code)
            if resp.status_code == 429:
                lockout_detected = True
                break
            if resp.status_code == 423:   # Locked
                lockout_detected = True
                break

        # Also check body for lockout messages
        if not lockout_detected and status_codes:
            last_resp = self._request("POST", login_path,
                                      json={**login_body_template, "password": "wrong"})
            if last_resp:
                body_lower = last_resp.text.lower()
                if any(w in body_lower for w in ("locked", "too many", "exceeded", "blocked")):
                    lockout_detected = True

        if not lockout_detected:
            self._add_vuln(
                category="API4:2023 - Unrestricted Resource Consumption",
                severity="CRITICAL",
                endpoint=f"POST {self.target_url}{login_path}",
                method="POST",
                title="Login Endpoint — No Brute-Force Protection",
                description=(
                    f"Sent {attempts} consecutive failed login attempts with no lockout, "
                    "rate limiting (HTTP 429), or account lock (HTTP 423) response."
                ),
                evidence=f"Status codes after {attempts} attempts: {sorted(set(status_codes))}",
                remediation=(
                    "Implement exponential back-off or account lockout after N failed attempts. "
                    "Add CAPTCHA for suspicious login patterns. "
                    "Alert on repeated failures from the same IP."
                ),
                cwe="CWE-307",
                cvss=9.0,
            )

    def _test_pagination_abuse(self, ep: dict):
        """
        Send requests with very large page sizes to check for resource exhaustion.
        """
        method  = ep.get("method", "GET").upper()
        if method != "GET":
            return

        path    = ep.get("path", "/")
        headers = ep.get("headers", {})

        for big_params in LARGE_PAGINATION_PARAMS:
            start = time.time()
            resp = self._request(method, path, params=big_params, headers=headers,
                                 timeout=30)
            elapsed = time.time() - start

            if resp and resp.status_code == 200:
                try:
                    body = resp.json()
                    item_count = len(body) if isinstance(body, list) else \
                                 len(body.get("data", body.get("results", body.get("items", []))))
                except Exception:
                    item_count = 0

                if item_count > 1000 or elapsed > 5:
                    self._add_vuln(
                        category="API4:2023 - Unrestricted Resource Consumption",
                        severity="MEDIUM",
                        endpoint=f"{method} {self.target_url}{path}",
                        method=method,
                        title="Pagination Abuse — No Maximum Page Size Enforced",
                        description=(
                            f"Request with {big_params} returned ~{item_count} items "
                            f"in {elapsed:.1f}s. No maximum page size is enforced."
                        ),
                        evidence=f"Params: {big_params} | Items returned: {item_count} | Time: {elapsed:.1f}s",
                        remediation=(
                            "Enforce a maximum page size (e.g., 100). "
                            "Return HTTP 400 for requests exceeding the limit. "
                            "Use cursor-based pagination for large datasets."
                        ),
                        cwe="CWE-770",
                        cvss=5.8,
                    )
                    break

    def _test_large_payload(self, ep: dict):
        """Send an oversized request body and check if it is accepted."""
        method = ep.get("method", "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            return

        path    = ep.get("path", "/")
        headers = ep.get("headers", {})
        body    = {**ep.get("body", {}), LARGE_BODY_FIELD: "A" * LARGE_BODY_SIZE}

        resp = self._request(method, path, json=body, headers=headers, timeout=30)
        if resp and resp.status_code in (200, 201, 202):
            self._add_vuln(
                category="API4:2023 - Unrestricted Resource Consumption",
                severity="MEDIUM",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="No Request Body Size Limit",
                description=(
                    f"A ~{LARGE_BODY_SIZE // 1024} KB request body was accepted (HTTP {resp.status_code}). "
                    "No payload size limit is enforced."
                ),
                evidence=f"Sent {LARGE_BODY_SIZE // 1024} KB body — HTTP {resp.status_code}",
                remediation=(
                    "Set a maximum request body size (e.g., 1 MB). "
                    "Return HTTP 413 (Payload Too Large) for oversized requests. "
                    "Configure limits at the web server / API gateway level."
                ),
                cwe="CWE-770",
                cvss=5.3,
            )

    def _test_concurrent_requests(self, ep: dict, concurrent: int = 20):
        """
        Fire concurrent requests to detect race conditions and lack of concurrency limits.
        """
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        headers = ep.get("headers", {})
        params  = ep.get("params", {})

        codes = self._fire_concurrent(method, path, concurrent, headers, params)
        rate_limited = codes.count(429)
        successes    = sum(1 for c in codes if 200 <= c < 300)

        if rate_limited == 0 and successes == concurrent:
            self._add_vuln(
                category="API4:2023 - Unrestricted Resource Consumption",
                severity="MEDIUM",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="No Concurrency / Burst Limit",
                description=(
                    f"Sent {concurrent} simultaneous requests — all succeeded with no throttling."
                ),
                evidence=f"Concurrent requests: {concurrent} | All HTTP 2xx | 429s: {rate_limited}",
                remediation=(
                    "Implement concurrency limits (e.g., max N in-flight requests per token). "
                    "Use a token bucket or leaky bucket algorithm."
                ),
                cwe="CWE-400",
                cvss=4.3,
            )

    # ── main entry ───────────────────────────

    def run(self, endpoints: list[dict],
            login_path: str = "/api/login",
            login_body_template: dict = None,
            burst_count: int = 30) -> list[Vulnerability]:
        """
        Args:
            endpoints            : List of endpoint dicts
            login_path           : Login endpoint path for brute-force test
            login_body_template  : e.g. {"username": "testuser", "password": ""}
            burst_count          : Number of requests per burst test
        """
        self.logger.info(f"Starting Rate Limit scan against {self.target_url}")
        login_body_template = login_body_template or {"username": "testuser", "password": ""}

        # Always test login brute-force
        self._test_login_brute_force(login_path, login_body_template)

        for ep in endpoints:
            self._test_basic_rate_limit(ep, burst=burst_count)
            self._test_pagination_abuse(ep)
            self._test_large_payload(ep)
            self._test_concurrent_requests(ep)

        self.logger.info(
            f"Rate Limit scan complete — {len(self.vulnerabilities)} finding(s), "
            f"{self.request_count} requests sent"
        )
        return self.vulnerabilities
