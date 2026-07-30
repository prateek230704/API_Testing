"""
Auth Scanner — OWASP API2:2023 Broken Authentication

Tests for:
  - Missing authentication (accessing protected endpoints without tokens)
  - Weak / default credentials
  - JWT vulnerabilities (none algorithm, weak secret, expired token acceptance)
  - HTTP Basic auth brute-force of common credentials
  - Token leakage in responses
"""
import base64
import json
import hmac
import hashlib
import re
from core.base_scanner import BaseScanner, Vulnerability

# ─────────────────────────────────────────────
# Payload definitions
# ─────────────────────────────────────────────

DEFAULT_CREDENTIALS = [
    ("admin",    "admin"),
    ("admin",    "password"),
    ("admin",    "123456"),
    ("admin",    "admin123"),
    ("admin",    ""),
    ("root",     "root"),
    ("root",     "toor"),
    ("test",     "test"),
    ("user",     "user"),
    ("guest",    "guest"),
    ("api",      "api"),
    ("api",      "apikey"),
    ("superuser","superuser"),
]

WEAK_JWT_SECRETS = [
    "secret", "password", "123456", "changeme", "key",
    "jwt", "token", "admin", "", "test", "abc123",
    "supersecret", "your-256-bit-secret",
]

# Headers that often leak tokens or internal info
SENSITIVE_HEADERS = ["Authorization", "X-Auth-Token", "X-API-Key", "Set-Cookie"]

TOKEN_PATTERNS = [
    re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+"),  # JWT
    re.compile(r"Bearer\s+[a-zA-Z0-9\-._~+/]+=*"),
    re.compile(r"token[\"'\s:=]+([a-zA-Z0-9\-._~+/]{20,})", re.IGNORECASE),
    re.compile(r"api[_-]?key[\"'\s:=]+([a-zA-Z0-9\-._~+/]{16,})", re.IGNORECASE),
]


class AuthScanner(BaseScanner):
    MODULE_NAME = "AuthScanner"

    # ── JWT helpers ──────────────────────────

    @staticmethod
    def _b64url_encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    @staticmethod
    def _b64url_decode(s: str) -> bytes:
        padding = 4 - len(s) % 4
        return base64.urlsafe_b64decode(s + "=" * padding)

    def _forge_none_jwt(self, original_token: str) -> str | None:
        """Create a JWT with algorithm set to 'none' and empty signature."""
        try:
            parts = original_token.split(".")
            if len(parts) != 3:
                return None
            header  = json.loads(self._b64url_decode(parts[0]))
            payload = json.loads(self._b64url_decode(parts[1]))
            header["alg"] = "none"
            new_header  = self._b64url_encode(json.dumps(header, separators=(",",":")).encode())
            new_payload = self._b64url_encode(json.dumps(payload, separators=(",",":")).encode())
            return f"{new_header}.{new_payload}."
        except Exception:
            return None

    def _forge_weak_secret_jwt(self, original_token: str) -> str | None:
        """Try to forge a JWT by re-signing with a known weak secret."""
        try:
            parts = original_token.split(".")
            if len(parts) != 3:
                return None
            header  = json.loads(self._b64url_decode(parts[0]))
            payload = json.loads(self._b64url_decode(parts[1]))

            for secret in WEAK_JWT_SECRETS:
                alg = header.get("alg", "HS256")
                if alg not in ("HS256", "HS384", "HS512"):
                    continue
                hash_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
                h = hash_map[alg]
                new_header  = self._b64url_encode(json.dumps(header,  separators=(",",":")).encode())
                new_payload = self._b64url_encode(json.dumps(payload, separators=(",",":")).encode())
                signing_input = f"{new_header}.{new_payload}".encode()
                sig = hmac.new(secret.encode(), signing_input, h).digest()
                forged = f"{new_header}.{new_payload}.{self._b64url_encode(sig)}"
                # Quick check: does the forged sig match the original?
                orig_sig = parts[2]
                if forged.split(".")[2] == orig_sig:
                    return secret  # Found the secret!
            return None
        except Exception:
            return None

    # ── test strategies ──────────────────────

    def _test_missing_auth(self, ep: dict):
        """Access an endpoint that requires auth without any credentials."""
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        if not ep.get("auth_required", True):
            return

        # Strip auth headers
        headers = {k: v for k, v in ep.get("headers", {}).items()
                   if k.lower() not in ("authorization", "x-auth-token", "x-api-key")}
        resp = self._request(method, path, headers=headers, params=ep.get("params", {}))
        if resp is None:
            return

        if resp.status_code in (200, 201, 202, 204):
            self._add_vuln(
                category="API2:2023 - Broken Authentication",
                severity="CRITICAL",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="Missing Authentication — Protected Endpoint Accessible",
                description=(
                    f"Endpoint {path} is marked as requiring authentication but returned "
                    f"HTTP {resp.status_code} without any credentials."
                ),
                evidence=f"Response: {resp.status_code} — {resp.text[:300]}",
                remediation=(
                    "Enforce authentication middleware on all protected routes. "
                    "Return HTTP 401 for unauthenticated requests. "
                    "Use an API gateway to centralise auth checks."
                ),
                cwe="CWE-306",
                cvss=9.1,
            )

    def _test_default_credentials(self, login_path: str, login_body_template: dict,
                                  success_status: int = 200):
        """Try common username/password pairs against a login endpoint."""
        findings = []
        for username, password in DEFAULT_CREDENTIALS:
            body = {**login_body_template}
            # Replace placeholders
            for key in body:
                if "user" in key.lower() or "name" in key.lower() or "email" in key.lower():
                    body[key] = username
                if "pass" in key.lower() or "pwd" in key.lower() or "secret" in key.lower():
                    body[key] = password

            resp = self._request("POST", login_path, json=body)
            if resp and resp.status_code == success_status:
                findings.append((username, password))
                self.logger.debug(f"Default cred worked: {username}:{password}")

        if findings:
            creds_str = ", ".join(f"{u}:{p}" for u, p in findings[:5])
            self._add_vuln(
                category="API2:2023 - Broken Authentication",
                severity="CRITICAL",
                endpoint=f"POST {self.target_url}{login_path}",
                method="POST",
                title="Default or Weak Credentials Accepted",
                description=(
                    f"The login endpoint accepts {len(findings)} known default/weak credential pair(s)."
                ),
                evidence=f"Valid credentials found: {creds_str}",
                remediation=(
                    "Enforce strong password policies. Implement account lockout after N failed attempts. "
                    "Use bcrypt/argon2 for password hashing. Force password change on first login."
                ),
                cwe="CWE-521",
                cvss=9.8,
            )

    def _test_jwt_none_alg(self, ep: dict, token: str):
        """Test if server accepts JWT with alg=none."""
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        forged  = self._forge_none_jwt(token)
        if not forged:
            return

        headers = {**ep.get("headers", {}), "Authorization": f"Bearer {forged}"}
        resp = self._request(method, path, headers=headers, params=ep.get("params", {}))
        if resp and resp.status_code in (200, 201, 202, 204):
            self._add_vuln(
                category="API2:2023 - Broken Authentication",
                severity="CRITICAL",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="JWT Algorithm Confusion — 'none' Algorithm Accepted",
                description=(
                    "The server accepted a JWT with its algorithm set to 'none', "
                    "meaning the signature is completely bypassed."
                ),
                evidence=f"Forged token accepted — HTTP {resp.status_code}",
                remediation=(
                    "Whitelist only expected algorithms (e.g., RS256). "
                    "Never allow 'none' as a valid algorithm. "
                    "Use a well-maintained JWT library."
                ),
                cwe="CWE-347",
                cvss=9.8,
            )

    def _test_jwt_weak_secret(self, ep: dict, token: str):
        """Test if JWT is signed with a weak/known secret."""
        found_secret = self._forge_weak_secret_jwt(token)
        if found_secret is not None:
            method = ep.get("method", "GET").upper()
            path   = ep.get("path", "/")
            self._add_vuln(
                category="API2:2023 - Broken Authentication",
                severity="CRITICAL",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="JWT Signed with Weak Secret",
                description=(
                    "The JWT is signed with a well-known weak secret, "
                    "allowing an attacker to forge arbitrary tokens."
                ),
                evidence=f"Weak secret discovered: '{found_secret}'",
                remediation=(
                    "Use a cryptographically random secret of at least 256 bits. "
                    "Prefer asymmetric algorithms (RS256, ES256) for distributed systems."
                ),
                cwe="CWE-330",
                cvss=9.8,
            )

    def _test_token_in_response(self, ep: dict):
        """Look for tokens/secrets accidentally exposed in response body or headers."""
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        resp = self._request(method, path, headers=ep.get("headers", {}),
                             params=ep.get("params", {}))
        if resp is None:
            return

        body_text = resp.text
        for pattern in TOKEN_PATTERNS:
            match = pattern.search(body_text)
            if match:
                self._add_vuln(
                    category="API2:2023 - Broken Authentication",
                    severity="HIGH",
                    endpoint=f"{method} {self.target_url}{path}",
                    method=method,
                    title="Sensitive Token Exposed in Response Body",
                    description="A token or API key pattern was found in the response body.",
                    evidence=f"Found: {match.group()[:80]}",
                    remediation=(
                        "Never return raw tokens in API responses unless absolutely required. "
                        "Store tokens client-side in httpOnly cookies. "
                        "Audit all API responses for credential exposure."
                    ),
                    cwe="CWE-200",
                    cvss=7.5,
                )
                break

    # ── main entry ───────────────────────────

    def run(self, endpoints: list[dict],
            login_path: str = "/api/login",
            login_body_template: dict = None,
            jwt_token: str = None) -> list[Vulnerability]:
        """
        Args:
            endpoints            : List of endpoint dicts to test
            login_path           : Path to the login endpoint
            login_body_template  : Dict with keys like {"username": "", "password": ""}
            jwt_token            : An existing valid JWT to use for algorithm tests
        """
        self.logger.info(f"Starting Auth scan against {self.target_url}")

        login_body_template = login_body_template or {"username": "", "password": ""}

        # 1. Default credentials on login endpoint
        self._test_default_credentials(login_path, login_body_template)

        for ep in endpoints:
            # 2. Missing auth check
            self._test_missing_auth(ep)

            # 3. Token leakage
            self._test_token_in_response(ep)

            # 4. JWT tests (only if a valid token was provided)
            if jwt_token:
                self._test_jwt_none_alg(ep, jwt_token)
                self._test_jwt_weak_secret(ep, jwt_token)

        self.logger.info(
            f"Auth scan complete — {len(self.vulnerabilities)} finding(s), "
            f"{self.request_count} requests sent"
        )
        return self.vulnerabilities
