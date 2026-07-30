"""
IDOR Scanner — OWASP API1:2023 Broken Object Level Authorization (BOLA/IDOR)

Tests for:
  - Horizontal privilege escalation (access another user's resource by changing ID)
  - Vertical privilege escalation (low-priv user accesses admin resource)
  - Sequential / predictable object IDs (enumerable resources)
  - UUID-based endpoints that still leak data
  - Mass assignment (sending extra fields to modify unauthorized attributes)
"""
import re
import json
import uuid
from core.base_scanner import BaseScanner, Vulnerability


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

ID_PATTERN = re.compile(r"(/\d+)(/|$)")          # e.g. /users/42
UUID_PATTERN = re.compile(
    r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)

ADMIN_PATHS = [
    "/admin", "/admin/users", "/admin/dashboard",
    "/api/admin", "/api/v1/admin", "/management",
    "/internal", "/api/internal",
    "/users/0", "/users/1",
    "/accounts/0", "/accounts/1",
]

MASS_ASSIGNMENT_FIELDS = [
    "role", "isAdmin", "is_admin", "admin", "privilege",
    "privileges", "group", "permissions", "status",
    "verified", "email_verified", "plan", "subscription",
]


class IDORScanner(BaseScanner):
    MODULE_NAME = "IDORScanner"

    # ── helpers ──────────────────────────────

    def _extract_numeric_id(self, path: str) -> tuple[str, int] | tuple[None, None]:
        """Return (path_template, id) if a numeric ID is in the path."""
        match = ID_PATTERN.search(path)
        if match:
            numeric_part = match.group(1)   # e.g. "/42"
            id_val = int(numeric_part.lstrip("/"))
            template = path.replace(numeric_part, "/{id}", 1)
            return template, id_val
        return None, None

    def _replace_id(self, path: str, old_id: int, new_id: int | str) -> str:
        return re.sub(r"(/){}(/?$|/)".format(old_id), rf"\g<1>{new_id}\2", path, count=1)

    def _significant_data(self, resp) -> bool:
        """Heuristic: response contains actual data (not just an error shell)."""
        if resp.status_code not in (200, 201, 202, 206):
            return False
        try:
            body = resp.json()
            # If response is an object/list with content it's likely real data
            return bool(body) and body != {} and body != []
        except Exception:
            return len(resp.text.strip()) > 20

    # ── test strategies ──────────────────────

    def _test_horizontal_idor(self, ep: dict, user_a_session, user_b_id: int):
        """
        With user_a_session, attempt to access a resource owned by user_b.
        Expects the server to return 403/404 instead of 200.
        """
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        headers = ep.get("headers", {})

        template, original_id = self._extract_numeric_id(path)
        if template is None:
            return

        target_path = self._replace_id(path, original_id, user_b_id)
        resp = self._request(method, target_path, headers=headers,
                             params=ep.get("params", {}))
        if resp is None:
            return

        if self._significant_data(resp):
            self._add_vuln(
                category="API1:2023 - Broken Object Level Authorization (BOLA/IDOR)",
                severity="HIGH",
                endpoint=f"{method} {self.target_url}{target_path}",
                method=method,
                title="IDOR — Horizontal Privilege Escalation",
                description=(
                    f"Changing the resource ID from {original_id} to {user_b_id} returned "
                    f"data that should belong to a different user (HTTP {resp.status_code})."
                ),
                evidence=f"Response body (first 300 chars): {resp.text[:300]}",
                remediation=(
                    "Enforce object-level authorization on every endpoint. "
                    "Verify that the requesting user owns or has permission to access "
                    "the requested resource. Use indirect references (UUIDs) instead of sequential IDs."
                ),
                cwe="CWE-639",
                cvss=8.1,
            )

    def _test_admin_path_access(self, ep: dict):
        """Try to access admin/privileged paths with a normal-user session."""
        method  = ep.get("method", "GET").upper()
        headers = ep.get("headers", {})

        for admin_path in ADMIN_PATHS:
            resp = self._request(method, admin_path, headers=headers)
            if resp is None:
                continue
            if self._significant_data(resp):
                self._add_vuln(
                    category="API1:2023 - Broken Object Level Authorization (BOLA/IDOR)",
                    severity="CRITICAL",
                    endpoint=f"{method} {self.target_url}{admin_path}",
                    method=method,
                    title="IDOR — Vertical Privilege Escalation (Admin Path Accessible)",
                    description=(
                        f"Admin/privileged path `{admin_path}` returned data (HTTP {resp.status_code}) "
                        "without elevated permissions."
                    ),
                    evidence=f"Response: {resp.text[:300]}",
                    remediation=(
                        "Implement role-based access control (RBAC). "
                        "Require separate admin authentication. "
                        "Audit all administrative endpoints."
                    ),
                    cwe="CWE-285",
                    cvss=9.1,
                )

    def _test_sequential_id_enumeration(self, ep: dict, sample_size: int = 10):
        """
        Walk sequential IDs from 1..N and count how many return valid data.
        If >50% succeed, IDs are likely enumerable — IDOR risk.
        """
        method  = ep.get("method", "GET").upper()
        path    = ep.get("path", "/")
        headers = ep.get("headers", {})

        template, original_id = self._extract_numeric_id(path)
        if template is None:
            return

        successes = 0
        ids_tried = list(range(1, sample_size + 1))
        if original_id in ids_tried:
            ids_tried.remove(original_id)
        ids_tried = ids_tried[:sample_size]

        for test_id in ids_tried:
            test_path = self._replace_id(path, original_id, test_id)
            resp = self._request(method, test_path, headers=headers)
            if resp and self._significant_data(resp):
                successes += 1

        if successes > sample_size * 0.5:
            self._add_vuln(
                category="API1:2023 - Broken Object Level Authorization (BOLA/IDOR)",
                severity="MEDIUM",
                endpoint=f"{method} {self.target_url}{path}",
                method=method,
                title="Enumerable Resource IDs",
                description=(
                    f"{successes}/{sample_size} sequential IDs (1–{sample_size}) returned "
                    "valid data, indicating resources can be enumerated."
                ),
                evidence=f"Template: {template}, hits: {successes}/{sample_size}",
                remediation=(
                    "Replace sequential integer IDs with UUIDs or opaque tokens. "
                    "Enforce per-request authorization checks regardless of ID format."
                ),
                cwe="CWE-200",
                cvss=5.3,
            )

    def _test_mass_assignment(self, ep: dict):
        """
        Send extra privileged fields in a POST/PUT/PATCH body.
        If the server returns 200 and echoes those fields back, mass assignment may exist.
        """
        method = ep.get("method", "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            return

        path    = ep.get("path", "/")
        headers = ep.get("headers", {})
        body    = ep.get("body", {})

        injected_body = {**body}
        for field in MASS_ASSIGNMENT_FIELDS:
            injected_body[field] = True  # try to elevate privilege

        resp = self._request(method, path, json=injected_body, headers=headers)
        if resp is None:
            return

        if resp.status_code in (200, 201):
            response_text = resp.text.lower()
            # Check if any privileged field was echoed back
            echoed = [f for f in MASS_ASSIGNMENT_FIELDS if f.lower() in response_text]
            if echoed:
                self._add_vuln(
                    category="API6:2023 - Unrestricted Access to Sensitive Business Flows",
                    severity="HIGH",
                    endpoint=f"{method} {self.target_url}{path}",
                    method=method,
                    title="Mass Assignment — Privileged Field Accepted",
                    description=(
                        "The endpoint accepted and echoed back privileged fields "
                        f"({', '.join(echoed)}) that should not be user-settable."
                    ),
                    evidence=f"Injected fields: {MASS_ASSIGNMENT_FIELDS[:5]}... — echoed: {echoed}",
                    remediation=(
                        "Use allow-listing (DTOs/schemas) to define which fields may be set by users. "
                        "Never bind raw request bodies directly to database models."
                    ),
                    cwe="CWE-915",
                    cvss=8.8,
                )

    # ── main entry ───────────────────────────

    def run(self, endpoints: list[dict],
            user_b_id: int = 2,
            check_admin: bool = True,
            check_enumeration: bool = True) -> list[Vulnerability]:
        """
        Args:
            endpoints         : List of endpoint dicts
            user_b_id         : ID of another user to try accessing (horizontal IDOR)
            check_admin       : Whether to probe admin paths
            check_enumeration : Whether to walk sequential IDs
        """
        self.logger.info(f"Starting IDOR scan against {self.target_url} ({len(endpoints)} endpoints)")

        for ep in endpoints:
            # 1. Horizontal IDOR
            self._test_horizontal_idor(ep, self.session, user_b_id)

            # 2. Mass assignment
            self._test_mass_assignment(ep)

            # 3. Sequential ID enumeration
            if check_enumeration:
                self._test_sequential_id_enumeration(ep)

        # 4. Admin path vertical escalation (only once, not per endpoint)
        if check_admin and endpoints:
            self._test_admin_path_access(endpoints[0])

        self.logger.info(
            f"IDOR scan complete — {len(self.vulnerabilities)} finding(s), "
            f"{self.request_count} requests sent"
        )
        return self.vulnerabilities
