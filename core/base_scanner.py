"""
Base scanner class and shared utilities for all scanner modules.
"""
import requests
import json
import time
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s"
)

@dataclass
class Vulnerability:
    """Represents a single discovered vulnerability."""
    category: str           # OWASP category (e.g., "API1:2023 - Broken Object Level Authorization")
    severity: str           # CRITICAL / HIGH / MEDIUM / LOW / INFO
    endpoint: str           # Affected URL
    method: str             # HTTP method
    title: str              # Short title
    description: str        # What was found
    evidence: str           # Proof / response snippet
    remediation: str        # How to fix it
    cwe: str = ""           # CWE reference
    cvss: float = 0.0       # CVSS score (0-10)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return self.__dict__


@dataclass
class ScanResult:
    """Aggregated results for a full scan."""
    target: str
    started_at: str = field(default_factory=lambda: datetime.now().isoformat())
    finished_at: str = ""
    vulnerabilities: list = field(default_factory=list)
    scan_modules: list = field(default_factory=list)
    total_requests: int = 0
    errors: list = field(default_factory=list)

    def summary(self) -> dict:
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for v in self.vulnerabilities:
            severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_vulnerabilities": len(self.vulnerabilities),
            "severity_breakdown": severity_counts,
            "total_requests": self.total_requests,
            "modules_run": self.scan_modules,
        }


class BaseScanner(ABC):
    """
    Abstract base class for all vulnerability scanner modules.
    Subclass this and implement `run()`.
    """
    MODULE_NAME = "BaseScanner"

    def __init__(self, target_url: str, session: Optional[requests.Session] = None,
                 timeout: int = 10, delay: float = 0.3, verbose: bool = False):
        """
        Args:
            target_url : Base URL of the API under test (e.g. http://localhost:5000)
            session    : Optional shared requests.Session (for auth tokens, cookies, etc.)
            timeout    : Per-request timeout in seconds
            delay      : Seconds to sleep between requests (rate limiting courtesy)
            verbose    : Print detailed request/response info
        """
        self.target_url = target_url.rstrip("/")
        self.session = session or requests.Session()
        self.timeout = timeout
        self.delay = delay
        self.verbose = verbose
        self.logger = logging.getLogger(self.MODULE_NAME)
        self.vulnerabilities: list[Vulnerability] = []
        self.request_count = 0

    def _request(self, method: str, path: str, **kwargs) -> Optional[requests.Response]:
        """
        Wrapper around requests that handles errors, counting, and rate-limit delay.
        Returns None on connection error so callers can skip gracefully.
        """
        url = f"{self.target_url}{path}" if path.startswith("/") else path
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", False)
        # Disable SSL verification for lab/dev targets only
        kwargs.setdefault("verify", False)
        try:
            resp = self.session.request(method.upper(), url, **kwargs)
            self.request_count += 1
            if self.verbose:
                self.logger.debug(f"{method.upper()} {url} -> {resp.status_code}")
            time.sleep(self.delay)
            return resp
        except requests.exceptions.ConnectionError:
            self.logger.warning(f"Connection error: {url}")
            return None
        except requests.exceptions.Timeout:
            self.logger.warning(f"Timeout: {url}")
            return None
        except Exception as e:
            self.logger.error(f"Unexpected error on {url}: {e}")
            return None

    def _add_vuln(self, **kwargs) -> Vulnerability:
        """Convenience method to create and store a Vulnerability."""
        v = Vulnerability(**kwargs)
        self.vulnerabilities.append(v)
        self.logger.warning(
            f"[{v.severity}] {v.category} — {v.title} @ {v.endpoint}"
        )
        return v

    @abstractmethod
    def run(self, endpoints: list[dict]) -> list[Vulnerability]:
        """
        Execute the scan against the provided endpoints list.

        Each endpoint dict should have at minimum:
            { "path": "/api/users/1", "method": "GET" }
        Optional keys: "headers", "body", "params", "auth_required"
        """
        ...
