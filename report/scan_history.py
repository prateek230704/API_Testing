"""
Scan History Tracker — persists scan results to a local JSON file
so you can compare results across multiple runs.
"""
import json
import os
from datetime import datetime
from core.base_scanner import ScanResult


DEFAULT_HISTORY_FILE = "scan_history.json"


class ScanHistory:

    def __init__(self, filepath: str = DEFAULT_HISTORY_FILE):
        self.filepath = filepath
        self._records: list[dict] = []
        self._load()

    def _load(self):
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath) as f:
                    self._records = json.load(f)
            except (json.JSONDecodeError, IOError):
                self._records = []

    def _save(self):
        with open(self.filepath, "w") as f:
            json.dump(self._records, f, indent=2)

    def record(self, result: ScanResult):
        """Append a completed ScanResult to history."""
        entry = {
            "id": len(self._records) + 1,
            "recorded_at": datetime.now().isoformat(),
            "summary": result.summary(),
            "vulnerabilities": [v.to_dict() for v in result.vulnerabilities],
        }
        self._records.append(entry)
        self._save()
        print(f"[+] Scan #{entry['id']} saved to history ({self.filepath})")
        return entry["id"]

    def list_scans(self) -> list[dict]:
        """Return lightweight list of all past scans."""
        return [
            {
                "id":            r["id"],
                "recorded_at":   r["recorded_at"],
                "target":        r["summary"]["target"],
                "total_vulns":   r["summary"]["total_vulnerabilities"],
                "severity":      r["summary"]["severity_breakdown"],
                "modules":       r["summary"]["modules_run"],
            }
            for r in self._records
        ]

    def get_scan(self, scan_id: int) -> dict | None:
        """Return full detail for a specific scan ID."""
        for r in self._records:
            if r["id"] == scan_id:
                return r
        return None

    def print_history(self):
        """Pretty-print scan history to terminal."""
        scans = self.list_scans()
        if not scans:
            print("No scan history found.")
            return

        print(f"\n{'─'*70}")
        print(f"  Scan History  ({self.filepath})")
        print(f"{'─'*70}")
        header = f"  {'ID':<5} {'Target':<30} {'Vulns':<8} {'C/H/M/L':<18} Recorded"
        print(header)
        print(f"{'─'*70}")

        for s in scans:
            sb = s["severity"]
            chml = f"{sb.get('CRITICAL',0)}/{sb.get('HIGH',0)}/{sb.get('MEDIUM',0)}/{sb.get('LOW',0)}"
            recorded = s["recorded_at"][:16]
            print(f"  {s['id']:<5} {s['target'][:29]:<30} {s['total_vulns']:<8} {chml:<18} {recorded}")

        print(f"{'─'*70}\n")

    def compare(self, scan_id_a: int, scan_id_b: int):
        """
        Compare two scans and print new/fixed/unchanged findings.
        """
        a = self.get_scan(scan_id_a)
        b = self.get_scan(scan_id_b)
        if not a or not b:
            print("One or both scan IDs not found.")
            return

        def key(v): return f"{v['category']}|{v['endpoint']}|{v['title']}"

        a_keys = {key(v) for v in a["vulnerabilities"]}
        b_keys = {key(v) for v in b["vulnerabilities"]}

        new_in_b   = b_keys - a_keys
        fixed_in_b = a_keys - b_keys
        common     = a_keys & b_keys

        print(f"\n  Comparison: Scan #{scan_id_a} → Scan #{scan_id_b}")
        print(f"  New findings  : {len(new_in_b)}")
        print(f"  Fixed         : {len(fixed_in_b)}")
        print(f"  Unchanged     : {len(common)}")

        if new_in_b:
            print("\n  🔴 New Findings:")
            for k in sorted(new_in_b):
                print(f"    + {k}")
        if fixed_in_b:
            print("\n  ✅ Fixed:")
            for k in sorted(fixed_in_b):
                print(f"    - {k}")
        print()
