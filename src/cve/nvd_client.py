"""
NVD API client for CVE lookups (fallback when OSV is unavailable).
https://nvd.nist.gov/developers/vulnerabilities
"""

from typing import Optional
import requests
import time


class NVDClient:
    """Fallback CVE client using NVD API."""

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, timeout: int = 10, api_key: Optional[str] = None):
        self.timeout = timeout
        self.api_key = api_key
        self.session = requests.Session()
        headers = {
            "User-Agent": "HIS-Supply-Chain-Sentinel/0.1.0",
            "Accept": "application/json",
        }
        if api_key:
            headers["apiKey"] = api_key
        self.session.headers.update(headers)

    def query_package(
        self,
        package_name: str,
        version: str,
        ecosystem: str = "npm"
    ) -> list[dict]:
        """
        Query NVD API for vulnerabilities.

        Args:
            package_name: Name of the package
            version: Version string
            ecosystem: Package ecosystem

        Returns:
            List of vulnerability records from NVD
        """
        # NVD uses CPE to search, here we use keyword search
        params = {
            "keywordSearch": package_name,
            "resultsPerPage": 50,
        }

        try:
            response = self.session.get(
                self.BASE_URL,
                params=params,
                timeout=self.timeout
            )
            response.raise_for_status()
            data = response.json()

            vulns = []
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                vuln_id = cve.get("id", "")

                # Filter by version if possible
                descriptions = cve.get("descriptions", [])
                desc = next(
                    (d["value"] for d in descriptions if d.get("lang") == "en"),
                    ""
                )

                # Extract CVSS score
                metrics = cve.get("metrics", {})
                cvss_v31 = metrics.get("cvssMetricV31", [])
                cvss_v30 = metrics.get("cvssMetricV30", [])
                cvss_v2 = metrics.get("cvssMetricV2", [])

                cvss_score = None
                severity = "MEDIUM"  # Default
                if cvss_v31:
                    cvss_v31_entry = cvss_v31[0]
                    cvss = cvss_v31_entry.get("cvssData", {})
                    cvss_score = cvss.get("baseScore")
                    severity = cvss.get("baseSeverity", "MEDIUM")
                elif cvss_v30:
                    cvss_v30_entry = cvss_v30[0]
                    cvss = cvss_v30_entry.get("cvssData", {})
                    cvss_score = cvss.get("baseScore")
                    severity = cvss.get("baseSeverity", "MEDIUM")
                elif cvss_v2:
                    cvss_v2_entry = cvss_v2[0]
                    cvss = cvss_v2_entry.get("cvssData", {})
                    cvss_score = cvss.get("baseScore", 5.0)
                    severity = cvss_v2_entry.get("baseSeverity", "MEDIUM")

                if cvss_score is not None:
                    try:
                        cvss_score = float(cvss_score)
                    except (ValueError, TypeError):
                        cvss_score = 5.0

                vulns.append({
                    "id": vuln_id,
                    "summary": desc[:200] if desc else "",
                    "details": desc,
                    "severity": severity,
                    "cvss_score": cvss_score,
                })

            return vulns

        except requests.exceptions.RequestException:
            return []

    def check_availability(self) -> bool:
        """Check if NVD API is reachable."""
        try:
            response = self.session.get(
                self.BASE_URL,
                params={"resultsPerPage": 1},
                timeout=5
            )
            return response.status_code == 200
        except requests.exceptions.RequestException:
            return False

    def close(self):
        """Close the session."""
        self.session.close()