"""
OSV API client for CVE lookups.
https://osv.dev/list
"""

from typing import Optional, Callable
import requests
import time
import functools

# Optional NVD fallback import
try:
    from src.cve.nvd_client import NVDClient
    HAS_NVD_CLIENT = True
except ImportError:
    HAS_NVD_CLIENT = False
    NVDClient = None


def with_fallback(
    osv_method: Callable,
    fallback_client: Optional[object] = None,
    ecosystems: Optional[list[str]] = None
) -> Callable:
    """
    装饰器：当 OSV 查询失败时自动降级到备用 CVE 源。

    Args:
        osv_method: OSVClient 的查询方法
        fallback_client: 降级用的 CVE 客户端（如 NVDClient）
        ecosystems: 尝试的生态系统列表

    Returns:
        包装后的方法
    """
    @functools.wraps(osv_method)
    def wrapper(self, *args, **kwargs):
        # Try OSV first
        try:
            result = osv_method(self, *args, **kwargs)
            # If OSV returns empty results and fallback is available, try fallback
            if (
                isinstance(result, list) and len(result) == 0
                and fallback_client is not None
            ):
                pass  # Will try fallback below
            else:
                return result
        except requests.exceptions.RequestException:
            pass  # Will try fallback

        # Fallback to NVD if available
        if fallback_client is not None:
            pkg_name = kwargs.get("package_name", args[0] if len(args) > 0 else "")
            version = kwargs.get("version", args[1] if len(args) > 1 else "")
            ecosystem = kwargs.get("ecosystem", "npm")
            try:
                return fallback_client.query_package(pkg_name, version, ecosystem)
            except Exception:
                return []

        return []
    return wrapper


class OSVClient:
    """Client for OSV (Open Source Vulnerabilities) API."""

    BASE_URL = "https://api.osv.dev/v1"

    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "HIS-Supply-Chain-Sentinel/0.1.0",
            "Accept": "application/json",
        })

    def query_package(
        self,
        package_name: str,
        version: str,
        ecosystem: str = "npm"
    ) -> list[dict]:
        """
        Query OSV API for vulnerabilities affecting a specific package version.

        Args:
            package_name: Name of the package (e.g., "lodash", "react", "express")
            version: Version string
            ecosystem: Package ecosystem (npm/PyPI/Linux/Docker/Maven/Go/Gem/Cargo)

        Returns:
            List of vulnerability records from OSV
        """
        payload = {
            "package": {
                "name": package_name,
                "ecosystem": ecosystem,
            },
            "version": version,
        }

        try:
            response = self.session.post(
                f"{self.BASE_URL}/query",
                json=payload,
                timeout=self.timeout
            )
            response.raise_for_status()
            data = response.json()
            return data.get("vulns", [])
        except requests.exceptions.RequestException as e:
            return []

    def parse_osv_response(self, vulns: list[dict]) -> list[dict]:
        """
        Parse OSV vulnerability response into structured format.

        Args:
            vulns: Raw vulnerability list from OSV API

        Returns:
            List of parsed vulnerability records with standardized fields
        """
        parsed = []
        for v in vulns:
            entry = {
                "id": v.get("id", ""),
                "summary": v.get("summary", ""),
                "details": v.get("details", ""),
                "aliases": v.get("aliases", []),
                "severity": self._extract_severity(v),
                "references": [ref.get("url", "") for ref in v.get("references", [])],
                "affected": self._parse_affected(v),
            }
            parsed.append(entry)
        return parsed

    def _extract_severity(self, vuln: dict) -> dict:
        """Extract severity/Severity from OSV vulnerability record."""
        severity = {}

        # Try severity field (OSV uses database_specific for CVSS)
        if "database_specific" in vuln:
            db = vuln["database_specific"]
            if "severity" in db:
                severity = db["severity"]
            elif "cvss" in db:
                cvss = db["cvss"]
                if isinstance(cvss, str):
                    severity = {"score": cvss}
                elif isinstance(cvss, dict):
                    severity = cvss

        return severity

    def _parse_affected(self, vuln: dict) -> list[dict]:
        """Parse affected packages/versions from OSV record."""
        affected = []
        for aff in vuln.get("affected", []):
            entry = {
                "package": aff.get("package", {}).get("name", ""),
                "ecosystem": aff.get("package", {}).get("ecosystem", ""),
                "ranges": aff.get("ranges", []),
                "versions": aff.get("versions", []),
            }
            affected.append(entry)
        return affected

    def query_with_fallback(
        self,
        package_name: str,
        version: str,
        ecosystems: Optional[list[str]] = None
    ) -> dict:
        """
        Query OSV with multiple ecosystem fallbacks.

        Args:
            package_name: Package name
            version: Version string
            ecosystems: List of ecosystems to try (tries in order)

        Returns:
            Dict with 'results' (list of vulns) and 'ecosystem_used'
        """
        if ecosystems is None:
            ecosystems = ["npm", "PyPI", "Linux", "Maven", "Go", "Cargo", "Gem"]

        last_error = None
        for ecosystem in ecosystems:
            try:
                results = self.query_package(package_name, version, ecosystem)
                if results:
                    return {
                        "results": results,
                        "ecosystem_used": ecosystem,
                        "error": None,
                    }
                # Rate limit handling
                time.sleep(0.1)
            except requests.exceptions.RequestException as e:
                last_error = str(e)
                continue

        return {
            "results": [],
            "ecosystem_used": None,
            "error": last_error or "No vulnerabilities found",
        }

    def check_availability(self) -> bool:
        """Check if OSV API is reachable."""
        try:
            response = self.session.get(
                f"{self.BASE_URL}/",
                timeout=5
            )
            return response.status_code in (200, 404, 405)
        except requests.exceptions.RequestException:
            return False

    def query_with_cve_fallback(
        self,
        package_name: str,
        version: str,
        ecosystem: str = "npm"
    ) -> dict:
        """
        Query CVE with automatic fallback: OSV primary, NVD secondary.

        Args:
            package_name: Package name
            version: Version string
            ecosystem: Package ecosystem

        Returns:
            Dict with 'results', 'source' (osv/nvd), 'error'
        """
        # Try OSV first
        try:
            vulns = self.query_package(package_name, version, ecosystem)
            if vulns:
                return {
                    "results": vulns,
                    "source": "osv",
                    "ecosystem_used": ecosystem,
                    "error": None,
                }
        except requests.exceptions.RequestException as e:
            last_error = str(e)

        # Fallback to NVD if available
        if HAS_NVD_CLIENT and NVDClient is not None:
            try:
                nvd = NVDClient(timeout=self.timeout)
                nvd_vulns = nvd.query_package(package_name, version, ecosystem)
                nvd.close()
                if nvd_vulns:
                    return {
                        "results": nvd_vulns,
                        "source": "nvd",
                        "ecosystem_used": ecosystem,
                        "error": None,
                    }
            except Exception:
                pass

        return {
            "results": [],
            "source": "none",
            "ecosystem_used": ecosystem,
            "error": last_error if 'last_error' in dir() else "All CVE sources failed",
        }

    def close(self):
        """Close the session."""
        self.session.close()