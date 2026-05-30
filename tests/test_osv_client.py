"""
Tests for OSV API client.
"""

import pytest
from unittest.mock import patch, MagicMock
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.cve.osv_client import OSVClient


class TestOSVClient:
    """Test cases for OSVClient."""

    @pytest.fixture
    def client(self):
        """Create OSVClient instance."""
        return OSVClient(timeout=5)

    def test_query_package_npm(self, client):
        """Test querying OSV for an npm package."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "vulns": [
                {
                    "id": "GHSA-abc123",
                    "summary": "Prototype Pollution in lodash",
                    "details": "Some details",
                    "aliases": ["CVE-2021-23337"],
                    "database_specific": {"severity": "HIGH"},
                    "references": [{"url": "https://example.com/advisory"}],
                    "affected": [
                        {
                            "package": {"name": "lodash", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                            "versions": ["4.17.21"],
                        }
                    ],
                }
            ]
        }

        with patch.object(client.session, "post", return_value=mock_response):
            vulns = client.query_package("lodash", "4.17.21", "npm")

        assert len(vulns) == 1
        assert vulns[0]["id"] == "GHSA-abc123"
        assert vulns[0]["summary"] == "Prototype Pollution in lodash"

    def test_query_package_no_vulns(self, client):
        """Test querying OSV for package with no known vulns."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"vulns": []}

        with patch.object(client.session, "post", return_value=mock_response):
            vulns = client.query_package("some-safe-package", "1.0.0", "npm")

        assert len(vulns) == 0

    def test_query_package_network_error(self, client):
        """Test handling network errors gracefully."""
        import requests
        with patch.object(client.session, "post", side_effect=requests.exceptions.Timeout()):
            vulns = client.query_package("lodash", "4.17.21", "npm")
        assert vulns == []

    def test_parse_osv_response(self, client):
        """Test parsing OSV response into structured format."""
        raw_vulns = [
            {
                "id": "GHSA-xyz",
                "summary": "Test vulnerability",
                "details": "Detailed description",
                "aliases": ["CVE-2022-12345"],
                "database_specific": {"severity": "CRITICAL"},
                "references": [{"url": "https://ref.url"}],
                "affected": [
                    {
                        "package": {"name": "test-pkg", "ecosystem": "npm"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                        "versions": ["1.0.0"],
                    }
                ],
            }
        ]

        parsed = client.parse_osv_response(raw_vulns)

        assert len(parsed) == 1
        assert parsed[0]["id"] == "GHSA-xyz"
        assert parsed[0]["summary"] == "Test vulnerability"
        assert parsed[0]["aliases"] == ["CVE-2022-12345"]
        assert parsed[0]["severity"] == "CRITICAL"
        assert parsed[0]["references"] == ["https://ref.url"]
        assert len(parsed[0]["affected"]) == 1

    def test_parse_osv_response_empty(self, client):
        """Test parsing empty response."""
        parsed = client.parse_osv_response([])
        assert parsed == []

    def test_query_with_fallback_first_ecosystem_success(self, client):
        """Test fallback mechanism when first ecosystem succeeds."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "vulns": [{"id": "VULN-1", "summary": "Found"}]
        }

        with patch.object(client.session, "post", return_value=mock_response):
            result = client.query_with_fallback("lodash", "4.17.21", ["npm"])

        assert result["results"] == [{"id": "VULN-1", "summary": "Found"}]
        assert result["ecosystem_used"] == "npm"
        assert result["error"] is None

    def test_query_with_fallback_tries_multiple(self, client):
        """Test fallback tries multiple ecosystems."""
        # First call returns empty, second returns results
        mock_empty = MagicMock()
        mock_empty.status_code = 200
        mock_empty.json.return_value = {"vulns": []}

        mock_found = MagicMock()
        mock_found.status_code = 200
        mock_found.json.return_value = {"vulns": [{"id": "VULN-PyPI"}]}

        with patch.object(
            client.session, "post",
            side_effect=[mock_empty, mock_found]
        ):
            with patch("time.sleep"):  # Skip rate limiting delay
                result = client.query_with_fallback(
                    "some-package", "2.0.0",
                    ["npm", "PyPI"]
                )

        assert result["ecosystem_used"] == "PyPI"
        assert len(result["results"]) == 1

    def test_query_with_fallback_all_fail(self, client):
        """Test fallback when all ecosystems fail."""
        import requests
        with patch.object(
            client.session, "post",
            side_effect=requests.exceptions.ConnectionError("Network error")
        ):
            result = client.query_with_fallback("pkg", "1.0.0", ["npm", "PyPI"])

        assert result["results"] == []
        assert result["ecosystem_used"] is None
        assert result["error"] is not None

    def test_check_availability_success(self, client):
        """Test checking OSV API availability."""
        mock_response = MagicMock()
        mock_response.status_code = 200

        with patch.object(client.session, "get", return_value=mock_response):
            result = client.check_availability()

        assert result is True

    def test_check_availability_failure(self, client):
        """Test checking OSV API unavailability."""
        import requests
        with patch.object(
            client.session, "get",
            side_effect=requests.exceptions.ConnectionError()
        ):
            result = client.check_availability()

        assert result is False

    def test_extract_severity_with_database_specific(self, client):
        """Test extracting severity from database_specific field."""
        vuln = {"database_specific": {"severity": "HIGH"}}
        severity = client._extract_severity(vuln)
        assert severity == "HIGH"

    def test_extract_severity_with_cvss_string(self, client):
        """Test extracting CVSS score as string."""
        vuln = {"database_specific": {"cvss": "7.5"}}
        severity = client._extract_severity(vuln)
        assert severity == {"score": "7.5"}

    def test_extract_severity_with_cvss_object(self, client):
        """Test extracting CVSS as object."""
        cvss_obj = {"score": "9.8", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U"}
        vuln = {"database_specific": {"cvss": cvss_obj}}
        severity = client._extract_severity(vuln)
        assert severity == cvss_obj

    def test_extract_severity_no_severity(self, client):
        """Test extracting severity when none present."""
        vuln = {}
        severity = client._extract_severity(vuln)
        assert severity == {}

    def test_parse_affected(self, client):
        """Test parsing affected packages."""
        vuln = {
            "affected": [
                {
                    "package": {"name": "lodash", "ecosystem": "npm"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                    "versions": ["4.17.20", "4.17.21"],
                }
            ]
        }
        affected = client._parse_affected(vuln)

        assert len(affected) == 1
        assert affected[0]["package"] == "lodash"
        assert affected[0]["ecosystem"] == "npm"
        assert affected[0]["versions"] == ["4.17.20", "4.17.21"]

    def test_parse_affected_empty(self, client):
        """Test parsing empty affected list."""
        affected = client._parse_affected({})
        assert affected == []

    def test_client_close(self, client):
        """Test closing the client session."""
        # Should not raise
        client.close()

    def test_different_ecosystems(self, client):
        """Test query_package with different ecosystem values."""
        ecosystems = ["npm", "PyPI", "Linux", "Maven", "Go", "Cargo", "Gem", "Docker"]
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"vulns": []}

        with patch.object(client.session, "post", return_value=mock_response) as mock_post:
            for eco in ecosystems:
                client.query_package("test", "1.0.0", eco)
                # Verify the ecosystem was passed in the request
                call_args = mock_post.call_args
                payload = call_args[1]["json"]
                assert payload["package"]["ecosystem"] == eco

    def test_query_with_cve_fallback_osv_success(self, client):
        """Test query_with_cve_fallback when OSV returns results."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "vulns": [{"id": "CVE-2021-123", "summary": "Test vuln"}]
        }

        with patch.object(client.session, "post", return_value=mock_response):
            result = client.query_with_cve_fallback("lodash", "4.17.21", "npm")

        assert result["source"] == "osv"
        assert len(result["results"]) == 1
        assert result["ecosystem_used"] == "npm"
        assert result["error"] is None

    def test_query_with_cve_fallback_falls_back_to_nvd(self, client):
        """Test query_with_cve_fallback falls back to NVD when OSV returns empty."""
        import requests

        # OSV returns empty
        mock_empty = MagicMock()
        mock_empty.status_code = 200
        mock_empty.json.return_value = {"vulns": []}

        # NVD returns results
        mock_nvd = MagicMock()
        mock_nvd.status_code = 200
        mock_nvd.json.return_value = {
            "vulnerabilities": [{
                "cve": {
                    "id": "NVD-CVE-2022-1",
                    "descriptions": [{"lang": "en", "value": "NVD vuln"}],
                    "metrics": {"cvssMetricV31": [{
                        "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}
                    }]}
                }
            }]
        }

        with patch.object(client.session, "post", return_value=mock_empty):
            with patch("src.cve.osv_client.NVDClient") as mock_nvd_cls:
                mock_nvd_instance = MagicMock()
                mock_nvd_instance.query_package.return_value = [{
                    "id": "NVD-CVE-2022-1",
                    "summary": "NVD vuln",
                    "cvss_score": 7.5,
                }]
                mock_nvd_cls.return_value = mock_nvd_instance
                with patch("time.sleep"):
                    result = client.query_with_cve_fallback("lodash", "4.17.21", "npm")

        # Falls back to NVD since OSV returned empty
        assert result["source"] == "nvd"
        assert len(result["results"]) == 1

    def test_query_with_cve_fallback_all_fail(self, client):
        """Test query_with_cve_fallback when all sources fail."""
        import requests

        with patch.object(
            client.session, "post",
            side_effect=requests.exceptions.ConnectionError("Network error")
        ):
            with patch("src.cve.osv_client.NVDClient") as mock_nvd_cls:
                mock_nvd_instance = MagicMock()
                mock_nvd_instance.query_package.side_effect = requests.exceptions.ConnectionError()
                mock_nvd_cls.return_value = mock_nvd_instance

                result = client.query_with_cve_fallback("pkg", "1.0.0", "npm")

        assert result["source"] == "none"
        assert result["results"] == []
        assert result["error"] is not None