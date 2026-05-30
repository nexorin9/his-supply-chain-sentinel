"""
Tests for CVE Match Engine.
"""

import pytest
from unittest.mock import patch, MagicMock
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.cve.match import CVEMatcher, RiskLevel, DEFAULT_CVSS_THRESHOLDS


class TestCVEMatcher:
    """Test cases for CVEMatcher."""

    @pytest.fixture
    def mock_osv_client(self):
        """Create a mock OSV client."""
        from unittest.mock import MagicMock
        client = MagicMock()
        client.query_package.return_value = []
        client.parse_osv_response.return_value = []
        return client

    @pytest.fixture
    def matcher(self, mock_osv_client):
        """Create CVEMatcher instance with mock client."""
        return CVEMatcher(osv_client=mock_osv_client)

    def test_match_single_no_vulns(self, matcher, mock_osv_client):
        """Test matching a package with no vulnerabilities."""
        mock_osv_client.query_package.return_value = []
        mock_osv_client.parse_osv_response.return_value = []

        result = matcher.match_single("lodash", "4.17.21", "npm")

        assert result["package"] == "lodash"
        assert result["version"] == "4.17.21"
        assert result["ecosystem"] == "npm"
        assert result["vulnerabilities"] == []
        assert result["risk_level"] == RiskLevel.NONE
        assert result["cvss_score"] is None

    def test_match_single_with_vulns_high_risk(self, matcher, mock_osv_client):
        """Test matching a package with high risk vulnerabilities."""
        mock_osv_client.query_package.return_value = [
            {
                "id": "GHSA-abc",
                "summary": "High risk vuln",
                "database_specific": {"severity": "HIGH"},
            }
        ]
        mock_osv_client.parse_osv_response.return_value = [
            {
                "id": "GHSA-abc",
                "summary": "High risk vuln",
                "severity": "HIGH",
            }
        ]

        result = matcher.match_single("lodash", "4.17.21", "npm")

        assert len(result["vulnerabilities"]) == 1
        assert result["risk_level"] == RiskLevel.HIGH
        assert result["vulnerability_count"] == 1

    def test_match_single_with_cvss_score(self, matcher, mock_osv_client):
        """Test matching a package with CVSS score."""
        mock_osv_client.query_package.return_value = [
            {
                "id": "CVE-2021-23337",
                "summary": "Prototype Pollution",
                "database_specific": {"cvss": "9.1"},
            }
        ]
        mock_osv_client.parse_osv_response.return_value = [
            {
                "id": "CVE-2021-23337",
                "summary": "Prototype Pollution",
                "severity": {"score": "9.1"},
            }
        ]

        result = matcher.match_single("lodash", "4.17.21", "npm")

        assert result["risk_level"] == RiskLevel.CRITICAL
        assert result["cvss_score"] == 9.1

    def test_match_single_missing_params(self, matcher):
        """Test matching with missing package name or version."""
        result = matcher.match_single("", "1.0.0", "npm")
        assert result["error"] is not None

        result = matcher.match_single("lodash", "", "npm")
        assert result["error"] is not None

    def test_match_single_exception(self, matcher, mock_osv_client):
        """Test handling exceptions gracefully."""
        mock_osv_client.query_package.side_effect = Exception("Network error")

        result = matcher.match_single("lodash", "4.17.21", "npm")

        assert result["vulnerabilities"] == []
        assert result["risk_level"] == RiskLevel.NONE
        assert result["error"] is not None

    def test_match_components_empty_list(self, matcher):
        """Test matching empty component list."""
        result = matcher.match_components([])

        assert result["total_components"] == 0
        assert result["components_with_vulns"] == 0

    def test_match_components_multiple(self, matcher, mock_osv_client):
        """Test matching multiple components."""
        mock_osv_client.query_package.side_effect = [
            [],  # lodash - no vulns
            [{"id": "CVE-2021-1", "database_specific": {"cvss": "8.0"}}],  # pkg1
            [],  # pkg2 - no vulns
        ]
        mock_osv_client.parse_osv_response.side_effect = [
            [],
            [{"id": "CVE-2021-1", "severity": {"score": "8.0"}}],
            [],
        ]

        components = [
            {"name": "lodash", "version": "4.17.21", "ecosystem": "npm"},
            {"name": "pkg1", "version": "1.0.0", "ecosystem": "npm"},
            {"name": "pkg2", "version": "2.0.0", "ecosystem": "npm"},
        ]

        result = matcher.match_components(components)

        assert result["total_components"] == 3
        assert result["components_with_vulns"] == 1
        assert result["high_count"] == 1
        assert result["no_vuln_count"] == 2

    def test_calculate_risk_no_vulns(self, matcher):
        """Test risk calculation with no vulnerabilities."""
        risk, score = matcher._calculate_risk([])
        assert risk == RiskLevel.NONE
        assert score is None

    def test_calculate_risk_with_cvss_string(self, matcher):
        """Test risk calculation with CVSS as string."""
        vulns = [{"severity": {"score": "7.5"}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.HIGH
        assert score == 7.5

    def test_calculate_risk_with_cvss_object(self, matcher):
        """Test risk calculation with CVSS as object."""
        vulns = [{"severity": {"score": {"score": "9.8"}}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.CRITICAL
        assert score == 9.8

    def test_calculate_risk_critical_threshold(self, matcher):
        """Test critical risk threshold."""
        vulns = [{"severity": {"score": "9.0"}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.CRITICAL

    def test_calculate_risk_high_threshold(self, matcher):
        """Test high risk threshold."""
        vulns = [{"severity": {"score": "7.0"}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.HIGH

    def test_calculate_risk_medium_threshold(self, matcher):
        """Test medium risk threshold."""
        vulns = [{"severity": {"score": "4.0"}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.MEDIUM

    def test_calculate_risk_low_threshold(self, matcher):
        """Test low risk threshold."""
        vulns = [{"severity": {"score": "3.9"}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.LOW

    def test_calculate_risk_invalid_cvss(self, matcher):
        """Test handling invalid CVSS scores."""
        vulns = [{"severity": {"score": "invalid"}}]
        risk, score = matcher._calculate_risk(vulns)
        assert risk == RiskLevel.NONE

    def test_build_risk_report_empty(self, matcher):
        """Test building report with no results."""
        cve_results = {
            "total_components": 0,
            "components_with_vulns": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 0,
            "errors": [],
            "results": [],
        }

        report = matcher.build_risk_report(cve_results)

        assert report["scan_summary"]["total_components"] == 0
        assert report["components_with_vulnerabilities"] == []
        assert report["remediation"] == []

    def test_build_risk_report_with_vulns(self, matcher):
        """Test building report with vulnerabilities."""
        cve_results = {
            "total_components": 2,
            "components_with_vulns": 1,
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 1,
            "errors": [],
            "results": [
                {
                    "package": "lodash",
                    "version": "4.17.21",
                    "ecosystem": "npm",
                    "vulnerabilities": [],
                    "risk_level": RiskLevel.NONE,
                    "cvss_score": None,
                    "error": None,
                },
                {
                    "package": "pkg1",
                    "version": "1.0.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [
                        {"id": "CVE-2021-1", "summary": "Test vuln"}
                    ],
                    "risk_level": RiskLevel.HIGH,
                    "cvss_score": 8.0,
                    "error": None,
                },
            ],
        }

        report = matcher.build_risk_report(cve_results)

        assert report["scan_summary"]["high"] == 1
        assert len(report["components_with_vulnerabilities"]) == 1
        assert len(report["vulnerabilities_by_severity"]["high"]) == 1
        assert len(report["remediation"]) == 1

    def test_remediation_priority_order(self, matcher):
        """Test remediation is sorted by priority."""
        cve_results = {
            "total_components": 2,
            "components_with_vulns": 2,
            "critical_count": 1,
            "high_count": 1,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 0,
            "errors": [],
            "results": [
                {
                    "package": "low-priority-pkg",
                    "version": "1.0.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [{"id": "CVE-LOW"}],
                    "risk_level": RiskLevel.LOW,
                    "cvss_score": 2.0,
                    "error": None,
                },
                {
                    "package": "critical-pkg",
                    "version": "1.0.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [{"id": "CVE-CRIT"}],
                    "risk_level": RiskLevel.CRITICAL,
                    "cvss_score": 10.0,
                    "error": None,
                },
            ],
        }

        report = matcher.build_risk_report(cve_results)

        assert report["remediation"][0]["package"] == "critical-pkg"
        assert report["remediation"][0]["urgency"] == "紧急"

    def test_custom_cvss_thresholds(self, mock_osv_client):
        """Test using custom CVSS thresholds."""
        custom_thresholds = {
            RiskLevel.CRITICAL: 8.0,  # Lower threshold for critical
            RiskLevel.HIGH: 6.0,
            RiskLevel.MEDIUM: 3.0,
            RiskLevel.LOW: 0.0,
        }
        matcher = CVEMatcher(osv_client=mock_osv_client, cvss_thresholds=custom_thresholds)

        mock_osv_client.query_package.return_value = [
            {"id": "CVE-TEST", "database_specific": {"cvss": "7.5"}}
        ]
        mock_osv_client.parse_osv_response.return_value = [
            {"id": "CVE-TEST", "severity": {"score": "7.5"}}
        ]

        result = matcher.match_single("test", "1.0.0", "npm")

        # 7.5 should now be HIGH (below critical threshold of 8.0)
        assert result["risk_level"] == RiskLevel.HIGH