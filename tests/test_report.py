"""
测试 JSON 报告生成器
"""

import json
import tempfile
import os
from pathlib import Path

import pytest

from src.report.json_out import JSONReportGenerator
from src.report.html_out import HTMLReportGenerator


class TestJSONReportGenerator:
    """JSONReportGenerator 测试类"""

    @pytest.fixture
    def generator(self):
        """创建报告生成器实例"""
        return JSONReportGenerator(include_metadata=True)

    @pytest.fixture
    def sample_scan_results(self):
        """样例扫描结果"""
        return {
            "target_path": "/path/to/his_install",
            "scan_time": 1704067200.0,
            "components": [
                {
                    "name": "react",
                    "version": "18.2.0",
                    "ecosystem": "npm",
                    "file_path": "/path/to/node_modules/react/package.json",
                    "vendor": "Meta Platforms",
                },
                {
                    "name": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "file_path": "/path/to/node_modules/lodash/package.json",
                    "vendor": "",
                },
                {
                    "name": "axios",
                    "version": "1.6.0",
                    "ecosystem": "npm",
                    "file_path": "/path/to/node_modules/axios/package.json",
                    "vendor": "",
                },
            ],
        }

    @pytest.fixture
    def sample_cve_results(self):
        """样例 CVE 结果"""
        return {
            "total_components": 3,
            "components_with_vulns": 2,
            "critical_count": 1,
            "high_count": 1,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 1,
            "errors": [],
            "results": [
                {
                    "package": "react",
                    "version": "18.2.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2024-0001",
                            "summary": "Remote code execution vulnerability",
                            "severity": {"score": "9.1"},
                            "aliases": ["GHSA-xxxx-yyyy-zzzz"],
                        },
                    ],
                    "vulnerability_count": 1,
                    "risk_level": "Critical",
                    "cvss_score": 9.1,
                    "error": None,
                },
                {
                    "package": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2023-0002",
                            "summary": "Prototype pollution",
                            "severity": {"score": "7.5"},
                            "aliases": [],
                        },
                    ],
                    "vulnerability_count": 1,
                    "risk_level": "High",
                    "cvss_score": 7.5,
                    "error": None,
                },
                {
                    "package": "axios",
                    "version": "1.6.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "None",
                    "cvss_score": None,
                    "error": None,
                },
            ],
        }

    def test_generate_report_with_metadata(self, generator, sample_scan_results, sample_cve_results):
        """测试生成报告（包含元数据）"""
        report = generator.generate_report(sample_scan_results, sample_cve_results)

        assert "metadata" in report
        assert report["metadata"]["generator"] == "HIS Supply Chain Sentinel"
        assert "generated_at" in report["metadata"]
        assert report["report_type"] == "his_supply_chain_scan"
        assert report["version"] == "0.1.0"

    def test_generate_report_without_metadata(self, sample_scan_results, sample_cve_results):
        """测试生成报告（不包含元数据）"""
        generator = JSONReportGenerator(include_metadata=False)
        report = generator.generate_report(sample_scan_results, sample_cve_results)

        assert "metadata" not in report

    def test_scan_summary(self, generator, sample_scan_results, sample_cve_results):
        """测试扫描摘要"""
        report = generator.generate_report(sample_scan_results, sample_cve_results)
        summary = report["scan_summary"]

        assert summary["target_path"] == "/path/to/his_install"
        assert summary["total_components"] == 3
        assert summary["components_with_vulnerabilities"] == 2
        assert summary["risk_level"] == "Critical"
        assert summary["vulnerability_summary"]["critical"] == 1
        assert summary["vulnerability_summary"]["high"] == 1

    def test_component_list(self, generator, sample_scan_results, sample_cve_results):
        """测试组件列表"""
        report = generator.generate_report(sample_scan_results, sample_cve_results)
        components = report["component_list"]

        assert len(components) == 2  # 只包含有漏洞的组件

        # 按风险等级排序：Critical > High
        assert components[0]["package"] == "react"
        assert components[0]["risk_level"] == "Critical"
        assert components[1]["package"] == "lodash"
        assert components[1]["risk_level"] == "High"

    def test_component_details(self, generator, sample_scan_results, sample_cve_results):
        """测试组件详情"""
        report = generator.generate_report(sample_scan_results, sample_cve_results)
        components = report["component_list"]

        # 检查 react 详情
        react = next(c for c in components if c["package"] == "react")
        assert react["version"] == "18.2.0"
        assert react["ecosystem"] == "npm"
        assert react["cvss_score"] == 9.1
        assert len(react["vulnerabilities"]) == 1
        assert react["vulnerabilities"][0]["id"] == "CVE-2024-0001"

    def test_remediation(self, generator, sample_scan_results, sample_cve_results):
        """测试修复建议"""
        report = generator.generate_report(sample_scan_results, sample_cve_results)
        remediation = report["remediation"]

        assert len(remediation) == 2
        # 按优先级排序
        assert remediation[0]["package"] == "react"  # Critical 优先级更高
        assert remediation[1]["package"] == "lodash"

    def test_to_json_string(self, generator, sample_scan_results, sample_cve_results):
        """测试生成 JSON 字符串"""
        json_str = generator.to_json_string(sample_scan_results, sample_cve_results)

        assert isinstance(json_str, str)
        parsed = json.loads(json_str)
        assert parsed["report_type"] == "his_supply_chain_scan"

    def test_save_report(self, generator, sample_scan_results, sample_cve_results):
        """测试保存报告到文件"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            output_path = f.name

        try:
            success = generator.save_report(
                sample_scan_results,
                sample_cve_results,
                output_path,
            )
            assert success is True
            assert os.path.exists(output_path)

            with open(output_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            assert saved["report_type"] == "his_supply_chain_scan"
        finally:
            if os.path.exists(output_path):
                os.unlink(output_path)

    def test_no_vuln_results(self, generator):
        """测试无漏洞时的报告"""
        scan_results = {
            "target_path": "/path/to/clean_install",
            "scan_time": 1704067200.0,
            "components": [
                {"name": "safe-lib", "version": "1.0.0", "ecosystem": "npm"},
            ],
        }
        cve_results = {
            "total_components": 1,
            "components_with_vulns": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 1,
            "errors": [],
            "results": [
                {
                    "package": "safe-lib",
                    "version": "1.0.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [],
                    "risk_level": "None",
                    "error": None,
                },
            ],
        }

        report = generator.generate_report(scan_results, cve_results)
        assert report["scan_summary"]["risk_level"] == "None"
        assert len(report["component_list"]) == 0

    def test_cve_results_not_risk_report_format(self, generator):
        """测试 cve_results 为简单格式（非完整 risk_report）"""
        scan_results = {
            "target_path": "/test",
            "scan_time": 1704067200.0,
            "components": [
                {"name": "test", "version": "1.0", "ecosystem": "npm"},
            ],
        }

        # 传入 match_components 的原始结果
        simple_cve = {
            "total_components": 1,
            "components_with_vulns": 1,
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 0,
            "errors": [],
            "results": [
                {
                    "package": "test",
                    "version": "1.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [
                        {"id": "CVE-2024-9999", "summary": "Test vuln", "severity": "High"},
                    ],
                    "risk_level": "High",
                    "cvss_score": 7.5,
                },
            ],
        }

        report = generator.generate_report(scan_results, simple_cve)
        assert report["scan_summary"]["total_components"] == 1
        assert len(report["component_list"]) == 1


class TestHTMLReportGenerator:
    """HTMLReportGenerator 测试类"""

    @pytest.fixture
    def generator(self):
        """创建 HTML 报告生成器实例"""
        return HTMLReportGenerator()

    @pytest.fixture
    def sample_scan_results(self):
        """样例扫描结果"""
        return {
            "target_path": "/path/to/his_install",
            "scan_time": 1704067200.0,
            "components": [
                {
                    "name": "react",
                    "version": "18.2.0",
                    "ecosystem": "npm",
                    "file_path": "/path/to/node_modules/react/package.json",
                    "vendor": "Meta Platforms",
                },
                {
                    "name": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "file_path": "/path/to/node_modules/lodash/package.json",
                    "vendor": "",
                },
            ],
        }

    @pytest.fixture
    def sample_cve_results(self):
        """样例 CVE 结果"""
        return {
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
                    "package": "react",
                    "version": "18.2.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2024-0001",
                            "summary": "Remote code execution vulnerability",
                            "severity": {"score": "9.1"},
                            "aliases": ["GHSA-xxxx-yyyy-zzzz"],
                        },
                    ],
                    "vulnerability_count": 1,
                    "risk_level": "Critical",
                    "cvss_score": 9.1,
                    "error": None,
                },
                {
                    "package": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2023-0002",
                            "summary": "Prototype pollution",
                            "severity": {"score": "7.5"},
                            "aliases": [],
                        },
                    ],
                    "vulnerability_count": 1,
                    "risk_level": "High",
                    "cvss_score": 7.5,
                    "error": None,
                },
            ],
        }

    def test_render_html(self, generator, sample_scan_results, sample_cve_results):
        """测试 HTML 渲染"""
        html = generator.render(sample_scan_results, sample_cve_results)

        assert isinstance(html, str)
        assert "HIS 供应链安全扫描报告" in html
        assert "react" in html
        assert "CVE-2024-0001" in html

    def test_render_contains_risk_summary(self, generator, sample_scan_results, sample_cve_results):
        """测试 HTML 包含风险摘要"""
        html = generator.render(sample_scan_results, sample_cve_results)

        assert "Critical" in html
        assert "High" in html
        assert "2" in html  # 漏洞数

    def test_render_contains_remediation(self, generator, sample_scan_results, sample_cve_results):
        """测试 HTML 包含修复建议"""
        html = generator.render(sample_scan_results, sample_cve_results)

        assert "修复建议" in html
        assert "react" in html
        assert "升级到最新版本" in html

    def test_render_no_vulns(self, generator):
        """测试无漏洞时 HTML 渲染"""
        scan_results = {
            "target_path": "/path/to/clean",
            "scan_time": 1704067200.0,
            "components": [
                {"name": "safe-lib", "version": "1.0.0", "ecosystem": "npm"},
            ],
        }
        cve_results = {
            "total_components": 1,
            "components_with_vulns": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 1,
            "errors": [],
            "results": [
                {
                    "package": "safe-lib",
                    "version": "1.0.0",
                    "ecosystem": "npm",
                    "vulnerabilities": [],
                    "risk_level": "None",
                    "cvss_score": None,
                    "error": None,
                },
            ],
        }

        html = generator.render(scan_results, cve_results)
        assert "未发现漏洞组件" in html or "安全" in html

    def test_save_html_report(self, generator, sample_scan_results, sample_cve_results):
        """测试保存 HTML 报告"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".html", delete=False) as f:
            output_path = f.name

        try:
            success = generator.save_report(
                sample_scan_results,
                sample_cve_results,
                output_path,
            )
            assert success is True
            assert os.path.exists(output_path)

            with open(output_path, "r", encoding="utf-8") as f:
                content = f.read()
            assert "HIS 供应链安全扫描报告" in content
        finally:
            if os.path.exists(output_path):
                os.unlink(output_path)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])