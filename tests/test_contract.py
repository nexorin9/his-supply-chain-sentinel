"""
合同条款生成器测试
"""
import pytest
from src.contract.generator import ContractGenerator, generate_contract_attachment


class TestContractGenerator:
    """测试合同条款生成器"""

    def test_generate_attachment_empty(self):
        """测试无漏洞时的输出"""
        generator = ContractGenerator()
        scan_results = {
            "scan_summary": {
                "total_components": 10,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            },
            "components_with_vulnerabilities": [],
        }
        result = generator.generate_attachment(scan_results)
        assert "【附件X：供应链安全要求】" in result
        assert "第一条 【CVE 响应时效要求】" in result
        assert "第二条 【软件物料清单（SBOM）提供要求】" in result

    def test_generate_attachment_with_vulns(self):
        """测试有漏洞时的输出"""
        generator = ContractGenerator()
        scan_results = {
            "scan_summary": {
                "total_components": 50,
                "critical": 2,
                "high": 5,
                "medium": 3,
                "low": 1,
            },
            "components_with_vulnerabilities": [
                {
                    "package": "vulnerable-lib",
                    "version": "1.0.0",
                    "risk_level": "Critical",
                    "vulnerabilities": [
                        {"id": "CVE-2024-0001", "summary": "Remote code execution"},
                        {"id": "CVE-2024-0002", "summary": "SQL injection"},
                    ],
                },
                {
                    "package": "old-component",
                    "version": "2.5.1",
                    "risk_level": "High",
                    "vulnerabilities": [{"id": "CVE-2024-0003", "summary": "Buffer overflow"}],
                },
            ],
        }
        result = generator.generate_attachment(scan_results)
        assert "2 个Critical级漏洞须在发现后 7 天内完成修复" in result
        assert "5 个High级漏洞须在发现后 30 天内完成修复" in result
        assert "vulnerable-lib" in result
        assert "old-component" in result

    def test_generate_attachment_custom_sla(self):
        """测试自定义 SLA"""
        generator = ContractGenerator()
        custom_sla = {"Critical": 3, "High": 14, "Medium": 30, "Low": 60}
        scan_results = {
            "scan_summary": {"critical": 1, "high": 1, "medium": 0, "low": 0},
            "components_with_vulnerabilities": [],
        }
        result = generator.generate_attachment(scan_results, custom_sla=custom_sla)
        assert "1 个Critical级漏洞须在发现后 3 天内完成修复" in result
        assert "1 个High级漏洞须在发现后 14 天内完成修复" in result

    def test_format_attachment_text(self):
        """测试格式化输出"""
        generator = ContractGenerator()
        scan_results = {
            "scan_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "components_with_vulnerabilities": [],
        }
        result = generator.format_attachment_text(scan_results)
        assert result is not None
        assert len(result) > 0

    def test_generate_from_components(self):
        """测试从组件列表生成（无 CVE）"""
        generator = ContractGenerator()
        components = [
            {"name": "lib-a", "version": "1.0.0"},
            {"name": "lib-b", "version": "2.0.0"},
        ]
        result = generator.generate_from_components(components, ecosystem="npm")
        assert "【附件X：供应链安全要求】" in result
        assert "SBOM" in result

    def test_contains_all_required_sections(self):
        """测试包含所有必要条款"""
        generator = ContractGenerator()
        scan_results = {
            "scan_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "components_with_vulnerabilities": [],
        }
        result = generator.generate_attachment(scan_results)
        required_sections = [
            "第一条 【CVE 响应时效要求】",
            "第二条 【软件物料清单（SBOM）提供要求】",
            "第三条 【交付物完整性验证】",
            "第四条 【安全漏洞披露义务】",
            "第五条 【实施工程师清场要求】",
            "第六条 【供应链安全审计权】",
            "第七条 【违约责任】",
        ]
        for section in required_sections:
            assert section in result, f"Missing section: {section}"

    def test_high_vuln_component_table(self):
        """测试高危组件清单表格"""
        generator = ContractGenerator()
        scan_results = {
            "scan_summary": {"critical": 1, "high": 0, "medium": 0, "low": 0},
            "components_with_vulnerabilities": [
                {
                    "package": "test-lib",
                    "version": "1.0.0",
                    "risk_level": "Critical",
                    "vulnerabilities": [
                        {"id": "CVE-2024-0001", "summary": "RCE"},
                        {"id": "CVE-2024-0002", "summary": "RCE"},
                        {"id": "CVE-2024-0003", "summary": "RCE"},
                    ],
                },
            ],
        }
        result = generator.generate_attachment(scan_results)
        assert "附录：高危组件清单" in result
        assert "test-lib" in result
        assert "1.0.0" in result


class TestGenerateContractAttachment:
    """测试便捷函数"""

    def test_generate_contract_attachment_function(self):
        scan_results = {
            "scan_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "components_with_vulnerabilities": [],
        }
        result = generate_contract_attachment(scan_results)
        assert "【附件X：供应链安全要求】" in result

    def test_generate_contract_with_custom_sla(self):
        scan_results = {
            "scan_summary": {"critical": 1, "high": 0, "medium": 0, "low": 0},
            "components_with_vulnerabilities": [],
        }
        custom_sla = {"Critical": 5}
        result = generate_contract_attachment(scan_results, custom_sla=custom_sla)
        assert "1 个Critical级漏洞须在发现后 5 天内完成修复" in result


if __name__ == "__main__":
    pytest.main([__file__, "-v"])