"""
M3b: HTML 报告生成器
使用 Jinja2 模板生成可读 HTML 报告，供信息科给领导展示
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


class HTMLReportGenerator:
    """使用 Jinja2 模板生成 HTML 格式的扫描报告"""

    def __init__(self, template_path: Optional[str] = None):
        """
        初始化 HTML 报告生成器

        Args:
            template_path: 模板文件路径，默认使用 templates/report.html
        """
        if template_path is None:
            # 默认模板路径：相对于 src/report/ 的 templates/report.html
            template_dir = Path(__file__).parent.parent.parent / "templates"
            template_path = template_dir / "report.html"

        self.template_path = Path(template_path)
        self._template_content: Optional[str] = None

    def _load_template(self) -> str:
        """加载模板内容"""
        if self._template_content is None:
            with open(self.template_path, "r", encoding="utf-8") as f:
                self._template_content = f.read()
        return self._template_content

    def _build_context(
        self,
        scan_results: Dict[str, Any],
        cve_results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        构建传递给模板的上下文数据

        Args:
            scan_results: 扫描结果
            cve_results: CVE 结果

        Returns:
            模板上下文字典
        """
        # 从 cve_results 提取风险报告
        risk_report = cve_results if "scan_summary" in cve_results else self._build_from_cve(cve_results)

        # 生成扫描摘要
        scan_summary = risk_report.get("scan_summary", {})
        target_path = scan_results.get("target_path", "unknown")
        scan_time = scan_results.get("scan_time", datetime.now().timestamp())

        # 计算总体风险
        critical = scan_summary.get("critical", 0)
        high = scan_summary.get("high", 0)
        medium = scan_summary.get("medium", 0)
        low = scan_summary.get("low", 0)

        if critical > 0:
            overall_risk = "Critical"
        elif high > 0:
            overall_risk = "High"
        elif medium > 0:
            overall_risk = "Medium"
        elif low > 0:
            overall_risk = "Low"
        else:
            overall_risk = "None"

        # 构建组件列表
        component_list = self._build_component_list(scan_results, risk_report)

        # 构建修复建议
        remediation = self._build_remediation(risk_report)

        return {
            "generation_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "target_path": target_path,
            "report_version": "0.1.0",
            "scan_summary": {
                "total_components": scan_summary.get("total_components", 0),
                "vulnerability_summary": {
                    "critical": critical,
                    "high": high,
                    "medium": medium,
                    "low": low,
                },
                "components_with_vulnerabilities": risk_report.get("components_with_vulns", 0),
            },
            "overall_risk": overall_risk,
            "component_list": component_list,
            "remediation": remediation,
        }

    def _build_from_cve(self, cve_results: Dict[str, Any]) -> Dict[str, Any]:
        """如果 cve_results 不是完整报告格式，则构建完整报告"""
        if "scan_summary" in cve_results:
            return cve_results

        results = cve_results.get("results", [])

        # 构建 components_with_vulnerabilities
        components_with_vulns = []
        for r in results:
            if r.get("vulnerabilities"):
                components_with_vulns.append({
                    "package": r.get("package", ""),
                    "version": r.get("version", ""),
                    "ecosystem": r.get("ecosystem", ""),
                    "risk_level": r.get("risk_level", "None"),
                    "cvss_score": r.get("cvss_score"),
                    "vulnerabilities": r.get("vulnerabilities", []),
                })

        # 构建 vulnerabilities_by_severity
        by_severity = {"critical": [], "high": [], "medium": [], "low": []}
        for comp in components_with_vulns:
            risk = comp["risk_level"]
            for vuln in comp["vulnerabilities"]:
                entry = {
                    "cve_id": vuln.get("id", ""),
                    "summary": vuln.get("summary", ""),
                    "severity": vuln.get("severity", {}),
                    "package": comp["package"],
                    "version": comp["version"],
                }
                if risk == "Critical":
                    by_severity["critical"].append(entry)
                elif risk == "High":
                    by_severity["high"].append(entry)
                elif risk == "Medium":
                    by_severity["medium"].append(entry)
                elif risk == "Low":
                    by_severity["low"].append(entry)

        # 构建 remediation
        remediation = []
        for comp in components_with_vulns:
            risk = comp["risk_level"]
            priority = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}.get(risk, 99)
            remediation.append({
                "priority": priority,
                "package": comp["package"],
                "current_version": comp["version"],
                "risk_level": risk,
                "cvss_score": comp.get("cvss_score"),
                "action": "升级到最新版本" if risk in ("Critical", "High") else "评估是否升级",
                "urgency": {"Critical": "紧急", "High": "高", "Medium": "中", "Low": "低"}.get(risk, "未知"),
            })
        remediation.sort(key=lambda x: x["priority"])

        return {
            "scan_summary": {
                "total_components": cve_results.get("total_components", 0),
                "components_with_vulns": len(components_with_vulns),
                "critical": len(by_severity["critical"]),
                "high": len(by_severity["high"]),
                "medium": len(by_severity["medium"]),
                "low": len(by_severity["low"]),
                "no_vuln": cve_results.get("no_vuln_count", 0),
                "errors": len(cve_results.get("errors", [])),
            },
            "components_with_vulnerabilities": components_with_vulns,
            "vulnerabilities_by_severity": by_severity,
            "remediation": remediation,
        }

    def _build_component_list(
        self,
        scan_results: Dict[str, Any],
        risk_report: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """构建组件列表"""
        vulnerable = risk_report.get("components_with_vulnerabilities", [])

        # 构建组件索引
        comp_index = {}
        for comp in vulnerable:
            key = f"{comp.get('package', '')}@{comp.get('version', '')}"
            comp_index[key] = comp

        # 合并扫描结果中的组件信息
        all_components = scan_results.get("components", [])
        result = []

        for comp in all_components:
            key = f"{comp.get('name', '')}@{comp.get('version', '')}"
            if key in comp_index:
                vuln_info = comp_index[key]
                entry = {
                    "package": comp.get("name", ""),
                    "version": comp.get("version", ""),
                    "ecosystem": comp.get("ecosystem", "unknown"),
                    "file_path": comp.get("file_path", ""),
                    "vendor": comp.get("vendor", ""),
                    "risk_level": vuln_info.get("risk_level", "Unknown"),
                    "cvss_score": vuln_info.get("cvss_score"),
                    "vulnerability_count": len(vuln_info.get("vulnerabilities", [])),
                    "vulnerabilities": self._format_vulnerabilities(vuln_info.get("vulnerabilities", [])),
                }
                result.append(entry)

        # 按风险等级排序
        risk_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4}
        result.sort(key=lambda x: risk_order.get(x["risk_level"], 99))

        return result

    def _format_vulnerabilities(self, vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """格式化漏洞列表"""
        formatted = []
        for vuln in vulns:
            entry = {
                "id": vuln.get("id", ""),
                "summary": vuln.get("summary", ""),
                "severity": self._extract_severity(vuln.get("severity")),
                "aliases": vuln.get("aliases", []),
            }

            # 提取 CVSS 评分
            severity = vuln.get("severity", {})
            if isinstance(severity, dict):
                score = severity.get("score", "")
                if score:
                    entry["cvss_score"] = score
            elif isinstance(severity, str):
                entry["severity"] = severity

            formatted.append(entry)

        return formatted

    def _extract_severity(self, severity: Any) -> str:
        """提取严重等级字符串"""
        if isinstance(severity, str):
            return severity
        if isinstance(severity, dict):
            return severity.get("score", "Unknown")
        return "Unknown"

    def _build_remediation(self, risk_report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """构建修复建议列表"""
        return risk_report.get("remediation", [])

    def render(
        self,
        scan_results: Dict[str, Any],
        cve_results: Dict[str, Any],
    ) -> str:
        """
        渲染 HTML 报告

        Args:
            scan_results: 扫描结果
            cve_results: CVE 查询结果

        Returns:
            HTML 字符串
        """
        from jinja2 import Template

        template_content = self._load_template()
        template = Template(template_content)
        context = self._build_context(scan_results, cve_results)

        return template.render(**context)

    def save_report(
        self,
        scan_results: Dict[str, Any],
        cve_results: Dict[str, Any],
        output_path: str,
    ) -> bool:
        """
        保存 HTML 报告到文件

        Args:
            scan_results: 扫描结果
            cve_results: CVE 查询结果
            output_path: 输出文件路径

        Returns:
            是否保存成功
        """
        try:
            html_content = self.render(scan_results, cve_results)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            return True
        except Exception as e:
            print(f"保存 HTML 报告失败: {e}")
            return False


def main():
    """命令行入口"""
    import argparse

    parser = argparse.ArgumentParser(
        description="HIS 供应链扫描 - HTML 报告生成",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--scan-results", type=str, required=True, help="扫描结果 JSON 文件路径")
    parser.add_argument("--cve-results", type=str, required=True, help="CVE 结果 JSON 文件路径")
    parser.add_argument("--output", type=str, default="report.html", help="输出文件路径")

    args = parser.parse_args()

    try:
        with open(args.scan_results, "r", encoding="utf-8") as f:
            scan_results = json.load(f)

        with open(args.cve_results, "r", encoding="utf-8") as f:
            cve_results = json.load(f)

        generator = HTMLReportGenerator()
        html_content = generator.render(scan_results, cve_results)

        with open(args.output, "w", encoding="utf-8") as f:
            f.write(html_content)
        print(f"HTML 报告已保存到: {args.output}")

    except Exception as e:
        print(f"错误: {e}")
        return 1

    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())