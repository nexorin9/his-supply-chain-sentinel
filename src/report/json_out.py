"""
M3a: JSON 报告生成器
将 CVE 扫描结果生成为结构化 JSON 报告
"""

import json
import time
from typing import Any, Dict, List, Optional
from datetime import datetime


class JSONReportGenerator:
    """生成结构化 JSON 格式的扫描报告"""

    def __init__(self, include_metadata: bool = True):
        """
        初始化报告生成器

        Args:
            include_metadata: 是否包含报告元数据（生成时间、版本等）
        """
        self.include_metadata = include_metadata

    def generate_report(
        self,
        scan_results: Dict[str, Any],
        cve_results: Dict[str, Any],
        scan_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        生成完整的 JSON 报告

        Args:
            scan_results: 扫描结果（包含扫描的文件列表和组件信息）
            cve_results: CVE 查询结果（来自 CVEMatcher）
            scan_id: 可选的扫描记录 ID

        Returns:
            结构化报告字典
        """
        # 从 cve_results 提取风险报告
        risk_report = cve_results if "scan_summary" in cve_results else self._build_from_cve(cve_results)

        report = {
            "report_type": "his_supply_chain_scan",
            "version": "0.1.0",
        }

        # 添加报告元数据
        if self.include_metadata:
            report["metadata"] = self._generate_metadata(scan_id)

        # 扫描摘要
        report["scan_summary"] = self._generate_scan_summary(scan_results, risk_report)

        # 组件列表（含 CVE 详情的组件）
        report["component_list"] = self._generate_component_list(scan_results, risk_report)

        # 修复建议
        report["remediation"] = self._generate_remediation(risk_report)

        # 错误列表（如有）
        if risk_report.get("errors"):
            report["errors"] = risk_report["errors"]

        return report

    def _build_from_cve(self, cve_results: Dict[str, Any]) -> Dict[str, Any]:
        """如果 cve_results 不是完整报告格式，则构建完整报告"""
        if "scan_summary" in cve_results:
            return cve_results

        # 从 match_components 结果构建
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
                "components_with_vulns": cve_results.get("components_with_vulns", 0),
                "critical": cve_results.get("critical_count", 0),
                "high": cve_results.get("high_count", 0),
                "medium": cve_results.get("medium_count", 0),
                "low": cve_results.get("low_count", 0),
                "no_vuln": cve_results.get("no_vuln_count", 0),
                "errors": len(cve_results.get("errors", [])),
            },
            "components_with_vulnerabilities": components_with_vulns,
            "vulnerabilities_by_severity": by_severity,
            "remediation": remediation,
        }

    def _generate_metadata(self, scan_id: Optional[int] = None) -> Dict[str, Any]:
        """生成报告元数据"""
        metadata = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "generator": "HIS Supply Chain Sentinel",
            "report_version": "0.1.0",
        }
        if scan_id is not None:
            metadata["scan_id"] = scan_id
        return metadata

    def _generate_scan_summary(
        self,
        scan_results: Dict[str, Any],
        risk_report: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        生成扫描摘要

        Args:
            scan_results: 扫描结果
            risk_report: 风险报告

        Returns:
            扫描摘要字典
        """
        summary = risk_report.get("scan_summary", {})
        target_path = scan_results.get("target_path", "unknown")
        scan_time = scan_results.get("scan_time", time.time())

        return {
            "target_path": target_path,
            "scan_time": datetime.fromtimestamp(scan_time).isoformat(timespec="seconds") if isinstance(scan_time, (int, float)) else scan_time,
            "total_components": summary.get("total_components", 0),
            "components_with_vulnerabilities": summary.get("components_with_vulns", 0),
            "vulnerability_summary": {
                "critical": summary.get("critical", 0),
                "high": summary.get("high", 0),
                "medium": summary.get("medium", 0),
                "low": summary.get("low", 0),
                "no_vuln": summary.get("no_vuln", 0),
            },
            "risk_level": self._calculate_overall_risk(summary),
        }

    def _calculate_overall_risk(self, summary: Dict[str, Any]) -> str:
        """计算总体风险等级"""
        if summary.get("critical", 0) > 0:
            return "Critical"
        elif summary.get("high", 0) > 0:
            return "High"
        elif summary.get("medium", 0) > 0:
            return "Medium"
        elif summary.get("low", 0) > 0:
            return "Low"
        return "None"

    def _generate_component_list(
        self,
        scan_results: Dict[str, Any],
        risk_report: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """
        生成包含 CVE 详情的组件列表

        Args:
            scan_results: 扫描结果
            risk_report: 风险报告

        Returns:
            组件列表
        """
        # 获取所有有漏洞的组件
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

    def _generate_remediation(self, risk_report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        生成修复建议列表

        Args:
            risk_report: 风险报告

        Returns:
            修复建议列表
        """
        return risk_report.get("remediation", [])

    def to_json_string(
        self,
        scan_results: Dict[str, Any],
        cve_results: Dict[str, Any],
        scan_id: Optional[int] = None,
        indent: int = 2,
    ) -> str:
        """
        生成 JSON 字符串

        Args:
            scan_results: 扫描结果
            cve_results: CVE 查询结果
            scan_id: 可选的扫描记录 ID
            indent: JSON 缩进（默认 2）

        Returns:
            JSON 格式字符串
        """
        report = self.generate_report(scan_results, cve_results, scan_id)
        return json.dumps(report, indent=indent, ensure_ascii=False)

    def save_report(
        self,
        scan_results: Dict[str, Any],
        cve_results: Dict[str, Any],
        output_path: str,
        scan_id: Optional[int] = None,
    ) -> bool:
        """
        保存报告到文件

        Args:
            scan_results: 扫描结果
            cve_results: CVE 查询结果
            output_path: 输出文件路径
            scan_id: 可选的扫描记录 ID

        Returns:
            是否保存成功
        """
        try:
            report = self.generate_report(scan_results, cve_results, scan_id)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            return True
        except Exception:
            return False


def main():
    """命令行入口"""
    import argparse

    parser = argparse.ArgumentParser(
        description="HIS 供应链扫描 - JSON 报告生成",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--scan-results", type=str, required=True, help="扫描结果 JSON 文件路径")
    parser.add_argument("--cve-results", type=str, required=True, help="CVE 结果 JSON 文件路径")
    parser.add_argument("--output", type=str, default="report.json", help="输出文件路径")
    parser.add_argument("--no-metadata", action="store_true", help="不包含元数据")

    args = parser.parse_args()

    try:
        with open(args.scan_results, "r", encoding="utf-8") as f:
            scan_results = json.load(f)

        with open(args.cve_results, "r", encoding="utf-8") as f:
            cve_results = json.load(f)

        generator = JSONReportGenerator(include_metadata=not args.no_metadata)
        report = generator.generate_report(scan_results, cve_results)

        if args.output == "report.json":
            # 直接输出到 stdout
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"报告已保存到: {args.output}")

    except Exception as e:
        print(f"错误: {e}")
        return 1

    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())