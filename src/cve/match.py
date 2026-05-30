"""
M2b: 版本→CVE 匹配引擎
对扫描得到的组件列表，批量查询 CVE，输出风险清单
"""

import time
from typing import Any, Optional
from dataclasses import dataclass, field

from src.cve.osv_client import OSVClient


@dataclass
class RiskLevel:
    """风险等级定义"""
    CRITICAL: str = "Critical"
    HIGH: str = "High"
    MEDIUM: str = "Medium"
    LOW: str = "Low"
    NONE: str = "None"


# 默认 CVSS 阈值
DEFAULT_CVSS_THRESHOLDS = {
    RiskLevel.CRITICAL: 9.0,
    RiskLevel.HIGH: 7.0,
    RiskLevel.MEDIUM: 4.0,
    RiskLevel.LOW: 0.0,
}


class CVEMatcher:
    """CVE 匹配引擎"""

    def __init__(
        self,
        osv_client: Optional[OSVClient] = None,
        cvss_thresholds: Optional[dict[str, float]] = None,
        max_workers: int = 4,
    ):
        """
        初始化 CVE 匹配引擎

        Args:
            osv_client: OSV API 客户端实例
            cvss_thresholds: CVSS 评分阈值字典
            max_workers: 最大并发查询数
        """
        self.osv_client = osv_client or OSVClient(timeout=10)
        self.cvss_thresholds = cvss_thresholds or DEFAULT_CVSS_THRESHOLDS.copy()
        self.max_workers = max_workers

    def match_single(
        self,
        package_name: str,
        version: str,
        ecosystem: str = "npm",
    ) -> dict[str, Any]:
        """
        单组件 CVE 查询

        Args:
            package_name: 包名
            version: 版本
            ecosystem: 生态系统 (npm/PyPI/Linux/Docker/Maven/Go/Cargo/Gem)

        Returns:
            包含 CVE 结果的字典
        """
        if not package_name or not version:
            return {
                "package": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "vulnerabilities": [],
                "risk_level": RiskLevel.NONE,
                "cvss_score": None,
                "error": "Missing package name or version",
            }

        try:
            vulns = self.osv_client.query_package(package_name, version, ecosystem)
            parsed = self.osv_client.parse_osv_response(vulns)

            # 计算风险等级
            risk_level, cvss_score = self._calculate_risk(parsed)

            return {
                "package": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "vulnerabilities": parsed,
                "vulnerability_count": len(parsed),
                "risk_level": risk_level,
                "cvss_score": cvss_score,
                "error": None,
            }

        except Exception as e:
            return {
                "package": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "vulnerabilities": [],
                "risk_level": RiskLevel.NONE,
                "cvss_score": None,
                "error": str(e),
            }

    def match_components(self, components_list: list[dict[str, Any]]) -> dict[str, Any]:
        """
        批量查询组件 CVE

        Args:
            components_list: 组件列表，每项包含 name/version/ecosystem

        Returns:
            批量查询结果字典
        """
        results = {
            "total_components": len(components_list),
            "components_with_vulns": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "no_vuln_count": 0,
            "errors": [],
            "results": [],
        }

        for comp in components_list:
            name = comp.get("name", "")
            version = comp.get("version", "")
            ecosystem = comp.get("ecosystem", "npm")

            result = self.match_single(name, version, ecosystem)
            results["results"].append(result)

            if result["error"]:
                results["errors"].append({
                    "package": name,
                    "version": version,
                    "error": result["error"],
                })
            else:
                risk = result["risk_level"]
                if risk == RiskLevel.CRITICAL:
                    results["critical_count"] += 1
                    results["components_with_vulns"] += 1
                elif risk == RiskLevel.HIGH:
                    results["high_count"] += 1
                    results["components_with_vulns"] += 1
                elif risk == RiskLevel.MEDIUM:
                    results["medium_count"] += 1
                    results["components_with_vulns"] += 1
                elif risk == RiskLevel.LOW:
                    results["low_count"] += 1
                    results["components_with_vulns"] += 1
                else:
                    results["no_vuln_count"] += 1

            # 避免过快请求
            time.sleep(0.05)

        return results

    def _calculate_risk(self, vulns: list[dict]) -> tuple[str, Optional[float]]:
        """
        根据漏洞列表计算风险等级

        Args:
            vulns: 漏洞列表

        Returns:
            (risk_level, max_cvss_score) 元组
        """
        if not vulns:
            return RiskLevel.NONE, None

        max_score: Optional[float] = None

        for vuln in vulns:
            severity = vuln.get("severity", {})

            # 处理字符串格式的 severity（如 "HIGH", "CRITICAL"）
            if isinstance(severity, str):
                severity_upper = severity.upper()
                if severity_upper == "CRITICAL":
                    max_score = 9.0
                elif severity_upper == "HIGH":
                    max_score = 7.0
                elif severity_upper == "MEDIUM":
                    max_score = 4.0
                elif severity_upper == "LOW":
                    max_score = 2.0
                continue

            # 处理 dict 格式的 CVSS
            cvss = severity.get("score", "")

            if isinstance(cvss, str):
                try:
                    score = float(cvss)
                    if max_score is None or score > max_score:
                        max_score = score
                except (ValueError, TypeError):
                    continue
            elif isinstance(cvss, dict):
                score_str = cvss.get("score", "")
                if score_str:
                    try:
                        score = float(score_str)
                        if max_score is None or score > max_score:
                            max_score = score
                    except (ValueError, TypeError):
                        continue

        if max_score is None:
            return RiskLevel.NONE, None

        # 根据阈值判断风险等级
        if max_score >= self.cvss_thresholds[RiskLevel.CRITICAL]:
            return RiskLevel.CRITICAL, max_score
        elif max_score >= self.cvss_thresholds[RiskLevel.HIGH]:
            return RiskLevel.HIGH, max_score
        elif max_score >= self.cvss_thresholds[RiskLevel.MEDIUM]:
            return RiskLevel.MEDIUM, max_score
        else:
            return RiskLevel.LOW, max_score

    def build_risk_report(self, cve_results: dict[str, Any]) -> dict[str, Any]:
        """
        构建风险清单报告

        Args:
            cve_results: match_components 的返回结果

        Returns:
            汇总后的风险报告
        """
        components_with_vulns = []
        critical_vulns = []
        high_vulns = []
        medium_vulns = []
        low_vulns = []

        for result in cve_results.get("results", []):
            if result.get("vulnerabilities"):
                entry = {
                    "package": result["package"],
                    "version": result["version"],
                    "ecosystem": result["ecosystem"],
                    "risk_level": result["risk_level"],
                    "cvss_score": result["cvss_score"],
                    "vulnerabilities": result["vulnerabilities"],
                }
                components_with_vulns.append(entry)

                for vuln in result["vulnerabilities"]:
                    vuln_entry = {
                        "cve_id": vuln.get("id", ""),
                        "summary": vuln.get("summary", ""),
                        "severity": vuln.get("severity", {}),
                        "package": result["package"],
                        "version": result["version"],
                    }

                    if result["risk_level"] == RiskLevel.CRITICAL:
                        critical_vulns.append(vuln_entry)
                    elif result["risk_level"] == RiskLevel.HIGH:
                        high_vulns.append(vuln_entry)
                    elif result["risk_level"] == RiskLevel.MEDIUM:
                        medium_vulns.append(vuln_entry)
                    elif result["risk_level"] == RiskLevel.LOW:
                        low_vulns.append(vuln_entry)

        report = {
            "scan_summary": {
                "total_components": cve_results["total_components"],
                "components_with_vulns": cve_results["components_with_vulns"],
                "critical": cve_results["critical_count"],
                "high": cve_results["high_count"],
                "medium": cve_results["medium_count"],
                "low": cve_results["low_count"],
                "no_vuln": cve_results["no_vuln_count"],
                "errors": len(cve_results["errors"]),
            },
            "components_with_vulnerabilities": components_with_vulns,
            "vulnerabilities_by_severity": {
                "critical": critical_vulns,
                "high": high_vulns,
                "medium": medium_vulns,
                "low": low_vulns,
            },
            "remediation": self._generate_remediation(
                cve_results, components_with_vulns
            ),
        }

        return report

    def _generate_remediation(
        self,
        cve_results: dict[str, Any],
        vulnerable_components: list[dict],
    ) -> list[dict[str, str]]:
        """
        生成修复建议

        Args:
            cve_results: 原始 CVE 结果
            vulnerable_components: 有漏洞的组件列表

        Returns:
            修复建议列表
        """
        remediation = []

        # 按风险等级排序
        for comp in vulnerable_components:
            risk = comp["risk_level"]
            priority = {
                RiskLevel.CRITICAL: 1,
                RiskLevel.HIGH: 2,
                RiskLevel.MEDIUM: 3,
                RiskLevel.LOW: 4,
            }.get(risk, 99)

            remediation.append({
                "priority": priority,
                "package": comp["package"],
                "current_version": comp["version"],
                "risk_level": risk,
                "cvss_score": comp.get("cvss_score"),
                "action": "升级到最新版本" if risk in (
                    RiskLevel.CRITICAL, RiskLevel.HIGH
                ) else "评估是否升级",
                "urgency": {
                    RiskLevel.CRITICAL: "紧急",
                    RiskLevel.HIGH: "高",
                    RiskLevel.MEDIUM: "中",
                    RiskLevel.LOW: "低",
                }.get(risk, "未知"),
            })

        # 按优先级排序
        remediation.sort(key=lambda x: x["priority"])

        return remediation