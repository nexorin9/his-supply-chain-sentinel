"""
M5a: 合同条款生成器
根据 CVE 扫描结果自动生成「供应链安全要求」合同附件草稿
"""
from typing import Dict, Any, List, Optional
from datetime import datetime


class ContractGenerator:
    """合同条款生成器，生成供应链安全要求附件"""

    def __init__(self, app_name: str = "HIS Supply Chain Sentinel"):
        self.app_name = app_name
        self._default_sla_days = {
            "Critical": 7,   # 严重高危：7天内修复
            "High": 30,      # 高危：30天内修复
            "Medium": 90,    # 中危：90天内评估
            "Low": 180,      # 低危：180天内评估
        }

    def generate_attachment(
        self,
        scan_results: Dict[str, Any],
        custom_sla: Optional[Dict[str, int]] = None,
    ) -> str:
        """
        基于扫描结果生成合同条款附件文本

        Args:
            scan_results: CVE 扫描结果（来自 CVEMatcher.build_risk_report）
            custom_sla: 自定义 SLA 天数配置

        Returns:
            合同条款文本
        """
        sla = custom_sla or self._default_sla_days
        summary = scan_results.get("scan_summary", {})
        vulnerable_components = scan_results.get("components_with_vulnerabilities", [])

        # 生成条款内容
        lines = []
        lines.append("【附件X：供应链安全要求】")
        lines.append("")
        lines.append("鉴于甲方（采购方）对信息系统安全性的要求，")
        lines.append("以及乙方（供应商）所提供的软件产品中涉及第三方开源组件，")
        lines.append("为保障甲方信息系统供应链安全，双方经协商一致，就供应链安全要求达成如下协议：")
        lines.append("")

        # 第一条：CVE 响应 SLA
        lines.append("第一条 【CVE 响应时效要求】")
        lines.append("")
        for level, days in [("Critical", "严重高危"), ("High", "高危"), ("Medium", "中危"), ("Low", "低危")]:
            count = summary.get(level.lower(), 0)
            if count > 0:
                lines.append(f"{count} 个{level}级漏洞须在发现后 {sla.get(level, 30)} 天内完成修复或提供有效缓解方案。")
        lines.append("")

        # 第二条：SBOM 提供要求
        lines.append("第二条 【软件物料清单（SBOM）提供要求】")
        lines.append("")
        lines.append("乙方应在交付前提供完整第三方组件清单（SBOM），包含：")
        lines.append("（一）所有第三方库及开源组件的名称、版本号、许可证类型；")
        lines.append("（二）组件的直接来源地址（如 npm、PyPI、Maven 等）；")
        lines.append("（三）组件的依赖传递关系图；")
        lines.append("（四）乙方自行开发或二次封装的组件说明。")
        lines.append("SBOM 格式应符合 CycloneDX 或 SPDX 标准。")
        lines.append("")

        # 第三条：交付物完整性验证
        lines.append("第三条 【交付物完整性验证】")
        lines.append("")
        lines.append("乙方提供的所有软件交付物（含安装包、升级包、补丁包）须附有：")
        lines.append("（一）SHA256 校验和清单；")
        lines.append("（二）数字签名或证书链证明；")
        lines.append("（三）组件来源溯源说明。")
        lines.append("甲方有权对交付物进行哈希校验，如校验不符，乙方须在 3 个工作日内重新提供。")
        lines.append("")

        # 第四条：漏洞披露义务
        lines.append("第四条 【安全漏洞披露义务】")
        lines.append("")
        lines.append("乙方获知其产品中使用的第三方组件存在安全漏洞后，须在 24 小时内通知甲方，")
        lines.append("并在以下时限内提供修复方案：")
        lines.append(f"（一）Critical 级漏洞：{sla.get('Critical', 7)} 天内；")
        lines.append(f"（二）High 级漏洞：{sla.get('High', 30)} 天内；")
        lines.append(f"（三）Medium/Low 级漏洞：{sla.get('Medium', 90)} 天内。")
        lines.append("如乙方在规定时限内无法完成修复，须提供替代方案或缓解措施，并经甲方书面同意。")
        lines.append("")

        # 第五条：实施工程师清场要求
        lines.append("第五条 【实施工程师清场要求】")
        lines.append("")
        lines.append("乙方实施工程师在甲方场所进行部署、调试、升级等作业时须：")
        lines.append("（一）遵守甲方信息安全管理制度；")
        lines.append("（二）不私自在甲方系统中安装未报备的软件工具；")
        lines.append("（三）作业完成后不留存任何临时文件、测试数据或调试脚本；")
        lines.append("（四）如需远程维护，须通过甲方审批的专用安全通道进行，并记录日志。")
        lines.append("")

        # 第六条：持续审计权
        lines.append("第六条 【供应链安全审计权】")
        lines.append("")
        lines.append("甲方有权在合同期内对乙方产品进行不定期供应链安全抽查，")
        lines.append("包括但不限于：验证 SBOM 准确性、复查 CVE 修复情况、审计组件来源。")
        lines.append("乙方须配合提供必要的技术支持和文件资料。")
        lines.append("")

        # 第七条：违约责任
        lines.append("第七条 【违约责任】")
        lines.append("")
        lines.append("如乙方违反本附件任一条款，甲方有权：")
        lines.append("（一）要求乙方在指定期限内整改；")
        lines.append("（二）暂停支付合同款项直至整改完成；")
        lines.append("（三）单方面解除合同且不承担违约责任。")
        lines.append("")

        # 附录：高危组件清单
        if vulnerable_components:
            lines.append("附录：高危组件清单（依据本次扫描结果）")
            lines.append("")
            lines.append("| 组件名称 | 版本 | 风险等级 | CVE 数量 |")
            lines.append("|----------|------|----------|----------|")
            for comp in vulnerable_components[:20]:  # 最多显示20条
                cve_count = len(comp.get("vulnerabilities", []))
                lines.append(
                    f"| {comp.get('package', 'N/A')} | {comp.get('version', 'N/A')} "
                    f"| {comp.get('risk_level', 'N/A')} | {cve_count} |"
                )
            if len(vulnerable_components) > 20:
                lines.append(f"| ...（共 {len(vulnerable_components)} 个高危组件，以上仅显示前20条）|")
            lines.append("")
            lines.append("【注：本清单基于 {scan_time} 的扫描结果，实际高危组件以合同签订时最新扫描为准】".format(
                scan_time=datetime.now().strftime("%Y-%m-%d")
            ))

        return "\n".join(lines)

    def format_attachment_text(
        self,
        scan_results: Dict[str, Any],
        clause_prefix: str = "第",
    ) -> str:
        """
        输出格式化文本版合同附件

        Args:
            scan_results: CVE 扫描结果
            clause_prefix: 条款编号前缀

        Returns:
            格式化文本
        """
        return self.generate_attachment(scan_results)

    def generate_from_components(
        self,
        components: List[Dict[str, Any]],
        ecosystem: str = "unknown",
    ) -> str:
        """
        从组件列表生成合同条款（不经过 CVE 查询时使用）

        Args:
            components: 组件列表
            ecosystem: 组件生态类型

        Returns:
            合同条款文本
        """
        # 构造一个最小化扫描结果结构
        scan_results = {
            "scan_summary": {
                "total_components": len(components),
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            },
            "components_with_vulnerabilities": [],
        }
        return self.generate_attachment(scan_results)


def generate_contract_attachment(
    scan_results: Dict[str, Any],
    custom_sla: Optional[Dict[str, int]] = None,
) -> str:
    """
    便捷函数：从扫描结果生成合同附件

    Args:
        scan_results: CVE 扫描结果
        custom_sla: 自定义 SLA 配置

    Returns:
        合同条款文本
    """
    generator = ContractGenerator()
    return generator.generate_attachment(scan_results, custom_sla)