"""
SBOM 辅助生成器 - CycloneDX JSON 格式
基于扫描结果生成软件物料清单（SBOM）草稿，帮助信息科向 HIS 厂商索取正式 SBOM。
"""
import json
import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional


class SBOMComponent:
    """SBOM 组件"""
    def __init__(
        self,
        name: str,
        version: str,
        license_: Optional[str] = None,
        component_type: str = "library",
        purl: Optional[str] = None,
        supplier: Optional[str] = None,
        description: Optional[str] = None,
    ):
        self.name = name
        self.version = version
        self.license_ = license_
        self.component_type = component_type
        self.purl = purl
        self.supplier = supplier
        self.description = description

    def to_dict(self) -> Dict[str, Any]:
        comp = {
            "type": self.component_type,
            "name": self.name,
            "version": self.version,
        }
        if self.license_:
            comp["license"] = self.license_
        if self.purl:
            comp["purl"] = self.purl
        if self.supplier:
            comp["supplier"] = self.supplier
        if self.description:
            comp["description"] = self.description
        return comp


class SBOMGenerator:
    """SBOM 生成器，输出 CycloneDX JSON 格式"""

    def __init__(self, app_name: str = "HIS Supply Chain Sentinel"):
        self.app_name = app_name
        self.spec_version = "1.4"
        self.format_version = "cyclonedx+json"

    def _create_metadata(self) -> Dict[str, Any]:
        """创建 SBOM 元数据"""
        return {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "tools": [
                {
                    "vendor": "ChaosForge",
                    "name": self.app_name,
                    "version": "0.1.0",
                }
            ],
        }

    def _create_component(self, component: SBOMComponent) -> Dict[str, Any]:
        """将 SBOMComponent 转换为 CycloneDX 组件格式"""
        return component.to_dict()

    def generate_sbom(
        self,
        components_list: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        基于组件列表生成 CycloneDX 格式 SBOM

        Args:
            components_list: 组件列表，每项包含 name/version/license/purl 等字段

        Returns:
            CycloneDX JSON SBOM 结构
        """
        components = []
        for comp_data in components_list:
            comp = SBOMComponent(
                name=comp_data.get("name", "unknown"),
                version=comp_data.get("version", "unknown"),
                license_=comp_data.get("license"),
                component_type=comp_data.get("type", "library"),
                purl=comp_data.get("purl"),
                supplier=comp_data.get("supplier"),
                description=comp_data.get("description"),
            )
            components.append(self._create_component(comp))

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": self.spec_version,
            "version": 1,
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "metadata": self._create_metadata(),
            "components": components,
        }
        return sbom

    def generate_sbom_from_scan_result(
        self,
        scan_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        从扫描结果直接生成 SBOM（从 component_list 字段提取组件）

        Args:
            scan_result: 扫描结果 JSON，包含 component_list 字段

        Returns:
            CycloneDX JSON SBOM 结构
        """
        components_list = scan_result.get("component_list", [])
        if not components_list:
            components_list = scan_result.get("components", [])
        return self.generate_sbom(components_list)

    def to_json_string(self, sbom: Dict[str, Any], indent: int = 2) -> str:
        """将 SBOM 对象转换为 JSON 字符串"""
        return json.dumps(sbom, indent=indent, ensure_ascii=False)

    def save_sbom(self, sbom: Dict[str, Any], output_path: str) -> None:
        """将 SBOM 保存到文件"""
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(sbom, f, indent=2, ensure_ascii=False)


def generate_sbom(components_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    便捷函数：从组件列表生成 SBOM
    """
    generator = SBOMGenerator()
    return generator.generate_sbom(components_list)


def generate_sbom_template() -> Dict[str, Any]:
    """
    生成空白 SBOM 模板（供信息科向 HIS 厂商索取 SBOM 时参考）

    Returns:
        空白 SBOM 模板
    """
    generator = SBOMGenerator()
    return generator.generate_sbom([])