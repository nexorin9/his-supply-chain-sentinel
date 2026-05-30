"""
SBOM 生成器测试
"""
import pytest
import json
import os
from src.sbom.generator import (
    SBOMGenerator,
    SBOMComponent,
    generate_sbom,
    generate_sbom_template,
)


class TestSBOMComponent:
    """测试 SBOM 组件"""

    def test_sbom_component_basic(self):
        comp = SBOMComponent(name="test-lib", version="1.0.0")
        result = comp.to_dict()
        assert result["name"] == "test-lib"
        assert result["version"] == "1.0.0"
        assert result["type"] == "library"

    def test_sbom_component_with_license(self):
        comp = SBOMComponent(name="test-lib", version="1.0.0", license_="MIT")
        result = comp.to_dict()
        assert result["license"] == "MIT"

    def test_sbom_component_with_purl(self):
        comp = SBOMComponent(
            name="test-lib",
            version="1.0.0",
            purl="pkg:npm/test-lib@1.0.0",
        )
        result = comp.to_dict()
        assert result["purl"] == "pkg:npm/test-lib@1.0.0"

    def test_sbom_component_with_supplier(self):
        comp = SBOMComponent(
            name="test-lib",
            version="1.0.0",
            supplier="Vendor Inc.",
        )
        result = comp.to_dict()
        assert result["supplier"] == "Vendor Inc."


class TestSBOMGenerator:
    """测试 SBOM 生成器"""

    def test_generate_sbom_empty(self):
        generator = SBOMGenerator()
        sbom = generator.generate_sbom([])
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.4"
        assert sbom["version"] == 1
        assert "serialNumber" in sbom
        assert "metadata" in sbom
        assert sbom["components"] == []

    def test_generate_sbom_single_component(self):
        generator = SBOMGenerator()
        components = [{"name": "test-lib", "version": "1.0.0"}]
        sbom = generator.generate_sbom(components)
        assert len(sbom["components"]) == 1
        comp = sbom["components"][0]
        assert comp["name"] == "test-lib"
        assert comp["version"] == "1.0.0"

    def test_generate_sbom_multiple_components(self):
        generator = SBOMGenerator()
        components = [
            {"name": "lib-a", "version": "1.0.0", "license": "MIT"},
            {"name": "lib-b", "version": "2.0.0", "license": "Apache-2.0"},
        ]
        sbom = generator.generate_sbom(components)
        assert len(sbom["components"]) == 2
        assert sbom["components"][0]["license"] == "MIT"
        assert sbom["components"][1]["license"] == "Apache-2.0"

    def test_generate_sbom_with_all_fields(self):
        generator = SBOMGenerator()
        components = [
            {
                "name": "test-lib",
                "version": "1.0.0",
                "license": "MIT",
                "type": "framework",
                "purl": "pkg:npm/test-lib@1.0.0",
                "supplier": "Vendor Inc.",
                "description": "A test library",
            }
        ]
        sbom = generator.generate_sbom(components)
        comp = sbom["components"][0]
        assert comp["type"] == "framework"
        assert comp["purl"] == "pkg:npm/test-lib@1.0.0"
        assert comp["supplier"] == "Vendor Inc."
        assert comp["description"] == "A test library"

    def test_generate_sbom_from_scan_result(self):
        generator = SBOMGenerator()
        scan_result = {
            "component_list": [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
            ]
        }
        sbom = generator.generate_sbom_from_scan_result(scan_result)
        assert len(sbom["components"]) == 2

    def test_generate_sbom_from_scan_result_components_key(self):
        generator = SBOMGenerator()
        scan_result = {
            "components": [
                {"name": "lib-a", "version": "1.0.0"},
            ]
        }
        sbom = generator.generate_sbom_from_scan_result(scan_result)
        assert len(sbom["components"]) == 1

    def test_generate_sbom_from_scan_result_empty(self):
        generator = SBOMGenerator()
        scan_result = {}
        sbom = generator.generate_sbom_from_scan_result(scan_result)
        assert sbom["components"] == []

    def test_to_json_string(self):
        generator = SBOMGenerator()
        sbom = generator.generate_sbom([])
        json_str = generator.to_json_string(sbom)
        parsed = json.loads(json_str)
        assert parsed["bomFormat"] == "CycloneDX"

    def test_save_sbom(self, tmp_path):
        generator = SBOMGenerator()
        sbom = generator.generate_sbom([{"name": "test-lib", "version": "1.0.0"}])
        output_path = tmp_path / "test_sbom.json"
        generator.save_sbom(sbom, str(output_path))
        assert output_path.exists()
        with open(output_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        assert loaded["bomFormat"] == "CycloneDX"

    def test_metadata_contains_tools(self):
        generator = SBOMGenerator()
        sbom = generator.generate_sbom([])
        assert "metadata" in sbom
        assert "tools" in sbom["metadata"]
        assert len(sbom["metadata"]["tools"]) > 0
        tool = sbom["metadata"]["tools"][0]
        assert tool["name"] == "HIS Supply Chain Sentinel"


class TestSBOMConvenienceFunctions:
    """测试便捷函数"""

    def test_generate_sbom_function(self):
        components = [{"name": "test-lib", "version": "1.0.0"}]
        sbom = generate_sbom(components)
        assert sbom["bomFormat"] == "CycloneDX"
        assert len(sbom["components"]) == 1

    def test_generate_sbom_template(self):
        template = generate_sbom_template()
        assert template["bomFormat"] == "CycloneDX"
        assert template["components"] == []
        assert "serialNumber" in template


if __name__ == "__main__":
    pytest.main([__file__, "-v"])