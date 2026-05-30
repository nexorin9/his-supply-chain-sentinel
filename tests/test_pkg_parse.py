"""
tests/test_pkg_parse.py
PackageParser 单元测试
"""

import pytest
import tempfile
import os
import json
import zipfile
from pathlib import Path

from src.scanner.pkg_parse import PackageParser


class TestPackageParser:
    """PackageParser 单元测试"""

    def setup_method(self):
        """每个测试前创建临时目录"""
        self.temp_dir = tempfile.mkdtemp()
        self.parser = PackageParser(strict=False)

    def teardown_method(self):
        """每个测试后清理临时目录"""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    def _create_file(self, rel_path: str, content: str = "test content"):
        """在临时目录中创建文件"""
        path = os.path.join(self.temp_dir, rel_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def _create_jar(self, rel_path: str, manifest_content: str = None):
        """创建模拟 JAR 文件"""
        path = os.path.join(self.temp_dir, rel_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)

        with zipfile.ZipFile(path, "w") as jar:
            if manifest_content:
                jar.writestr("META-INF/MANIFEST.MF", manifest_content)
            else:
                default_manifest = (
                    "Manifest-Version: 1.0\n"
                    "Implementation-Title: TestComponent\n"
                    "Implementation-Version: 1.2.3\n"
                    "Implementation-Vendor: TestVendor\n"
                )
                jar.writestr("META-INF/MANIFEST.MF", default_manifest)

        return path

    def test_parse_npm_package_json(self):
        """测试解析 npm package.json"""
        pkg_json = {
            "name": "@scope/example-package",
            "version": "2.1.0",
            "description": "A test package"
        }
        path = self._create_file("package.json", json.dumps(pkg_json))

        result = self.parser.parse_npm(path)

        assert result["name"] == "example-package"
        assert result["version"] == "2.1.0"
        assert result["scope"] == "@scope"
        assert result["ecosystem"] == "npm"
        assert result["raw_name"] == "@scope/example-package"

    def test_parse_npm_package_lock(self):
        """测试解析 package-lock.json"""
        lock_data = {
            "name": "my-project",
            "version": "1.0.0",
            "dependencies": {
                "lodash": {"version": "4.17.21"},
                "express": {"version": "4.18.2"}
            }
        }
        path = self._create_file("package-lock.json", json.dumps(lock_data))

        result = self.parser.parse_manifest(path)

        assert result["count"] == 2
        names = [c["name"] for c in result["components"]]
        assert "lodash" in names
        assert "express" in names

    def test_parse_jar_with_manifest(self):
        """测试解析 JAR 文件的 MANIFEST.MF"""
        manifest = (
            "Manifest-Version: 1.0\n"
            "Implementation-Title: spring-core\n"
            "Implementation-Version: 5.3.30\n"
            "Implementation-Vendor: VMware, Inc.\n"
            "Implementation-Vendor-Id: org.springframework\n"
        )
        path = self._create_jar("lib/spring-core-5.3.jar", manifest)

        result = self.parser.parse_jar(path)

        assert result["name"] == "spring-core"
        assert result["version"] == "5.3.30"
        assert result["vendor"] == "VMware, Inc."
        assert result["ecosystem"] == "maven"

    def test_parse_jar_without_manifest(self):
        """测试解析无 MANIFEST.MF 的 JAR"""
        # 创建一个空的 JAR 文件（不包含 MANIFEST.MF）
        path = os.path.join(self.temp_dir, "lib/empty.jar")
        os.makedirs(os.path.dirname(path), exist_ok=True)

        with zipfile.ZipFile(path, "w") as jar:
            # 只添加一个随机文件，不包含 MANIFEST.MF
            jar.writestr("some/random/file.txt", "content")

        result = self.parser.parse_jar(path)

        assert result["version"] == ""
        assert "error" in result or "manifest" in str(result).lower()

    def test_parse_manifest_json_components(self):
        """测试解析组件清单 JSON"""
        manifest_data = {
            "components": [
                {"name": "component-a", "version": "1.0.0", "type": "maven"},
                {"name": "component-b", "version": "2.0.0", "type": "npm", "vendor": "Test"},
            ]
        }
        path = self._create_file("manifest.json", json.dumps(manifest_data))

        result = self.parser.parse_manifest(path)

        assert result["count"] == 2
        assert result["components"][0]["name"] == "component-a"
        assert result["components"][1]["name"] == "component-b"

    def test_parse_manifest_string_components(self):
        """测试解析字符串格式组件清单"""
        # 支持 name:version 格式
        path = self._create_file("simple.txt", "component-a:1.0.0\ncomponent-b:2.0.0")

        # 这个测试取决于字符串解析
        with open(path, "w") as f:
            f.write("component-a:1.0.0\ncomponent-b:2.0.0\n")

        result = self.parser.parse_manifest(path)

        # 应该包含 components
        assert "components" in result

    def test_parse_file_auto_detect(self):
        """测试自动检测文件类型"""
        # npm
        pkg_path = self._create_file("test_package/package.json", '{"name": "test", "version": "1.0.0"}')
        result = self.parser.parse_file(pkg_path)
        assert result["ecosystem"] == "npm"

    def test_parse_batch(self):
        """测试批量解析"""
        # 创建多个文件
        self._create_file("pkg1/package.json", '{"name": "pkg1", "version": "1.0.0"}')
        self._create_file("pkg2/package.json", '{"name": "pkg2", "version": "2.0.0"}')
        self._create_file("manifest.json", json.dumps({"components": [{"name": "c1", "version": "1.0"}]}))

        paths = [
            os.path.join(self.temp_dir, "pkg1/package.json"),
            os.path.join(self.temp_dir, "pkg2/package.json"),
            os.path.join(self.temp_dir, "manifest.json"),
        ]

        results = self.parser.parse_batch(paths)

        assert len(results) == 3

    def test_clean_version(self):
        """测试版本号清理"""
        parser = PackageParser()

        assert parser._clean_version("1.2.3") == "1.2.3"
        assert parser._clean_version("1.2.3-beta") == "1.2.3"
        assert parser._clean_version("2.0.0-SNAPSHOT") == "2.0.0"
        assert parser._clean_version("v1.0.0") == "1.0.0"
        assert parser._clean_version("") == ""

    def test_parse_unknown_file_type(self):
        """测试解析未知文件类型"""
        path = self._create_file("test.unknown", "content")

        result = self.parser.parse_file(path)

        assert "error" in result


class TestPackageParserStrict:
    """严格模式测试"""

    def test_strict_mode_raises_on_error(self):
        """测试严格模式在错误时抛出异常"""
        parser = PackageParser(strict=True)

        with pytest.raises(ValueError):
            parser.parse_npm("/nonexistent/file/package.json")

    def test_non_strict_mode_returns_empty(self):
        """测试非严格模式返回空结果"""
        parser = PackageParser(strict=False)

        result = parser.parse_npm("/nonexistent/file/package.json")

        assert "error" in result
        assert result["version"] == ""


class TestPackageParserEdgeCases(TestPackageParser):
    """边界情况测试"""

    def test_parse_maven_artifact(self):
        """测试解析带 groupId/artifactId 的 Maven 组件"""
        path = self._create_file("manifest.json", json.dumps({
            "components": [
                {
                    "group_id": "org.springframework",
                    "artifact_id": "spring-core",
                    "version": "5.3.30",
                    "type": "maven"
                }
            ]
        }))

        result = self.parser.parse_manifest(path)

        comp = result["components"][0]
        assert comp["group_id"] == "org.springframework"
        assert comp["artifact_id"] == "spring-core"

    def test_parse_npm_with_scope(self):
        """测试解析带 scope 的 npm 包名"""
        path = self._create_file("package.json", json.dumps({
            "name": "@azure/functions",
            "version": "3.0.0"
        }))

        result = self.parser.parse_npm(path)

        assert result["name"] == "functions"
        assert result["scope"] == "@azure"

    def test_parse_jar_manifest_with_dependencies(self):
        """测试解析含依赖信息的 MANIFEST"""
        manifest = (
            "Manifest-Version: 1.0\n"
            "Bundle-Name: MyBundle\n"
            "Bundle-Version: 1.0.0\n"
            "Import-Package: org.osgi.framework;version=\"1.8\"\n"
        )
        path = self._create_jar("bundle.jar", manifest)

        result = self.parser.parse_jar(path)

        # 应该能解析基本字段
        assert "name" in result