"""
tests/test_scanner.py
DirectoryScanner 单元测试（用临时目录模拟）
"""

import pytest
import tempfile
import os
import json
from pathlib import Path

from src.scanner.fs_scan import DirectoryScanner


class TestDirectoryScanner:
    """DirectoryScanner 单元测试"""

    def setup_method(self):
        """每个测试前创建临时目录"""
        self.temp_dir = tempfile.mkdtemp()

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

    def test_scan_directory_finds_dll(self):
        """测试扫描发现 DLL 文件"""
        self._create_file("vendor/example.dll")
        self._create_file("lib/test.dll")

        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)

        dll_results = [r for r in results if r.endswith(".dll")]
        assert len(dll_results) == 2
        assert any("example.dll" in r for r in dll_results)
        assert any("test.dll" in r for r in dll_results)

    def test_scan_directory_finds_jar(self):
        """测试扫描发现 JAR 文件"""
        self._create_file("lib/spring-core-5.3.jar")
        self._create_file("vendor/hikaricp.jar")

        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)

        jar_results = [r for r in results if r.endswith(".jar")]
        assert len(jar_results) == 2

    def test_scan_directory_finds_package_json(self):
        """测试扫描发现 npm 包清单"""
        pkg_json = {"name": "test-pkg", "version": "1.0.0"}
        # 放在 src/ 下而不是 node_modules/（node_modules 会跳过）
        pkg_path = self._create_file("src/components/test-pkg/package.json")
        with open(pkg_path, "w", encoding="utf-8") as f:
            json.dump(pkg_json, f)

        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)

        package_json_results = [r for r in results if "package.json" in r]
        assert len(package_json_results) == 1

    def test_scan_directory_skips_node_modules(self):
        """测试跳过 node_modules 目录"""
        self._create_file("node_modules/express/package.json", "{}")
        self._create_file("src/app.js")

        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)

        # node_modules 应该被跳过
        node_module_results = [r for r in results if "node_modules" in r]
        assert len(node_module_results) == 0

        # src 下的文件应该被发现
        src_results = [r for r in results if "src" in r]
        assert len(src_results) == 1

    def test_scan_directory_skips_venv(self):
        """测试跳过虚拟环境目录"""
        self._create_file("venv/lib/site-packages/flask.py")
        self._create_file("src/app.py")

        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)

        venv_results = [r for r in results if "venv" in r]
        assert len(venv_results) == 0

    def test_scan_directory_empty_dir(self):
        """测试空目录"""
        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)
        assert len(results) == 0

    def test_scan_directory_nonexistent_path(self):
        """测试不存在的目录"""
        scanner = DirectoryScanner()
        with pytest.raises((FileNotFoundError, OSError)):
            scanner.scan_directory("/nonexistent/path/that/cannot/exist")

    def test_scan_with_filter_extensions(self):
        """测试自定义扩展名过滤"""
        self._create_file("test.dll")
        self._create_file("test.jar")

        scanner = DirectoryScanner()
        results = scanner.scan_with_filter(
            self.temp_dir,
            extensions={".dll"},
            manifest_names=set(),
        )

        assert len(results) == 1
        assert results[0].endswith(".dll")

    def test_scan_with_filter_manifest(self):
        """测试自定义清单文件过滤"""
        self._create_file("package.json", '{"name": "test"}')
        self._create_file("yarn.lock", "")

        scanner = DirectoryScanner()
        results = scanner.scan_with_filter(
            self.temp_dir,
            extensions=set(),
            manifest_names={"package.json"},
        )

        assert len(results) == 1
        assert "package.json" in results[0]

    def test_scan_nested_directories(self):
        """测试嵌套目录扫描"""
        self._create_file("a/b/c/d.dll")
        self._create_file("a/b.jar")
        self._create_file("x/y/test.jar")

        scanner = DirectoryScanner()
        results = scanner.scan_directory(self.temp_dir)

        assert len(results) == 3

    def test_scan_with_symlink_skip(self):
        """测试不跟随符号链接（默认）"""
        # 创建实际的子目录和文件
        subdir = os.path.join(self.temp_dir, "subdir")
        os.makedirs(subdir)
        dll_path = os.path.join(subdir, "linked.dll")
        with open(dll_path, "w") as f:
            f.write("content")

        # 创建符号链接指向子目录
        link_path = os.path.join(self.temp_dir, "link_to_subdir")
        if os.name != "nt":  # Unix 系统
            os.symlink(subdir, link_path)

        scanner = DirectoryScanner(follow_symlinks=False)
        results = scanner.scan_directory(self.temp_dir)

        # 符号链接目录的内容不应被扫描
        link_results = [r for r in results if "link_to_subdir" in r]
        assert len(link_results) == 0

    def test_scan_with_follow_symlinks(self):
        """测试跟随符号链接"""
        # 跳过此测试在 Windows 上
        if os.name == "nt":
            pytest.skip("跳过符号链接测试（Windows）")

        subdir = os.path.join(self.temp_dir, "real")
        os.makedirs(subdir)
        dll_path = os.path.join(subdir, "real.dll")
        with open(dll_path, "w") as f:
            f.write("content")

        link_path = os.path.join(self.temp_dir, "link")
        os.symlink(subdir, link_path)

        scanner = DirectoryScanner(follow_symlinks=True)
        results = scanner.scan_directory(self.temp_dir)

        # 符号链接目录的内容应该被发现
        real_results = [r for r in results if "real.dll" in r]
        assert len(real_results) == 1


class TestDirectoryScannerEdgeCases:
    """边界情况测试"""

    def test_scan_readonly_dir(self):
        """测试只读目录（跳过）"""
        # 在 CI 环境中可能无法创建只读目录
        pytest.skip("只读目录测试需要特殊权限")

    def test_scan_permission_denied(self):
        """测试权限拒绝（跳过）"""
        pytest.skip("权限测试需要特殊环境")