"""
M1b: 包名版本解析 - DLL/jar/npm
从扫描到的文件中提取「包名+版本」指纹
"""

import json
import os
import re
import zipfile
from pathlib import Path
from typing import Optional, Dict, Any, Tuple


class PackageParser:
    """从各类包文件中提取包名+版本指纹"""

    def __init__(self, strict: bool = True):
        """
        初始化解析器

        Args:
            strict: 严格模式，解析失败时抛出异常；非严格模式返回空字典
        """
        self.strict = strict

    def parse_dll(self, path: str) -> Dict[str, Any]:
        """
        解析 DLL 文件，提取 PE 版本信息

        Args:
            path: DLL 文件路径

        Returns:
            包含 name, version, vendor, file_path 的字典
        """
        try:
            import pefile

            pe = pefile.PE(path)

            # 尝试获取版本信息
            info = pe.FileInfo[0].StringTable[0]

            product_name = info.get("ProductName", "")
            product_version = info.get("ProductVersion", "")
            original_filename = info.get("OriginalFilename", "")
            company_name = info.get("CompanyName", "")
            file_version = info.get("FileVersion", "")

            pe.close()

            # 如果没有 ProductName，尝试用 OriginalFilename
            name = product_name or original_filename or os.path.basename(path)

            # 版本优先用 ProductVersion，其次 FileVersion
            version = product_version or file_version or ""

            # 清理版本字符串（移除非数字字符）
            version = self._clean_version(version)

            result = {
                "name": name,
                "version": version,
                "vendor": company_name,
                "file_path": path,
                "file_type": "dll",
                "ecosystem": "windows",
            }

            return result

        except Exception as e:
            if self.strict:
                raise ValueError(f"无法解析 DLL 文件 {path}: {e}")
            return {
                "name": os.path.basename(path),
                "version": "",
                "vendor": "",
                "file_path": path,
                "file_type": "dll",
                "ecosystem": "windows",
                "error": str(e),
            }

    def _clean_version(self, version: str) -> str:
        """清理版本字符串，只保留数字和点，可选去除前导 v"""
        if not version:
            return ""
        version = version.strip()
        # 去除前导 v（如果有）
        if version.startswith("v"):
            version = version[1:]
        # 保留主要版本号（去掉后缀如 beta, alpha）
        match = re.match(r"^(\d+(?:\.\d+)*)", version)
        if match:
            return match.group(1)
        return version

    def parse_jar(self, path: str) -> Dict[str, Any]:
        """
        解析 JAR 文件，解析 MANIFEST.MF 中的 Implementation-Vendor/Implementation-Version

        Args:
            path: JAR 文件路径

        Returns:
            包含 name, version, vendor, file_path 的字典
        """
        try:
            with zipfile.ZipFile(path, "r") as jar:
                # 查找 MANIFEST.MF
                manifest_content = ""
                for name in jar.namelist():
                    if name.upper() == "META-INF/MANIFEST.MF":
                        manifest_content = jar.read(name).decode("utf-8", errors="replace")
                        break

                if not manifest_content:
                    if self.strict:
                        raise ValueError(f"JAR 文件 {path} 中未找到 MANIFEST.MF")
                    return {
                        "name": os.path.basename(path),
                        "version": "",
                        "vendor": "",
                        "file_path": path,
                        "file_type": "jar",
                        "ecosystem": "maven",
                        "error": "MANIFEST.MF not found",
                    }

                # 解析 MANIFEST 属性
                attrs = self._parse_manifest_attributes(manifest_content)

                # 获取实现信息
                impl_title = attrs.get("Implementation-Title", "")
                impl_version = attrs.get("Implementation-Version", "")
                impl_vendor = attrs.get("Implementation-Vendor", "")
                main_class = attrs.get("Main-Class", "")

                # JAR 包名通常从文件名提取
                jar_name = impl_title or os.path.basename(path)

                # 清理版本
                version = self._clean_version(impl_version)

                return {
                    "name": jar_name,
                    "version": version,
                    "vendor": impl_vendor,
                    "file_path": path,
                    "file_type": "jar",
                    "ecosystem": "maven",
                    "main_class": main_class,
                    "manifest": attrs,
                }

        except Exception as e:
            if self.strict:
                raise ValueError(f"无法解析 JAR 文件 {path}: {e}")
            return {
                "name": os.path.basename(path),
                "version": "",
                "vendor": "",
                "file_path": path,
                "file_type": "jar",
                "ecosystem": "maven",
                "error": str(e),
            }

    def _parse_manifest_attributes(self, content: str) -> Dict[str, str]:
        """解析 MANIFEST.MF 内容"""
        attrs = {}
        # 同时支持 Windows (\r\n) 和 Unix (\n) 行尾
        lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                attrs[key.strip()] = value.strip()
        return attrs

    def parse_npm(self, path: str) -> Dict[str, Any]:
        """
        解析 package.json 文件，提取 name/version

        Args:
            path: package.json 文件路径

        Returns:
            包含 name, version, file_path 的字典
        """
        try:
            with open(path, "r", encoding="utf-8") as f:
                pkg_data = json.load(f)

            name = pkg_data.get("name", "")
            version = pkg_data.get("version", "")

            # 提取 scope（如果有的话）
            scope = ""
            name = pkg_data.get("name", "")
            if name.startswith("@") and "/" in name:
                parts = name.split("/")
                scope = parts[0]
                name = parts[-1]

            result = {
                "name": name,
                "version": version,
                "scope": scope,
                "file_path": path,
                "file_type": "npm",
                "ecosystem": "npm",
                "raw_name": pkg_data.get("name", ""),
            }

            # 添加描述信息（可选）
            if "description" in pkg_data:
                result["description"] = pkg_data["description"]

            return result

        except Exception as e:
            if self.strict:
                raise ValueError(f"无法解析 package.json 文件 {path}: {e}")
            return {
                "name": os.path.basename(os.path.dirname(path)),
                "version": "",
                "file_path": path,
                "file_type": "npm",
                "ecosystem": "npm",
                "error": str(e),
            }

    def parse_manifest(self, json_path: str) -> Dict[str, Any]:
        """
        解析预提供的组件清单 JSON

        Expected format:
        {
            "components": [
                {"name": "xxx", "version": "1.0.0", "type": "dll"},
                {"name": "yyy", "version": "2.0.0", "type": "maven", "group_id": "...", "artifact_id": "..."}
            ]
        }

        Args:
            json_path: 组件清单 JSON 文件路径

        Returns:
            包含 components 列表的字典
        """
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            # 支持多种格式
            components = []

            if isinstance(data, list):
                # 直接是组件列表
                components = data
            elif isinstance(data, dict):
                if "components" in data:
                    components = data["components"]
                elif "packages" in data:
                    components = data["packages"]
                elif "dependencies" in data:
                    # package-lock.json 格式
                    deps = data["dependencies"]
                    for name, info in deps.items():
                        components.append({
                            "name": name,
                            "version": info.get("version", ""),
                            "type": "npm",
                        })
                elif "files" in data:
                    # 可能是简化的文件列表
                    components = data["files"]

            # 标准化每个组件
            normalized = []
            for comp in components:
                if isinstance(comp, str):
                    # 字符串格式：name:version 或 name
                    normalized.append(self._normalize_string_component(comp))
                elif isinstance(comp, dict):
                    normalized.append(self._normalize_dict_component(comp))

            return {
                "source": json_path,
                "components": normalized,
                "count": len(normalized),
            }

        except Exception as e:
            if self.strict:
                raise ValueError(f"无法解析组件清单 {json_path}: {e}")
            return {
                "source": json_path,
                "components": [],
                "count": 0,
                "error": str(e),
            }

    def _normalize_string_component(self, comp_str: str) -> Dict[str, Any]:
        """标准化字符串格式组件"""
        if ":" in comp_str:
            name, version = comp_str.split(":", 1)
            return {"name": name.strip(), "version": version.strip(), "type": "unknown"}
        return {"name": comp_str.strip(), "version": "", "type": "unknown"}

    def _normalize_dict_component(self, comp: Dict[str, Any]) -> Dict[str, Any]:
        """标准化字典格式组件"""
        result = {
            "name": comp.get("name", ""),
            "version": comp.get("version", ""),
            "type": comp.get("type", comp.get("packaging", "unknown")),
        }

        # Maven 的 groupId/artifactId
        if "group_id" in comp or "groupId" in comp:
            result["group_id"] = comp.get("group_id") or comp.get("groupId")
        if "artifact_id" in comp or "artifactId" in comp:
            result["artifact_id"] = comp.get("artifact_id") or comp.get("artifactId")

        # 额外字段
        for key in ["vendor", "license", "description"]:
            if key in comp:
                result[key] = comp[key]

        return result

    def parse_file(self, path: str) -> Dict[str, Any]:
        """
        根据文件扩展名自动选择解析方法

        Args:
            path: 文件路径

        Returns:
            解析结果字典
        """
        path_obj = Path(path)
        ext = path_obj.suffix.lower()
        filename = path_obj.name.lower()

        if ext == ".dll" or filename.endswith(".dll"):
            return self.parse_dll(path)
        elif ext == ".jar" or filename.endswith(".jar"):
            return self.parse_jar(path)
        elif filename == "package.json" or filename == "package-lock.json":
            return self.parse_npm(path)
        elif filename.endswith((".json", ".xml", ".txt")):
            # 尝试作为清单文件解析
            return self.parse_manifest(path)
        else:
            if self.strict:
                raise ValueError(f"不支持的文件类型: {path}")
            return {
                "name": os.path.basename(path),
                "version": "",
                "file_path": path,
                "file_type": "unknown",
                "error": f"Unsupported file type: {ext}",
            }

    def parse_batch(self, paths: list) -> list:
        """
        批量解析文件

        Args:
            paths: 文件路径列表

        Returns:
            解析结果列表
        """
        results = []
        for path in paths:
            try:
                result = self.parse_file(path)
                results.append(result)
            except Exception as e:
                if self.strict:
                    raise
                results.append({
                    "name": os.path.basename(path),
                    "version": "",
                    "file_path": path,
                    "error": str(e),
                })
        return results


def main():
    """命令行入口"""
    import argparse

    parser = argparse.ArgumentParser(
        description="HIS 供应链依赖扫描器 - 包名版本解析",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", type=str, help="要解析的文件路径")
    parser.add_argument("--type", type=str, choices=["dll", "jar", "npm", "manifest"],
                        help="指定文件类型（自动检测时可不指定）")

    args = parser.parse_args()

    p = PackageParser()

    try:
        result = p.parse_file(args.file)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except Exception as e:
        print(f"错误: {e}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())