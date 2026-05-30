"""
M1a: 文件系统扫描引擎 - 目录遍历
扫描 HIS 安装目录，递归发现 DLL、jar、npm 包文件路径
"""

import os
import argparse
from pathlib import Path
from typing import List, Set


class DirectoryScanner:
    """递归扫描目录，发现第三方组件文件"""

    # 要扫描的扩展名
    SCAN_EXTENSIONS = {".dll", ".jar", ".js", ".dylib", ".so"}

    # 包清单文件名
    MANIFEST_FILES = {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}

    def __init__(self, follow_symlinks: bool = False):
        self.follow_symlinks = follow_symlinks

    def scan_directory(self, path: str) -> List[str]:
        """
        递归扫描目录，返回第三方组件文件路径列表

        Args:
            path: 要扫描的目录路径

        Returns:
            发现的第三方组件文件绝对路径列表
        """
        target_path = Path(path).resolve()

        if not target_path.exists():
            raise FileNotFoundError(f"目录不存在: {path}")

        if not target_path.is_dir():
            raise NotADirectoryError(f"不是有效目录: {path}")

        discovered = []

        for root, dirs, files in os.walk(target_path, followlinks=self.follow_symlinks):
            # 跳过常见非组件目录
            dirs[:] = [d for d in dirs if not self._is_skip_dir(d)]

            for file in files:
                file_lower = file.lower()

                # 检查扩展名
                ext = Path(file).suffix.lower()
                if ext in self.SCAN_EXTENSIONS:
                    full_path = os.path.join(root, file)
                    discovered.append(full_path)

                # 检查包清单文件
                elif file in self.MANIFEST_FILES:
                    full_path = os.path.join(root, file)
                    discovered.append(full_path)

        return discovered

    def _is_skip_dir(self, dirname: str) -> bool:
        """判断是否跳过该目录"""
        skip_dirs = {
            "node_modules",
            "bower_components",
            ".git",
            ".svn",
            ".hg",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            ".mypy_cache",
            "venv",
            ".venv",
            "env",
            ".env",
            ".npm",
            ".cache",
            "dist",
            "build",
            "coverage",
            ".next",
            ".nuxt",
            "target",
            "bin",
            "obj",
            "packages",
        }
        return dirname.lower() in skip_dirs

    def scan_with_filter(
        self, path: str, extensions: Set[str] = None, manifest_names: Set[str] = None
    ) -> List[str]:
        """
        使用自定义过滤器扫描

        Args:
            path: 要扫描的目录路径
            extensions: 要扫描的文件扩展名集合（如 {".dll", ".jar"}）
            manifest_names: 要扫描的清单文件名集合（如 {"package.json"}）

        Returns:
            符合条件的文件路径列表
        """
        extensions = extensions or self.SCAN_EXTENSIONS
        manifest_names = manifest_names or self.MANIFEST_FILES

        target_path = Path(path).resolve()

        if not target_path.exists():
            raise FileNotFoundError(f"目录不存在: {path}")

        discovered = []

        for root, dirs, files in os.walk(target_path, followlinks=self.follow_symlinks):
            dirs[:] = [d for d in dirs if not self._is_skip_dir(d)]

            for file in files:
                ext = Path(file).suffix.lower()
                if ext in extensions:
                    discovered.append(os.path.join(root, file))
                elif file in manifest_names:
                    discovered.append(os.path.join(root, file))

        return discovered


def main():
    """命令行入口"""
    parser = argparse.ArgumentParser(
        description="HIS 供应链依赖扫描器 - 目录扫描引擎",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python -m src.scanner.fs_scan --path /path/to/his_dir
  python -m src.scanner.fs_scan --path /path/to/his_dir --extensions .dll .jar
        """,
    )

    parser.add_argument(
        "--path",
        type=str,
        required=True,
        help="要扫描的目录路径",
    )

    parser.add_argument(
        "--extensions",
        type=str,
        nargs="+",
        default=[".dll", ".jar"],
        help="要扫描的文件扩展名（默认: .dll .jar）",
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="显示详细输出",
    )

    args = parser.parse_args()

    scanner = DirectoryScanner()

    if args.verbose:
        print(f"正在扫描目录: {args.path}")
        print(f"扩展名过滤: {args.extensions}")

    try:
        extensions_set = set(args.extensions)
        results = scanner.scan_with_filter(
            args.path,
            extensions=extensions_set,
            manifest_names={"package.json"},
        )

        if args.verbose:
            print(f"\n发现 {len(results)} 个组件文件:")

        for path in sorted(results):
            print(path)

        if args.verbose:
            print(f"\n总计: {len(results)} 个文件")

    except Exception as e:
        print(f"错误: {e}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())