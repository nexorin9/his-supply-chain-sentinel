"""
M6c: Typer CLI 入口
提供 scan/sbom/contract/report 命令
"""

import sys
import os
import json
import argparse
from pathlib import Path
from typing import Optional, List

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

# 添加项目根目录到 Python 路径
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from src.scanner.fs_scan import DirectoryScanner
from src.scanner.pkg_parse import PackageParser
from src.cve.match import CVEMatcher
from src.cve.osv_client import OSVClient
from src.report.json_out import JSONReportGenerator
from src.report.html_out import HTMLReportGenerator
from src.sbom.generator import SBOMGenerator
from src.contract.generator import ContractGenerator
from src.storage.sqlite_store import SQLiteStore

app = typer.Typer(
    name="his-supply-chain-sentinel",
    help="医院软件供应链依赖扫描器 - CLI 工具",
    add_completion=False,
)
console = Console()

# 初始化各模块
scanner = DirectoryScanner()
parser = PackageParser(strict=False)
osv_client = OSVClient(timeout=10)
cve_matcher = CVEMatcher(osv_client=osv_client)
json_report_gen = JSONReportGenerator()
html_report_gen = HTMLReportGenerator()
sbom_generator = SBOMGenerator()
contract_generator = ContractGenerator()

# 存储初始化
db_path = os.environ.get("SENTINEL_DB_PATH", "data/sentinel.db")
store = SQLiteStore(db_path=db_path)


@app.command()
def scan(
    path: str = typer.Option(..., "--path", "-p", help="要扫描的目录路径", exists=True, dir_okay=True),
    manifest: Optional[str] = typer.Option(None, "--manifest", "-m", help="组件清单 JSON 文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json 或 html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="显示详细输出"),
    dry_run: bool = typer.Option(False, "--dry-run", help="只扫描文件，不查询 CVE（快速验证）"),
) -> None:
    """
    扫描 HIS 安装目录，发现第三方组件并查询 CVE
    """
    try:
        console.print(f"[bold blue]开始扫描目录:[/bold blue] {path}")

        # 初始化数据库
        store.init_db()

        # 扫描目录
        discovered = scanner.scan_directory(path)
        console.print(f"[green]发现 {len(discovered)} 个组件文件[/green]")

        if verbose:
            for f in discovered:
                console.print(f"  - {f}")

        # 解析组件
        components = []
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("解析组件...", total=len(discovered))
            for file_path in discovered:
                try:
                    comp = parser.parse_file(file_path)
                    if comp.get("name"):
                        components.append(comp)
                except Exception:
                    pass
                progress.update(task, advance=1)

        console.print(f"[green]解析出 {len(components)} 个组件[/green]")

        if len(components) == 0:
            console.print("[yellow]未发现有效组件[/yellow]")
            return

        # 显示组件列表
        if verbose:
            table = Table(title="发现的组件")
            table.add_column("包名", style="cyan")
            table.add_column("版本", style="magenta")
            table.add_column("类型", style="green")
            table.add_column("文件路径", style="dim")

            for comp in components:
                table.add_row(
                    comp.get("name", "unknown"),
                    comp.get("version", "unknown"),
                    comp.get("ecosystem", "unknown"),
                    comp.get("file_path", ""),
                )
            console.print(table)

        # 查询 CVE（除非 dry_run）
        if dry_run:
            console.print("[yellow]--dry-run 模式，跳过 CVE 查询[/yellow]")
            scan_results = {
                "target_path": path,
                "components": components,
            }
            cve_results = {
                "total_components": len(components),
                "components_with_vulns": 0,
            }
        else:
            console.print("[bold]正在查询 CVE...[/bold]")
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                task = progress.add_task("查询 CVE...", total=len(components))
                cve_results = cve_matcher.match_components(components)
                progress.update(task, advance=len(components))

            # 显示风险摘要
            summary = cve_results.get("scan_summary", cve_results)
            console.print(f"\n[bold]扫描摘要:[/bold]")
            console.print(f"  总组件数: {summary.get('total_components', 0)}")
            console.print(f"  有漏洞组件: {summary.get('components_with_vulns', 0)}")
            console.print(f"  [red]Critical: {summary.get('critical', 0)}[/red]")
            console.print(f"  [red]High: {summary.get('high', 0)}[/red]")
            console.print(f"  [yellow]Medium: {summary.get('medium', 0)}[/yellow]")
            console.print(f"  [green]Low: {summary.get('low', 0)}[/green]")

            scan_results = {
                "target_path": path,
                "components": components,
            }

        # 保存扫描记录
        try:
            risk_summary = {
                "critical": cve_results.get("critical_count", 0),
                "high": cve_results.get("high_count", 0),
                "medium": cve_results.get("medium_count", 0),
                "low": cve_results.get("low_count", 0),
            }
            db_scan_id = store.save_scan(
                target_path=path,
                component_count=len(components),
                cve_count=cve_results.get("components_with_vulns", 0),
                risk_summary=str(risk_summary),
                components=[{
                    "package": c.get("name", ""),
                    "version": c.get("version", ""),
                    "ecosystem": c.get("ecosystem", "unknown"),
                    "file_path": c.get("file_path", ""),
                    "cve_count": 0,
                    "risk_level": "unknown",
                } for c in components],
            )
            console.print(f"\n[green]扫描记录已保存，ID: {db_scan_id}[/green]")
        except Exception as e:
            if verbose:
                console.print(f"[yellow]保存记录失败（不影响主流程）: {e}[/yellow]")

        # 生成报告
        if format == "html":
            html_content = html_report_gen.render(scan_results, cve_results)
            if output:
                output_path = Path(output)
                output_path.write_text(html_content, encoding="utf-8")
                console.print(f"[green]HTML 报告已保存到: {output}[/green]")
            else:
                console.print(html_content)
        else:
            json_report = json_report_gen.generate_report(scan_results, cve_results)
            if output:
                output_path = Path(output)
                output_path.write_text(json.dumps(json_report, indent=2, ensure_ascii=False), encoding="utf-8")
                console.print(f"[green]JSON 报告已保存到: {output}[/green]")
            else:
                console.print_json(data=json_report)

    except Exception as e:
        console.print(f"[red bold]扫描失败: {e}[/red bold]")
        raise typer.Exit(1)


@app.command()
def sbom(
    template: bool = typer.Option(False, "--template", "-t", help="生成空白 SBOM 模板"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
) -> None:
    """
    生成 SBOM（软件物料清单）
    """
    try:
        if template:
            sbom = sbom_generator.generate_sbom_template()
        else:
            console.print("[yellow]SBOM 需要先运行 scan 命令获取组件列表[/yellow]")
            console.print("使用 --template 生成空白模板")
            sbom = sbom_generator.generate_sbom_template()

        if output:
            output_path = Path(output)
            output_path.write_text(json.dumps(sbom, indent=2, ensure_ascii=False), encoding="utf-8")
            console.print(f"[green]SBOM 已保存到: {output}[/green]")
        else:
            console.print_json(data=sbom)

    except Exception as e:
        console.print(f"[red bold]SBOM 生成失败: {e}[/red bold]")
        raise typer.Exit(1)


@app.command()
def contract(
    scan_id: Optional[str] = typer.Option(None, "--scan-id", help="扫描记录 ID"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
) -> None:
    """
    生成合同附件草稿
    """
    try:
        if not scan_id:
            console.print("[yellow]请提供 --scan-id 参数[/yellow]")
            console.print("使用 /history 查看扫描记录")
            return

        # 从数据库获取扫描结果
        try:
            db_scan = store.get_scan(int(scan_id))
        except Exception:
            console.print(f"[red]未找到扫描记录: {scan_id}[/red]")
            return

        if not db_scan:
            console.print(f"[red]未找到扫描记录: {scan_id}[/red]")
            return

        # 构建 CVE 结果
        cve_results = {
            "total_components": db_scan.get("component_count", 0),
            "components_with_vulns": db_scan.get("cve_count", 0),
        }
        risk_report = cve_matcher.build_risk_report(cve_results)

        # 生成合同条款
        contract_text = contract_generator.generate_attachment(risk_report)

        if output:
            output_path = Path(output)
            output_path.write_text(contract_text, encoding="utf-8")
            console.print(f"[green]合同附件已保存到: {output}[/green]")
        else:
            console.print(contract_text)

    except Exception as e:
        console.print(f"[red bold]合同生成失败: {e}[/red bold]")
        raise typer.Exit(1)


@app.command()
def report(
    scan_id: str = typer.Option(..., "--scan-id", "-s", help="扫描记录 ID"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json 或 html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
) -> None:
    """
    获取扫描报告
    """
    try:
        # 从数据库获取扫描结果
        try:
            db_scan = store.get_scan(int(scan_id))
        except Exception:
            console.print(f"[red]未找到扫描记录: {scan_id}[/red]")
            return

        if not db_scan:
            console.print(f"[red]未找到扫描记录: {scan_id}[/red]")
            return

        # 构建扫描结果
        scan_results = {
            "target_path": db_scan.get("target_path", ""),
            "components": db_scan.get("components", []),
        }

        # 模拟 CVE 结果用于报告生成
        cve_results = {
            "total_components": db_scan.get("component_count", 0),
            "components_with_vulns": db_scan.get("cve_count", 0),
            "scan_summary": {
                "total_components": db_scan.get("component_count", 0),
                "components_with_vulns": db_scan.get("cve_count", 0),
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            }
        }

        # 生成报告
        if format == "html":
            html_content = html_report_gen.render(scan_results, cve_results)
            if output:
                output_path = Path(output)
                output_path.write_text(html_content, encoding="utf-8")
                console.print(f"[green]HTML 报告已保存到: {output}[/green]")
            else:
                console.print(html_content)
        else:
            json_report = json_report_gen.generate_report(scan_results, cve_results)
            if output:
                output_path = Path(output)
                output_path.write_text(json.dumps(json_report, indent=2, ensure_ascii=False), encoding="utf-8")
                console.print(f"[green]JSON 报告已保存到: {output}[/green]")
            else:
                console.print_json(data=json_report)

    except Exception as e:
        console.print(f"[red bold]报告生成失败: {e}[/red bold]")
        raise typer.Exit(1)


@app.command()
def history(
    limit: int = typer.Option(10, "--limit", "-l", help="显示记录数量"),
) -> None:
    """
    显示历史扫描记录
    """
    try:
        store.init_db()
        scans = store.list_scans(limit)

        if not scans:
            console.print("[yellow]暂无扫描记录[/yellow]")
            return

        table = Table(title="扫描历史")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("目标路径", style="blue")
        table.add_column("组件数", style="magenta", justify="right")
        table.add_column("漏洞数", style="red", justify="right")
        table.add_column("风险摘要", style="yellow")

        for scan in scans:
            risk_str = scan.get("risk_summary", "{}")
            try:
                import ast
                risk = ast.literal_eval(risk_str)
                risk_text = f"C:{risk.get('critical', 0)} H:{risk.get('high', 0)} M:{risk.get('medium', 0)} L:{risk.get('low', 0)}"
            except Exception:
                risk_text = risk_str[:30]

            table.add_row(
                str(scan.get("id", "")),
                scan.get("target_path", "")[:50],
                str(scan.get("component_count", 0)),
                str(scan.get("cve_count", 0)),
                risk_text,
            )

        console.print(table)

    except Exception as e:
        console.print(f"[red bold]获取历史记录失败: {e}[/red bold]")
        raise typer.Exit(1)


@app.command()
def version() -> None:
    """显示版本信息"""
    console.print("[bold]HIS Supply Chain Sentinel[/bold] v0.1.0")
    console.print("医院软件供应链依赖扫描器")


if __name__ == "__main__":
    app()