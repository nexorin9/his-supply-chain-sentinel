"""
M6a: REST API 入口 - FastAPI
提供 /health、/scan、/report 等端点
"""

import sys
import os
import time
import uuid
from pathlib import Path
from typing import Optional, Dict, Any

# 添加项目根目录到 Python 路径，以便导入 src 模块
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse, HTMLResponse
from pydantic import BaseModel

# 导入项目模块
from src.scanner.fs_scan import DirectoryScanner
from src.scanner.pkg_parse import PackageParser
from src.cve.match import CVEMatcher
from src.report.json_out import JSONReportGenerator
from src.report.html_out import HTMLReportGenerator
from src.sbom.generator import SBOMGenerator
from src.contract.generator import ContractGenerator
from src.storage.sqlite_store import SQLiteStore

# 初始化 FastAPI 应用
app = FastAPI(
    title="HIS Supply Chain Sentinel",
    version="0.1.0",
    description="医院软件供应链依赖扫描器 API",
    docs_url="/docs",
    redoc_url="/redoc",
)

# 初始化存储
db_path = os.environ.get("SENTINEL_DB_PATH", "data/sentinel.db")
store = SQLiteStore(db_path=db_path)

# 初始化各模块
scanner = DirectoryScanner()
parser = PackageParser(strict=False)
cve_matcher = CVEMatcher()
json_report_gen = JSONReportGenerator()
html_report_gen = HTMLReportGenerator()
sbom_generator = SBOMGenerator()
contract_generator = ContractGenerator()

# 扫描状态存储（内存中，用于跟踪后台任务）
scan_status: Dict[str, Dict[str, Any]] = {}


class ScanRequest(BaseModel):
    """扫描请求模型"""
    target_path: str
    manifest: Optional[str] = None


class ScanResponse(BaseModel):
    """扫描响应模型"""
    scan_id: str
    status: str
    message: str


@app.get("/health")
async def health_check():
    """
    健康检查端点
    返回服务状态
    """
    return JSONResponse(content={
        "status": "ok",
        "version": "0.1.0",
        "service": "HIS Supply Chain Sentinel",
    })


@app.get("/ready")
async def readiness_check():
    """
    就绪检查端点
    返回 CVE 数据源就绪状态
    """
    # 检查 OSV API 是否可用
    osv_available = cve_matcher.osv_client.check_availability()

    return JSONResponse(content={
        "cve_sources": {
            "osv": "available" if osv_available else "unavailable",
            "nvd": "fallback",
        },
        "db": "ok",
        "status": "ready",
    })


@app.post("/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    启动扫描
    接收 scan_target path 或 manifest，启动扫描流程
    """
    scan_id = str(uuid.uuid4())[:8]

    # 验证路径
    target_path = request.target_path
    if not os.path.exists(target_path):
        raise HTTPException(status_code=400, detail=f"路径不存在: {target_path}")

    # 初始化扫描状态
    scan_status[scan_id] = {
        "status": "running",
        "target_path": target_path,
        "start_time": time.time(),
        "components_found": 0,
    }

    # 在后台执行扫描
    background_tasks.add_task(run_scan, scan_id, target_path, request.manifest)

    return ScanResponse(
        scan_id=scan_id,
        status="running",
        message=f"扫描已启动，scan_id: {scan_id}",
    )


def run_scan(scan_id: str, target_path: str, manifest: Optional[str] = None):
    """
    执行扫描的后台任务

    Args:
        scan_id: 扫描 ID
        target_path: 目标路径
        manifest: 可选的 manifest 文件路径
    """
    try:
        # 扫描目录
        discovered = scanner.scan_directory(target_path)

        # 解析组件
        components = []
        for file_path in discovered:
            try:
                comp = parser.parse_file(file_path)
                if comp.get("name"):
                    components.append(comp)
            except Exception:
                continue

        scan_status[scan_id]["components_found"] = len(components)

        # 查询 CVE
        cve_results = cve_matcher.match_components(components)

        # 保存扫描记录
        risk_report = cve_matcher.build_risk_report(cve_results)
        risk_summary = {
            "critical": cve_results.get("critical_count", 0),
            "high": cve_results.get("high_count", 0),
            "medium": cve_results.get("medium_count", 0),
            "low": cve_results.get("low_count", 0),
        }

        # 构建完整扫描结果
        scan_results = {
            "target_path": target_path,
            "scan_time": time.time(),
            "components": components,
        }

        # 保存到数据库
        try:
            db_scan_id = store.save_scan(
                target_path=target_path,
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
            scan_status[scan_id]["db_scan_id"] = db_scan_id
        except Exception:
            pass

        # 生成报告
        report = json_report_gen.generate_report(scan_results, cve_results)
        scan_status[scan_id]["report"] = report
        scan_status[scan_id]["scan_results"] = scan_results
        scan_status[scan_id]["cve_results"] = cve_results

        scan_status[scan_id]["status"] = "completed"
        scan_status[scan_id]["end_time"] = time.time()

    except Exception as e:
        scan_status[scan_id]["status"] = "failed"
        scan_status[scan_id]["error"] = str(e)
        scan_status[scan_id]["end_time"] = time.time()


@app.get("/report/{scan_id}")
async def get_report(scan_id: str):
    """
    获取扫描结果的 JSON 报告
    """
    if scan_id not in scan_status:
        # 尝试从数据库加载
        try:
            db_scan = store.get_scan(int(scan_id))
            if db_scan:
                # 从数据库记录重建报告
                return JSONResponse(content={
                    "scan_id": scan_id,
                    "status": "completed",
                    "report": build_report_from_db(db_scan),
                })
        except Exception:
            pass

        raise HTTPException(status_code=404, detail=f"扫描记录不存在: {scan_id}")

    status = scan_status[scan_id]
    if status.get("status") == "running":
        return JSONResponse(content={
            "scan_id": scan_id,
            "status": "running",
            "message": "扫描进行中",
        })

    if status.get("status") == "failed":
        raise HTTPException(status_code=500, detail=f"扫描失败: {status.get('error')}")

    return JSONResponse(content={
        "scan_id": scan_id,
        "status": "completed",
        "report": status.get("report", {}),
    })


@app.get("/reports/{scan_id}/json")
async def get_report_json(scan_id: str):
    """
    获取扫描结果的 JSON 格式报告（显式端点）
    """
    if scan_id not in scan_status:
        # 尝试从数据库加载
        try:
            db_scan = store.get_scan(int(scan_id))
            if db_scan:
                return JSONResponse(content={
                    "scan_id": scan_id,
                    "status": "completed",
                    "report": build_report_from_db(db_scan),
                })
        except Exception:
            pass

        raise HTTPException(status_code=404, detail=f"扫描记录不存在: {scan_id}")

    status = scan_status[scan_id]
    if status.get("status") == "running":
        return JSONResponse(content={
            "scan_id": scan_id,
            "status": "running",
            "message": "扫描进行中",
        })

    if status.get("status") == "failed":
        raise HTTPException(status_code=500, detail=f"扫描失败: {status.get('error')}")

    return JSONResponse(content={
        "scan_id": scan_id,
        "status": "completed",
        "report": status.get("report", {}),
    })


@app.get("/reports/{scan_id}/html")
async def get_report_html(scan_id: str):
    """
    获取扫描结果的 HTML 格式报告
    """
    if scan_id not in scan_status:
        raise HTTPException(status_code=404, detail=f"扫描记录不存在: {scan_id}")

    status = scan_status[scan_id]
    if status.get("status") == "running":
        return JSONResponse(content={
            "scan_id": scan_id,
            "status": "running",
            "message": "扫描进行中",
        })

    if status.get("status") == "failed":
        raise HTTPException(status_code=500, detail=f"扫描失败: {status.get('error')}")

    scan_results = status.get("scan_results", {})
    cve_results = status.get("cve_results", {})

    if not scan_results or not cve_results:
        raise HTTPException(status_code=404, detail="扫描结果不存在")

    # 生成 HTML 报告
    html_content = html_report_gen.render(scan_results, cve_results)

    return HTMLResponse(content=html_content)


@app.get("/cve/{package_name}/{version}")
async def get_cve_details(package_name: str, version: str, ecosystem: str = "npm"):
    """
    直接查询单个组件的 CVE 信息

    Args:
        package_name: 包名
        version: 版本号
        ecosystem: 生态系统类型（默认 npm）
    """
    # 先检查缓存
    cached = store.get_cached(package_name, version, ecosystem)
    if cached is not None:
        return JSONResponse(content={
            "package": package_name,
            "version": version,
            "ecosystem": ecosystem,
            "source": "cache",
            "vulnerabilities": cached,
        })

    # 查询 CVE
    result = cve_matcher.match_single(package_name, version, ecosystem)

    # 缓存结果
    if result.get("vulnerabilities"):
        store.cache_cve_lookup(
            package_name,
            version,
            ecosystem,
            result["vulnerabilities"],
        )

    return JSONResponse(content={
        "package": package_name,
        "version": version,
        "ecosystem": ecosystem,
        "source": "live",
        "risk_level": result.get("risk_level", "None"),
        "cvss_score": result.get("cvss_score"),
        "vulnerabilities": result.get("vulnerabilities", []),
        "error": result.get("error"),
    })


@app.get("/history")
async def get_scan_history(limit: int = 10):
    """
    获取历史扫描记录列表

    Args:
        limit: 返回记录数量（默认 10，最大 100）
    """
    if limit < 1:
        limit = 1
    elif limit > 100:
        limit = 100

    try:
        scans = store.list_scans(limit)
    except Exception:
        scans = []

    return JSONResponse(content={
        "total": len(scans),
        "scans": [
            {
                "scan_id": scan.get("id"),
                "scan_time": scan.get("scan_time"),
                "target_path": scan.get("target_path"),
                "component_count": scan.get("component_count", 0),
                "cve_count": scan.get("cve_count", 0),
                "risk_summary": parse_risk_summary(scan.get("risk_summary")),
            }
            for scan in scans
        ],
    })


def parse_risk_summary(risk_str: Optional[str]) -> Dict[str, int]:
    """解析风险摘要字符串为字典"""
    if not risk_str:
        return {"critical": 0, "high": 0, "medium": 0, "low": 0}
    try:
        import ast
        return ast.literal_eval(risk_str)
    except Exception:
        return {"critical": 0, "high": 0, "medium": 0, "low": 0}


@app.get("/sbom/{scan_id}")
async def get_sbom(scan_id: str):
    """
    获取 SBOM 草稿
    """
    if scan_id not in scan_status:
        raise HTTPException(status_code=404, detail=f"扫描记录不存在: {scan_id}")

    status = scan_status[scan_id]
    if status.get("status") != "completed":
        raise HTTPException(status_code=400, detail="扫描未完成")

    scan_results = status.get("scan_results", {})
    components = scan_results.get("components", [])

    # 生成 SBOM
    sbom = sbom_generator.generate_sbom(components)

    return JSONResponse(content={
        "scan_id": scan_id,
        "sbom": sbom,
    })


@app.get("/contract/{scan_id}")
async def get_contract(scan_id: str):
    """
    获取合同附件草稿
    """
    if scan_id not in scan_status:
        raise HTTPException(status_code=404, detail=f"扫描记录不存在: {scan_id}")

    status = scan_status[scan_id]
    if status.get("status") != "completed":
        raise HTTPException(status_code=400, detail="扫描未完成")

    cve_results = status.get("cve_results", {})
    risk_report = cve_matcher.build_risk_report(cve_results)

    # 生成合同条款
    contract_text = contract_generator.generate_attachment(risk_report)

    return JSONResponse(content={
        "scan_id": scan_id,
        "contract": contract_text,
    })


def build_report_from_db(db_scan: Dict[str, Any]) -> Dict[str, Any]:
    """
    从数据库记录构建报告

    Args:
        db_scan: 数据库扫描记录

    Returns:
        报告字典
    """
    components = db_scan.get("components", [])

    return {
        "scan_summary": {
            "target_path": db_scan.get("target_path", ""),
            "scan_time": db_scan.get("scan_time", 0),
            "total_components": db_scan.get("component_count", 0),
            "components_with_vulnerabilities": db_scan.get("cve_count", 0),
        },
        "components": components,
    }


@app.on_event("startup")
async def startup_event():
    """应用启动时初始化数据库"""
    try:
        store.init_db()
    except Exception as e:
        print(f"数据库初始化警告: {e}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)