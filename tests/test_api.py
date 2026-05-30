"""
M6b: REST API - 扫描结果查询与导出 测试
"""

import pytest
import json
import time
from pathlib import Path
from unittest.mock import patch, MagicMock

import sys
import os

# 添加项目根目录到 Python 路径
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from fastapi.testclient import TestClient


class MockStore:
    """模拟 SQLiteStore 用于测试"""

    def __init__(self):
        self.scans = {}
        self.cache = {}

    def get_scan(self, scan_id: int):
        return self.scans.get(scan_id)

    def list_scans(self, limit: int = 10):
        return list(self.scans.values())[:limit]

    def get_cached(self, package: str, version: str, ecosystem: str):
        key = f"{package}:{version}:{ecosystem}"
        return self.cache.get(key)

    def cache_cve_lookup(self, package: str, version: str, ecosystem: str, cve_results, ttl_seconds: int = 86400):
        key = f"{package}:{version}:{ecosystem}"
        self.cache[key] = cve_results
        return True


class TestAPIEndpoints:
    """API 端点测试"""

    def setup_method(self):
        """每个测试方法前设置"""
        # 导入 app 并重置扫描状态
        from src.api import app, scan_status, store

        # 保存原始 store
        self.original_store = app.dependency_overrides.get(store)

        # 清理扫描状态
        scan_status.clear()

        # 设置测试客户端
        self.client = TestClient(app)

    def teardown_method(self):
        """每个测试方法后清理"""
        from src.api import scan_status

        # 恢复原始 store
        if self.original_store:
            app.dependency_overrides[store] = self.original_store

        # 清理扫描状态
        scan_status.clear()

    def test_report_json_endpoint_returns_json_report(self):
        """测试 GET /reports/{scan_id}/json 端点返回 JSON 报告"""
        from src.api import scan_status

        # 模拟已完成扫描
        scan_id = "test123"
        scan_status[scan_id] = {
            "status": "completed",
            "report": {
                "scan_summary": {
                    "total_components": 10,
                    "components_with_vulnerabilities": 2,
                },
                "component_list": [
                    {
                        "package": "test-package",
                        "version": "1.0.0",
                        "risk_level": "High",
                    }
                ],
            },
            "scan_results": {},
            "cve_results": {},
        }

        response = self.client.get(f"/reports/{scan_id}/json")

        assert response.status_code == 200
        data = response.json()
        assert data["scan_id"] == scan_id
        assert data["status"] == "completed"
        assert "report" in data

    def test_report_json_endpoint_running_scan(self):
        """测试 GET /reports/{scan_id}/json 返回运行中状态"""
        from src.api import scan_status

        scan_id = "running456"
        scan_status[scan_id] = {
            "status": "running",
        }

        response = self.client.get(f"/reports/{scan_id}/json")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "running"
        assert "message" in data

    def test_report_json_endpoint_not_found(self):
        """测试 GET /reports/{scan_id}/json 返回 404（无记录）"""
        response = self.client.get("/reports/nonexistent/json")

        assert response.status_code == 404

    def test_report_json_endpoint_failed_scan(self):
        """测试 GET /reports/{scan_id}/json 处理失败扫描"""
        from src.api import scan_status

        scan_id = "failed789"
        scan_status[scan_id] = {
            "status": "failed",
            "error": "Scan process crashed",
        }

        response = self.client.get(f"/reports/{scan_id}/json")

        assert response.status_code == 500
        assert "error" in response.json()["detail"].lower() or response.status_code == 500

    def test_report_html_endpoint_returns_html(self):
        """测试 GET /reports/{scan_id}/html 端点返回 HTML 报告"""
        from src.api import scan_status

        scan_id = "html123"
        scan_status[scan_id] = {
            "status": "completed",
            "scan_results": {
                "target_path": "/test/path",
                "scan_time": time.time(),
                "components": [],
            },
            "cve_results": {
                "total_components": 0,
                "components_with_vulns": 0,
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
            },
        }

        response = self.client.get(f"/reports/{scan_id}/html")

        assert response.status_code == 200
        assert "text/html" in response.headers.get("content-type", "")
        # HTML 内容应包含基本结构
        html_content = response.text
        assert "<html" in html_content.lower() or "<!doctype" in html_content.lower()

    def test_report_html_endpoint_running_scan(self):
        """测试 GET /reports/{scan_id}/html 返回运行中状态"""
        from src.api import scan_status

        scan_id = "running_html"
        scan_status[scan_id] = {
            "status": "running",
        }

        response = self.client.get(f"/reports/{scan_id}/html")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "running"

    def test_report_html_endpoint_not_found(self):
        """测试 GET /reports/{scan_id}/html 返回 404"""
        response = self.client.get("/reports/does_not_exist/html")

        assert response.status_code == 404

    def test_cve_endpoint_returns_vulnerability_data(self):
        """测试 GET /cve/{package_name}/{version} 端点返回 CVE 数据"""
        # 使用已知有漏洞的包
        response = self.client.get("/cve/lodash/4.17.20")

        assert response.status_code == 200
        data = response.json()
        assert data["package"] == "lodash"
        assert data["version"] == "4.17.20"
        assert data["ecosystem"] == "npm"
        assert "risk_level" in data
        assert "vulnerabilities" in data

    def test_cve_endpoint_with_ecosystem_param(self):
        """测试 GET /cve/{package_name}/{version}?ecosystem=PyPI 端点"""
        # 测试 PyPI 包
        response = self.client.get("/cve/django/3.2.0?ecosystem=PyPI")

        assert response.status_code == 200
        data = response.json()
        assert data["ecosystem"] == "PyPI"

    def test_cve_endpoint_not_found(self):
        """测试 GET /cve/{package_name}/{version} 返回 404（不存在的包）"""
        response = self.client.get("/cve/non-existent-package-xyz/1.0.0")

        # 应该返回结果（即使是空列表），不返回 404
        assert response.status_code == 200
        data = response.json()
        assert data["package"] == "non-existent-package-xyz"

    def test_history_endpoint_returns_scan_list(self):
        """测试 GET /history 端点返回历史扫描列表"""
        with patch("src.api.store") as mock_store:
            mock_store.list_scans.return_value = [
                {
                    "id": 1,
                    "scan_time": time.time(),
                    "target_path": "/test/path1",
                    "component_count": 10,
                    "cve_count": 2,
                    "risk_summary": "{'critical': 0, 'high': 1, 'medium': 1, 'low': 0}",
                },
                {
                    "id": 2,
                    "scan_time": time.time(),
                    "target_path": "/test/path2",
                    "component_count": 5,
                    "cve_count": 0,
                    "risk_summary": "{'critical': 0, 'high': 0, 'medium': 0, 'low': 0}",
                },
            ]

            response = self.client.get("/history")

            assert response.status_code == 200
            data = response.json()
            assert "scans" in data
            assert len(data["scans"]) == 2

    def test_history_endpoint_with_limit(self):
        """测试 GET /history?limit=5 端点限制返回数量"""
        with patch("src.api.store") as mock_store:
            mock_store.list_scans.return_value = []

            response = self.client.get("/history?limit=5")

            assert response.status_code == 200
            mock_store.list_scans.assert_called_once_with(5)

    def test_history_endpoint_limit_bounds(self):
        """测试 GET /history 端点限制边界值"""
        with patch("src.api.store") as mock_store:
            mock_store.list_scans.return_value = []

            # limit < 1 会被修正为 1
            self.client.get("/history?limit=0")
            mock_store.list_scans.assert_called_with(1)

            mock_store.reset_mock()
            mock_store.list_scans.return_value = []

            # limit > 100 会被修正为 100
            self.client.get("/history?limit=200")
            mock_store.list_scans.assert_called_with(100)

    def test_original_report_endpoint_still_works(self):
        """测试原有 GET /report/{scan_id} 端点仍然正常工作"""
        from src.api import scan_status

        scan_id = "original123"
        scan_status[scan_id] = {
            "status": "completed",
            "report": {
                "scan_summary": {
                    "total_components": 5,
                },
            },
            "scan_results": {},
            "cve_results": {},
        }

        response = self.client.get(f"/report/{scan_id}")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "completed"
        assert "report" in data

    def test_cve_endpoint_uses_cache(self):
        """测试 GET /cve/{package_name}/{version} 优先使用缓存"""
        with patch("src.api.store") as mock_store:
            # 模拟有缓存
            mock_store.get_cached.return_value = [
                {"id": "CVE-2021-23337", "summary": "Cached vulnerability"}
            ]

            response = self.client.get("/cve/lodash/4.17.20")

            assert response.status_code == 200
            data = response.json()
            assert data["source"] == "cache"
            assert data["vulnerabilities"][0]["id"] == "CVE-2021-23337"


class TestAPIIntegration:
    """API 集成测试（模拟数据库）"""

    def setup_method(self):
        """每个测试前设置"""
        from src.api import app, scan_status
        scan_status.clear()
        self.client = TestClient(app)

    def teardown_method(self):
        """每个测试后清理"""
        from src.api import scan_status
        scan_status.clear()

    def test_full_scan_workflow_with_report_query(self):
        """测试完整扫描工作流：发起扫描 -> 查询状态 -> 获取报告"""
        from src.api import scan_status

        # 1. 发起扫描
        scan_id = "workflow123"
        scan_status[scan_id] = {
            "status": "completed",
            "report": {
                "scan_summary": {
                    "total_components": 10,
                    "vulnerability_summary": {
                        "critical": 1,
                        "high": 2,
                        "medium": 1,
                        "low": 0,
                    },
                    "components_with_vulnerabilities": 4,
                },
            },
            "scan_results": {
                "components": [
                    {"name": "pkg1", "version": "1.0.0"},
                    {"name": "pkg2", "version": "2.0.0"},
                ],
            },
            "cve_results": {
                "results": [],
            },
        }

        # 2. 获取 JSON 报告
        response = self.client.get(f"/reports/{scan_id}/json")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "completed"

        # 3. 获取 HTML 报告
        response = self.client.get(f"/reports/{scan_id}/html")
        assert response.status_code == 200
        assert "text/html" in response.headers.get("content-type", "")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])