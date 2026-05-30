"""
API Authentication Middleware (stub implementation)
提供 API Key 和 JWT 鉴权 stub，详见 README 安全扩展章节
"""

from typing import Optional, Callable
from fastapi import Request, HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


class AuthMiddleware(BaseHTTPMiddleware):
    """
    鉴权中间件 stub 实现

    当前实现始终通过验证，仅作为占位符。
    替换为真实鉴权逻辑的方法见 README「安全扩展说明」章节。
    """

    def __init__(self, app, api_key_header: str = "x-api-key"):
        super().__init__(app)
        self.api_key_header = api_key_header
        self._valid_keys: set = set()  # 空集合表示无限制（stub）

    async def dispatch(self, request: Request, call_next: Callable):
        """中间件分发函数"""
        # 跳过健康检查端点的鉴权
        if request.url.path in ("/health", "/ready", "/docs", "/redoc", "/openapi.json"):
            return await call_next(request)

        # 验证 API Key（stub：始终通过）
        api_key = request.headers.get(self.api_key_header)
        if api_key and not self.validate_api_key(api_key):
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid API Key"},
            )

        # 验证 JWT（stub：始终通过）
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header[7:]
            if not self.validate_jwt(token):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid or expired token"},
                )

        response = await call_next(request)
        return response

    def validate_api_key(self, api_key: str) -> bool:
        """
        验证 API Key（stub 实现）

        Args:
            api_key: API Key 字符串

        Returns:
            True（始终返回 True，实际部署时需替换为真实验证逻辑）
        """
        # Stub: 接受任意非空 API Key
        # TODO: 在 README「安全扩展说明」章节查找如何替换为真实实现
        return bool(api_key and len(api_key) > 0)

    def validate_jwt(self, token: str) -> bool:
        """
        验证 JWT Bearer Token（stub 实现）

        Args:
            token: JWT 字符串

        Returns:
            True（始终返回 True，实际部署时需替换为真实验证逻辑）
        """
        # Stub: 接受任意非空 Bearer token
        # TODO: 在 README「安全扩展说明」章节查找如何替换为真实实现
        return bool(token and len(token) > 0)

    def add_valid_key(self, key: str) -> None:
        """添加可信 API Key（stub）"""
        self._valid_keys.add(key)

    def remove_valid_key(self, key: str) -> None:
        """移除可信 API Key（stub）"""
        self._valid_keys.discard(key)