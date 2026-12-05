"""In-process HTTP between services: route by hostname to ASGI apps.

Tests and the test-drive run the whole mesh (auth server, tenant, three agents) in one process
but every call is still a real HTTP request through httpx - headers, status codes, SSE
streams, auth - so the same code runs unchanged against separate servers (`workmesh serve`).
"""

from __future__ import annotations

import httpx


class MeshTransport(httpx.AsyncBaseTransport):
    def __init__(self, apps: dict | None = None) -> None:
        self.apps: dict[str, httpx.ASGITransport] = {}
        for host, app in (apps or {}).items():
            self.add(host, app)

    def add(self, host: str, app) -> None:
        self.apps[host] = httpx.ASGITransport(app=app)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        transport = self.apps.get(request.url.host)
        if transport is None:
            raise httpx.ConnectError(f"no service at {request.url.host}", request=request)
        return await transport.handle_async_request(request)
