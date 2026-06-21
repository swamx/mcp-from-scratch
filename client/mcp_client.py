"""A minimal, from-scratch MCP CLIENT implementation. No `mcp` package.

Speaks the same tiny JSON-RPC 2.0 subset as server/mcp_protocol.py, either
to a subprocess over stdio, or to an HTTP server's plain `POST /rpc`
endpoint (this demo's simplified stand-in for the real spec's Streamable
HTTP/SSE transport -- see the note at the top of mcp_protocol.py).
"""
from __future__ import annotations

import itertools
import json
import subprocess
from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class TextContent:
    text: str


@dataclass
class CallToolResult:
    content: list[TextContent]
    isError: bool


@dataclass
class ToolInfo:
    name: str
    description: str
    inputSchema: dict


class RpcTransportError(Exception):
    """Raised for both JSON-RPC protocol-level errors and transport-level
    failures (connection refused, non-2xx HTTP status, closed pipe, ...)."""


def _to_call_result(result: dict) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(text=block["text"]) for block in result["content"]],
        isError=result["isError"],
    )


class _BaseSession:
    """Shared request-building logic for both transports."""

    def __init__(self):
        self._ids = itertools.count(1)

    def _next_id(self) -> int:
        return next(self._ids)

    def initialize(self) -> None:
        self._request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mini-agent", "version": "0.1.0"},
            },
        )
        self._notify("notifications/initialized")

    def list_tools(self) -> list[ToolInfo]:
        result = self._request("tools/list")
        return [ToolInfo(**t) for t in result["tools"]]

    def call_tool(self, name: str, arguments: dict) -> CallToolResult:
        result = self._request("tools/call", {"name": name, "arguments": arguments})
        return _to_call_result(result)

    def _request(self, method: str, params: dict | None = None) -> Any:
        raise NotImplementedError

    def _notify(self, method: str, params: dict | None = None) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass


class StdioSession(_BaseSession):
    """Spawns a server subprocess and talks JSON-RPC 2.0 over its stdio."""

    def __init__(self, command: list[str], env: dict | None = None, cwd: str | None = None):
        super().__init__()
        self._proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,  # inherited: server-side stderr logging stays visible
            text=True,
            bufsize=1,
            env=env,
            cwd=cwd,
        )

    def _write(self, message: dict) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()

    def _read_response(self) -> dict:
        assert self._proc.stdout is not None
        line = self._proc.stdout.readline()
        if not line:
            raise RpcTransportError("server closed the connection unexpectedly")
        return json.loads(line)

    def _request(self, method: str, params: dict | None = None) -> Any:
        msg_id = self._next_id()
        self._write({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}})
        response = self._read_response()
        if "error" in response:
            raise RpcTransportError(response["error"]["message"])
        return response["result"]

    def _notify(self, method: str, params: dict | None = None) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self) -> None:
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.terminate()
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()


class HttpSession(_BaseSession):
    """Talks the same JSON-RPC subset to an HTTP server's POST /rpc endpoint."""

    def __init__(self, base_url: str, token: str | None = None):
        super().__init__()
        self._base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}

    def _post(self, message: dict) -> httpx.Response:
        return httpx.post(f"{self._base_url}/rpc", json=message, headers=self._headers, timeout=10)

    def _request(self, method: str, params: dict | None = None) -> Any:
        msg_id = self._next_id()
        response = self._post({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}})
        if response.status_code == 401:
            raise RpcTransportError(f"401 Unauthorized: {response.json()}")
        response.raise_for_status()
        body = response.json()
        if "error" in body:
            raise RpcTransportError(body["error"]["message"])
        return body["result"]

    def _notify(self, method: str, params: dict | None = None) -> None:
        response = self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})
        if response.status_code == 401:
            raise RpcTransportError(f"401 Unauthorized: {response.json()}")
        response.raise_for_status()
