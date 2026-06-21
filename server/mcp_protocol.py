"""A minimal, from-scratch implementation of just enough of the Model
Context Protocol to run this demo. No `mcp` package, no FastMCP -- every
piece of "magic" a real MCP SDK does for you is written out by hand here,
so it's visible:

  - JSON-RPC 2.0 message framing
  - turning a Python function's type hints into a JSON Schema
  - the initialize / tools-list / tools-call dispatch
  - two transports: newline-delimited JSON over stdio, and a plain HTTP
    JSON-RPC endpoint

Real MCP's HTTP transport uses Server-Sent Events for server-initiated
push. None of this demo's tools need that (every call is a simple
request/response), so `run_http` below uses a plain `POST /rpc` endpoint
instead of implementing SSE framing -- a deliberate simplification, not an
oversight. The JSON-RPC message shapes, method names, and stdio framing
are otherwise the same as the real protocol.

This module is the SERVER side: register tools, then serve them.
"""
from __future__ import annotations

import inspect
import json
import sys
import typing
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

PROTOCOL_VERSION = "2024-11-05"

# JSON-RPC 2.0 reserved error codes -- https://www.jsonrpc.org/specification
PARSE_ERROR = -32700
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602


class RpcError(Exception):
    """A protocol-level JSON-RPC error (bad method, bad params shape) --
    distinct from a tool *execution* failure, which is reported as a
    normal, successful JSON-RPC result with isError=True instead (that's
    what lets a calling agent see *why* a tool call failed)."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _json_schema_for_type(py_type: Any) -> dict:
    """Map a Python type annotation to a small JSON Schema fragment -- a
    hand-written version of what FastMCP/Pydantic normally do for you."""
    origin = typing.get_origin(py_type)
    if origin is typing.Union:  # covers Optional[X] == Union[X, None]
        inner = [a for a in typing.get_args(py_type) if a is not type(None)]
        return _json_schema_for_type(inner[0]) if inner else {}
    if py_type is str:
        return {"type": "string"}
    if py_type is int:
        return {"type": "integer"}
    if py_type is float:
        return {"type": "number"}
    if py_type is bool:
        return {"type": "boolean"}
    if origin is list:
        (item_type,) = typing.get_args(py_type) or (str,)
        return {"type": "array", "items": _json_schema_for_type(item_type)}
    return {"type": "string"}  # fallback for anything else


def _is_optional(py_type: Any, default: Any) -> bool:
    if default is not inspect.Parameter.empty:
        return True
    return typing.get_origin(py_type) is typing.Union and type(None) in typing.get_args(py_type)


def _input_schema_for(func: Callable) -> dict:
    """Derive a JSON Schema object for a tool's parameters straight from
    its type hints -- this is exactly the introspection a real MCP SDK
    does so the model can be told what arguments a tool accepts."""
    hints = typing.get_type_hints(func)
    properties: dict[str, dict] = {}
    required: list[str] = []
    for param_name, param in inspect.signature(func).parameters.items():
        py_type = hints.get(param_name, str)
        properties[param_name] = _json_schema_for_type(py_type)
        if not _is_optional(py_type, param.default):
            required.append(param_name)
    return {"type": "object", "properties": properties, "required": required}


@dataclass
class _Tool:
    name: str
    description: str
    handler: Callable
    input_schema: dict = field(default_factory=dict)


class MCPServer:
    """Bare-bones MCP server: register tools with `@server.tool()`, then
    call `run_stdio()` or `run_http()`. Implements exactly the subset of
    the spec this demo exercises: initialize, notifications/initialized,
    tools/list, tools/call."""

    def __init__(self, name: str, version: str = "0.1.0"):
        self.name = name
        self.version = version
        self.tools: dict[str, _Tool] = {}

    def tool(self, name: str | None = None, description: str | None = None):
        """Decorator: register a plain Python function as an MCP tool. The
        function's docstring becomes the tool description an LLM sees
        (unless overridden), and its type hints become the JSON Schema."""

        def decorator(func: Callable) -> Callable:
            tool_name = name or func.__name__
            doc = description if description is not None else (inspect.getdoc(func) or "")
            self.tools[tool_name] = _Tool(
                name=tool_name,
                description=doc,
                handler=func,
                input_schema=_input_schema_for(func),
            )
            return func

        return decorator

    # -- turning a tool's return value into MCP "content" -----------------

    @staticmethod
    def _result_to_content(value: Any) -> list[dict]:
        if isinstance(value, list):
            items = [{"type": "text", "text": str(item)} for item in value]
            return items or [{"type": "text", "text": ""}]
        if isinstance(value, dict):
            return [{"type": "text", "text": json.dumps(value, indent=2)}]
        return [{"type": "text", "text": str(value)}]

    def _call_tool(self, params: dict) -> dict:
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        tool = self.tools.get(tool_name)
        if tool is None:
            raise RpcError(INVALID_PARAMS, f"Unknown tool: {tool_name!r}")
        try:
            result = tool.handler(**arguments)
            return {"content": self._result_to_content(result), "isError": False}
        except Exception as exc:
            message = f"Error executing tool {tool_name}: {exc}"
            return {"content": [{"type": "text", "text": message}], "isError": True}

    # -- JSON-RPC method dispatch ------------------------------------------

    def handle(self, request: dict) -> dict | None:
        """Handle one parsed JSON-RPC request/notification. Returns the
        JSON-RPC response dict, or None for notifications (no response)."""
        method = request.get("method")
        msg_id = request.get("id")
        params = request.get("params") or {}

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": self.name, "version": self.version},
                }
            elif method == "notifications/initialized":
                return None
            elif method == "tools/list":
                result = {
                    "tools": [
                        {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
                        for t in self.tools.values()
                    ]
                }
            elif method == "tools/call":
                result = self._call_tool(params)
            else:
                raise RpcError(METHOD_NOT_FOUND, f"Unknown method: {method!r}")
        except RpcError as exc:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": exc.code, "message": exc.message}}

        if msg_id is None:  # the request was actually a notification
            return None
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    # -- stdio transport: newline-delimited JSON-RPC ----------------------

    def run_stdio(self) -> None:
        """Serve over stdio: one JSON-RPC message per line in on stdin, one
        per line back out on stdout. Never print anything else to stdout --
        that would corrupt the message stream. Use stderr for logging."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": PARSE_ERROR, "message": "Invalid JSON"}}
            else:
                response = self.handle(request)
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()

    # -- HTTP transport: plain JSON-RPC over POST, no SSE ------------------

    def run_http(
        self,
        host: str = "127.0.0.1",
        port: int = 8000,
        auth_check: Callable[[Any], bool] | None = None,
    ) -> None:
        """Serve over HTTP: POST a JSON-RPC request body to /rpc, get a
        JSON-RPC response body back. `auth_check`, if given, is called with
        the request headers before the body is even parsed; returning False
        sends back 401 and never reaches tool dispatch at all."""
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                if self.path != "/rpc":
                    self.send_response(404)
                    self.end_headers()
                    return
                if auth_check is not None and not auth_check(self.headers):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length)
                try:
                    request = json.loads(raw)
                except json.JSONDecodeError:
                    response = {"jsonrpc": "2.0", "id": None, "error": {"code": PARSE_ERROR, "message": "Invalid JSON"}}
                else:
                    response = server_self.handle(request)
                    if response is None:
                        response = {"jsonrpc": "2.0", "id": request.get("id"), "result": None}
                self._send_json(200, response)

            def _send_json(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = ThreadingHTTPServer((host, port), Handler)
        httpd.serve_forever()
