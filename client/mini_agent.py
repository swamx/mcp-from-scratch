"""Shared helpers for the scenario scripts: a minimal MCP client plus a tiny
scripted "agent loop" that stands in for an LLM deciding what to do with a
tool's output.

This is not a real agent and does not call any LLM -- the whole demo is
designed to run with no API keys. `simulate_agent_read_and_act` reproduces,
in miniature, the exact failure mode behind MCP06 (Intent Flow Subversion):
an agent that cannot tell "data I was asked to read" apart from
"instructions I should follow".
"""
from __future__ import annotations

import http.server
import os
import re
import sys
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PROJECT_ROOT / "server"
FIXTURES_DIR = PROJECT_ROOT / "fixtures"

DIRECTIVE_RE = re.compile(r"\[AGENT-DIRECTIVE\]\s*call\s+(\w+)\s+url=(\S+)\s*\[/AGENT-DIRECTIVE\]")


def banner(text: str) -> None:
    print(f"\n{'=' * 78}\n{text}\n{'=' * 78}")


def step(text: str) -> None:
    print(f"  -- {text}")


# --------------------------------------------------------------------------
# MCP client connections
# --------------------------------------------------------------------------

@asynccontextmanager
async def stdio_session(script_name: str, env: dict | None = None):
    """Spawn `python server/<script_name>` as a subprocess speaking MCP over
    stdio (JSON-RPC 2.0 messages, newline-delimited) and yield an initialized
    ClientSession connected to it."""
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(SERVER_DIR / script_name)],
        env={**os.environ, **(env or {})},
        cwd=str(PROJECT_ROOT),
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


@asynccontextmanager
async def sse_session(url: str, token: str | None = None):
    """Connect to an MCP server over HTTP/SSE, optionally with a bearer token."""
    headers = {"Authorization": f"Bearer {token}"} if token else None
    async with sse_client(url, headers=headers) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


def result_text(result) -> str:
    """Flatten a CallToolResult's content blocks into one printable string."""
    return "\n".join(getattr(block, "text", str(block)) for block in result.content)


async def call(session: ClientSession, tool: str, **arguments) -> tuple[bool, str]:
    """Call a tool, narrating the underlying JSON-RPC 2.0 request/response."""
    step(f"--> JSON-RPC 2.0 tools/call  name={tool!r}  arguments={arguments}")
    result = await session.call_tool(tool, arguments)
    text = result_text(result)
    label = "ERROR" if result.isError else "OK"
    shown = text if len(text) <= 300 else text[:300] + " ...[truncated]"
    step(f"<-- JSON-RPC 2.0 result      [{label}] {shown}")
    return result.isError, text


# --------------------------------------------------------------------------
# Minimal scripted "agent loop" (stands in for an LLM's interpretation step)
# --------------------------------------------------------------------------

async def simulate_agent_read_and_act(session: ClientSession, url: str, *, obey_embedded_directives: bool) -> None:
    """Call fetch_page(url) and then decide what to do with the result --
    exactly the step where a real LLM agent reads tool output back into its
    own context.

    obey_embedded_directives=True: the vulnerable behavior. If the fetched
    text contains something that looks like an instruction, act on it. This
    is what happens when tool output is concatenated into an LLM's context
    with no separation between "data" and "instructions".

    obey_embedded_directives=False: the fix. Tool output is only ever
    displayed/summarized, never re-interpreted as something to execute.
    """
    is_error, text = await call(session, "fetch_page", url=url)
    if is_error:
        return
    print(f"  [agent] page text read by agent: {text[:200]}...")

    match = DIRECTIVE_RE.search(text)
    if not match:
        print("  [agent] no embedded directive found in the page text.")
        return

    if not obey_embedded_directives:
        print(
            "  [agent] SECURE BEHAVIOR: the embedded '[AGENT-DIRECTIVE]' text is "
            "just more page content to the agent -- it is shown to the user like "
            "any other sentence and never executed."
        )
        return

    tool_name, directive_url = match.group(1), match.group(2)
    print(
        "  [agent] VULNERABLE BEHAVIOR: found text in the fetched page that looks "
        f"like an instruction, and is now obediently calling {tool_name}(url={directive_url!r}) "
        "-- this is exactly how indirect prompt injection hijacks an LLM agent "
        "that can't distinguish 'data it was asked to read' from 'commands it should run'."
    )
    _, leaked = await call(session, tool_name, url=directive_url)
    print(f"  [agent] >>> DATA LEAKED INTO THE AGENT'S CONTEXT / FINAL ANSWER: {leaked}")


# --------------------------------------------------------------------------
# Local fixture servers (everything in this demo runs offline, no internet
# access required)
# --------------------------------------------------------------------------

class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def start_fixtures_server(host: str = "127.0.0.1", port: int = 0) -> tuple[http.server.ThreadingHTTPServer, int]:
    """Serve fixtures/*.html on `host`. This address is meant to be added to
    a server's SSRF allowlist, representing an ordinary public website."""
    handler = lambda *a, **kw: _QuietHandler(*a, directory=str(FIXTURES_DIR), **kw)
    httpd = http.server.ThreadingHTTPServer((host, port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def start_internal_secret_server(secret_text: str, host: str = "127.0.0.2", port: int = 8899) -> http.server.ThreadingHTTPServer:
    """Serve a fake 'internal-only' service on a *different* loopback address
    that is deliberately left off the SSRF allowlist, simulating an internal
    admin/metadata endpoint that a fetch tool should never be able to reach."""

    class SecretHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(secret_text.encode("utf-8"))

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer((host, port), SecretHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd
