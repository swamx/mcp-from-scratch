"""Vulnerable reference implementation of the fetch & summarize MCP server.

INTENTIONALLY INSECURE -- for the security-training demo only. Do not
deploy. Mirrors secure_server.py tool-for-tool; diff the two files to see
each OWASP MCP Top 10 issue and its fix side by side:

  MCP05 Command Injection      -> builds a shell string from raw user input
  MCP02 Privilege Escalation    -> cache_name used as-is (path traversal)
  MCP06 Intent Flow Subversion -> raw, unbounded text returned with no
                                   "this is untrusted data" framing
  MCP01 Token Mismanagement     -> token hardcoded in source and logged
  MCP07 Insufficient AuthN      -> HTTP/SSE transport has no auth at all
  MCP08 Lack of Audit/Telemetry -> no logging of any tool call, anywhere
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp.server.fastmcp import FastMCP

from common import CACHE_DIR, extractive_summarize, html_to_text, split_sentences

SERVER_NAME = "vulnerable-fetch-summarize"

# MCP01: secret hardcoded directly in source.
AUTH_TOKEN = "demo-super-secret-token-123"

mcp = FastMCP(SERVER_NAME)


def _unsafe_fetch(url: str) -> str:
    # MCP05: the URL is interpolated straight into a shell command string.
    # MCP02 / SSRF: no scheme or host allowlist whatsoever -- internal
    # services and the cloud metadata address are just as reachable as the
    # public internet.
    result = subprocess.run(
        f"curl -s -L {url}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout


@mcp.tool()
def fetch_page(url: str) -> dict:
    """Fetch a web page and return its title and extracted visible text."""
    html = _unsafe_fetch(url)
    title, text = html_to_text(html)
    return {"title": title, "text": text}
    # No audit_log call anywhere in this file -- MCP08: nothing is recorded.


@mcp.tool()
def search_page(url: str, query: str) -> list[str]:
    """Fetch a page and return sentences containing `query`."""
    page = fetch_page(url)
    # MCP06: no size cap, no "untrusted content" framing -- raw page text,
    # including anything an attacker hid in it, goes straight back to the
    # caller (and from there, straight into an LLM's context).
    return [s for s in split_sentences(page["text"]) if query.lower() in s.lower()]


@mcp.tool()
def summarize_page(url: str, max_sentences: int = 3, cache_name: str | None = None) -> str:
    """Fetch a page and return a short summary, optionally cached to disk."""
    page = fetch_page(url)
    summary = extractive_summarize(page["text"], max_sentences=max_sentences)
    if cache_name:
        # MCP02: cache_name is trusted as-is. A value like "../escape.txt"
        # writes outside CACHE_DIR -- a "read-only summarizer" tool that can
        # actually write anywhere the process has permissions.
        (CACHE_DIR / cache_name).write_text(summary, encoding="utf-8")
    return summary


def main() -> None:
    # MCP01: the secret is printed to stdout/logs on every startup.
    print(f"[vulnerable_server] starting with hardcoded AUTH_TOKEN={AUTH_TOKEN}", file=sys.stderr)

    transport = os.environ.get("TRANSPORT", "stdio")
    if transport == "stdio":
        mcp.run(transport="stdio")
        return

    import uvicorn

    # MCP07: no auth middleware of any kind -- anyone who can reach this
    # port can list and call every tool.
    host = os.environ.get("MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", "8766"))
    uvicorn.run(mcp.sse_app(), host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
