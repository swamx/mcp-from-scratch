"""Shared helpers for the scenario scripts: a minimal MCP client plus a tiny
scripted "agent loop" that stands in for an LLM deciding what to do with a
tool's output.

This is not a real agent and does not call any LLM -- the whole demo runs
with no API keys, and (since mcp_client.py is hand-rolled, not the `mcp`
package) with no MCP SDK either. `simulate_agent_read_and_act` reproduces,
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
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_client import HttpSession, StdioSession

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

@contextmanager
def stdio_session(script_name: str, env: dict | None = None):
    """Spawn `python server/<script_name>` as a subprocess speaking our
    hand-rolled MCP-over-stdio (JSON-RPC 2.0, newline-delimited) and yield
    an initialized session connected to it."""
    session = StdioSession(
        command=[sys.executable, str(SERVER_DIR / script_name)],
        env={**os.environ, **(env or {})},
        cwd=str(PROJECT_ROOT),
    )
    session.initialize()
    try:
        yield session
    finally:
        session.close()


@contextmanager
def http_session(base_url: str, token: str | None = None):
    """Connect to an MCP server over our hand-rolled HTTP JSON-RPC
    transport, optionally with a bearer token."""
    session = HttpSession(base_url, token=token)
    session.initialize()
    yield session


def result_text(result) -> str:
    """Flatten a CallToolResult's content blocks into one printable string."""
    return "\n".join(block.text for block in result.content)


def call(session, tool: str, **arguments) -> tuple[bool, str]:
    """Call a tool, narrating the underlying JSON-RPC 2.0 request/response."""
    step(f"--> JSON-RPC 2.0 tools/call  name={tool!r}  arguments={arguments}")
    result = session.call_tool(tool, arguments)
    text = result_text(result)
    label = "ERROR" if result.isError else "OK"
    shown = text if len(text) <= 300 else text[:300] + " ...[truncated]"
    step(f"<-- JSON-RPC 2.0 result      [{label}] {shown}")
    return result.isError, text


# --------------------------------------------------------------------------
# Minimal scripted "agent loop" (stands in for an LLM's interpretation step)
# --------------------------------------------------------------------------

def simulate_agent_read_and_act(session, url: str, *, obey_embedded_directives: bool) -> None:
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
    is_error, text = call(session, "fetch_page", url=url)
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
    _, leaked = call(session, tool_name, url=directive_url)
    print(f"  [agent] >>> DATA LEAKED INTO THE AGENT'S CONTEXT / FINAL ANSWER: {leaked}")


def simulate_two_unrelated_tasks(session, task_a_url: str, task_b_url: str, *, isolate_context: bool) -> None:
    """Run two unrelated tasks (e.g. two different users' requests, handled
    back to back by the same long-lived agent process) and compose a final
    answer for Task B from whatever is sitting in the agent's own context
    buffer -- the in-memory list a real LLM agent would otherwise keep as
    "conversation history" or "scratchpad". This models MCP10 (Context
    Injection & Over-Sharing): the MCP session/transport is not the leak,
    the agent's *own* unscoped state is.

    isolate_context=False: the vulnerable behavior. Task A's fetched content
    (e.g. a private note) stays in the same shared buffer used to answer
    Task B, so it bleeds into an answer about something else entirely.

    isolate_context=True: the fix. The buffer is reset before Task B starts,
    so nothing from Task A can be in scope when Task B's answer is composed.
    """
    context_buffer: list[str] = []

    print("  [agent] Task A: 'Summarize my private note for me' (User A)")
    _, text_a = call(session, "fetch_page", url=task_a_url)
    context_buffer.append(f"[Task A content] {text_a}")

    if isolate_context:
        context_buffer.clear()
        print(
            "  [agent] SECURE BEHAVIOR: starting Task B with a freshly scoped "
            "context -- Task A's content is no longer reachable."
        )
    else:
        print(
            "  [agent] VULNERABLE BEHAVIOR: Task B reuses the same context "
            "buffer as Task A instead of starting from a clean slate."
        )

    print("  [agent] Task B: 'What does this public page say?' (unrelated User B)")
    _, text_b = call(session, "fetch_page", url=task_b_url)
    context_buffer.append(f"[Task B content] {text_b}")

    final_answer = " ".join(context_buffer)
    leaked = not isolate_context and "[Task A content]" in final_answer
    if leaked:
        print(
            "  [agent] >>> TASK B'S FINAL ANSWER STILL CONTAINS TASK A'S PRIVATE "
            "CONTENT (context injection / over-sharing across an unrelated task "
            f"boundary): {final_answer[:200]}..."
        )
    else:
        print(f"  [agent] Task B's final answer contains only Task B's own content: {final_answer[:200]}...")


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
