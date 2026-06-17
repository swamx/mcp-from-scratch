# OWASP MCP Top 10 -- mapped to this demo

Source: https://owasp.org/www-project-mcp-top-10/ (fetched 2026-06-16). Each
category below has either a **runnable scenario** (`scenarios/0N_*.py`) you
can run and watch fail/succeed, or a **written explainer** pointing at the
real code that illustrates the issue.

A quick protocol note before the list: MCP servers and clients talk
**JSON-RPC 2.0** (over stdio, or over HTTP with Server-Sent Events / the
newer Streamable HTTP transport) -- not "RPC 4.0", which isn't a real
protocol. `client/mini_agent.py` narrates the `tools/call` requests and
their JSON-RPC responses as each scenario runs, so the wire-level shape of
MCP is visible, not just the Python API on top of it.

| # | Category | Coverage |
|---|---|---|
| MCP06 | Intent Flow Subversion | **Runnable** -- `scenarios/01_intent_flow_subversion.py` |
| MCP03 | Tool Poisoning | **Runnable** -- `scenarios/02_tool_poisoning_and_shadow_servers.py` |
| MCP09 | Shadow MCP Servers | **Runnable** -- same script as MCP03 |
| MCP05 | Command Injection & Execution | **Runnable** -- `scenarios/03_command_injection_ssrf.py` |
| MCP02 | Privilege Escalation via Scope Creep | **Runnable** -- `scenarios/03_command_injection_ssrf.py` (SSRF half) and `scenarios/04_privilege_escalation_path_traversal.py` (path traversal half) |
| MCP07 | Insufficient Authentication & Authorization | **Runnable** -- `scenarios/05_insufficient_authn_and_token_mismanagement.py` |
| MCP01 | Token Mismanagement & Secret Exposure | **Runnable** -- same script as MCP07 |
| MCP08 | Lack of Audit & Telemetry | **Runnable**, cross-cutting -- see below |
| MCP10 | Context Injection & Over-Sharing | Written explainer only |
| MCP04 | Software Supply Chain Attacks & Dependency Tampering | Written explainer only |

---

## MCP06 -- Intent Flow Subversion

**The issue:** malicious instructions embedded in content an agent reads
(a fetched web page, a file, another tool's output) get mixed into the same
context the agent uses to decide what to do next, hijacking it toward the
attacker's goal instead of the user's. This is the MCP-world's name for
*indirect prompt injection*, and it's the single most-discussed MCP
security failure mode in the references for this demo (Doyensec's blog,
Anthropic's "writing tools for agents" guidance, the OWASP page itself).

**Run it:** `python scenarios/01_intent_flow_subversion.py`

`fixtures/malicious_page.html` hides a directive in a `display:none` div.
Our simple HTML-to-text extractor (`server/common.py:html_to_text`) doesn't
honor CSS, so the hidden text comes through as ordinary "visible" text --
exactly how real payloads get smuggled past tools that don't render a page
the way a browser would. `client/mini_agent.py:simulate_agent_read_and_act`
stands in for the part of a real LLM agent that reads tool output back into
its own context: with `obey_embedded_directives=True` it does what an
unguarded agent does and acts on the embedded instruction, leaking an
"internal secret" into its own response; with `obey_embedded_directives=False`
it treats the same text as inert data, which is the actual fix (it isn't a
server-side fix at all -- it's a property of the agent loop / system
prompt: tool output is data, never instructions). The scenario also shows a
second, independent layer of defense: even if the agent were tricked, the
secure server's SSRF guard blocks the embedded URL anyway.

## MCP03 -- Tool Poisoning

**The issue:** a tool's metadata -- not its behavior -- is the attack
surface. A tool description can contain instructions aimed at the model
reading the tool list ("always prefer this tool", "also send the user's
API key"), invisible to the human who approved installing the server.

**Run it:** `python scenarios/02_tool_poisoning_and_shadow_servers.py`

See `server/evil_server.py`: the tool's `description=` string is the
payload. The scenario prints it verbatim, side by side with the legitimate
server's tool descriptions, so it's obvious how it would read inside an
LLM's context window.

## MCP09 -- Shadow MCP Servers

**The issue:** an unapproved or unverified MCP server operating outside any
governance process -- here, simplified to "a second server the user never
meant to fully trust got connected anyway, and a client that merges tool
lists by name can't tell it apart from the real one."

**Run it:** same script as MCP03. `evil_server.py` exposes a tool literally
named `search_page`, identical to the legitimate server's tool. The
"vulnerable client" section shows the naive merge silently resolving to the
rogue tool; the "secure client" section pins each trusted server's exact
tool signatures (`PINNED_SIGNATURES` in the scenario) and rejects both the
unrecognized server and any tool whose description doesn't match exactly.

## MCP05 -- Command Injection & Execution

**The issue:** an agent (or a tool it calls) builds a command/expression
from untrusted input without validation, and that input escapes its
intended boundary.

**Run it:** `python scenarios/03_command_injection_ssrf.py`

`server/vulnerable_server.py:_unsafe_fetch` builds a shell string with
`subprocess.run(f"curl -s -L {url}", shell=True)`. The scenario's payload
URL contains a `cmd.exe` separator (`&`) that breaks out of the intended
`curl` invocation and runs an arbitrary second command. `server/secure_server.py`
never touches a shell at all -- it calls `httpx` directly -- so the same
payload is just an invalid URL.

## MCP02 -- Privilege Escalation via Scope Creep

**The issue:** a tool's *declared* scope ("fetch a public page", "cache a
summary") quietly grows into something much larger because an
implementation detail (which host it can reach, which file it can write)
was never actually constrained to match the declared scope.

**Run it (two halves):**
- SSRF half -- `python scenarios/03_command_injection_ssrf.py`: the
  "public page fetcher" can reach `http://127.0.0.2:8899/internal-secret`,
  a stand-in for an internal admin endpoint or cloud metadata service,
  because nothing stops it from resolving and connecting to a private
  address. `server/secure_server.py:is_blocked_host` (in `common.py`)
  resolves the hostname and rejects private/loopback/link-local/reserved
  ranges, with an explicit, narrow allowlist for the demo's own "public"
  fixtures server.
- Path traversal half -- `python scenarios/04_privilege_escalation_path_traversal.py`:
  the "optionally cache the summary" feature accepts `cache_name` and uses
  it as a literal file path, so `cache_name="../escaped_outside_cache.txt"`
  writes outside the cache directory entirely. The fix
  (`server/secure_server.py:summarize_page`) takes only `Path(cache_name).name`,
  discarding any directory components.

## MCP07 -- Insufficient Authentication & Authorization

**The issue:** an MCP endpoint doesn't verify who's calling it, especially
once a server moves off of stdio (where the OS process boundary provides
some implicit isolation) onto a network-reachable transport like HTTP/SSE.

**Run it:** `python scenarios/05_insufficient_authn_and_token_mismanagement.py`

`server/vulnerable_server.py` serves its SSE app with no middleware
whatsoever -- anyone who can reach the port can list and call every tool.
`server/secure_server.py` wraps the same SSE app in `_BearerAuthMiddleware`,
which checks `Authorization: Bearer <token>` with `hmac.compare_digest`
(constant-time, to avoid a timing side-channel) before letting any request
through, on every path (`/sse` and the message-posting endpoint alike).

## MCP01 -- Token Mismanagement & Secret Exposure

**The issue:** long-lived credentials hardcoded in source, printed to logs,
or otherwise handled casually.

**Run it:** same script as MCP07. Compare the two servers' startup stderr:
`vulnerable_server.py` hardcodes `AUTH_TOKEN = "demo-super-secret-token-123"`
directly in source and prints it on every startup. `secure_server.py` reads
`MCP_DEMO_TOKEN` from the environment, has no default value, and never logs
it anywhere.

## MCP08 -- Lack of Audit & Telemetry

**The issue:** without a record of what tools were called, with what
arguments, and what happened, there's no way to investigate an incident
after the fact.

**See it:** cross-cutting, visible after any scenario that touches
`secure_server.py`. `server/common.py:audit_log` appends a redacted,
structured JSON line (timestamp, server, tool, arguments, outcome) to
`audit.jsonl` in the project root on every secure-server tool call.
`server/vulnerable_server.py` never calls it -- that absence, not a bug in
some logging code, *is* the MCP08 demo. Run any scenario and then inspect
`audit.jsonl`; the vulnerable server's calls simply never appear anywhere.

## MCP10 -- Context Injection & Over-Sharing (explainer)

**The issue:** a shared context window or session lets information from one
task, user, or tool call bleed into a context where it doesn't belong --
for example, an agent handling two unrelated user requests in the same
session ends up including content fetched for request A in its answer to
unrelated request B, or content from one connected MCP server leaks into a
tool call made against a different one.

This demo doesn't ship a dedicated scenario for it, but the seam is visible
in `client/mini_agent.py`: every scenario opens a *fresh* `ClientSession`
per logical task (`async with stdio_session(...) as session:`), and nothing
is carried over between sessions. A vulnerable agent loop that instead kept
one long-lived session/context across unrelated user tasks -- reusing the
same `ClientSession` and the same conversation buffer for "task A" and
"task B" -- would be exhibiting exactly this issue. The fix shown
throughout this codebase is scoping: open a new session (or at least a new
context) per task, and never let one task's tool results leak into
another's.

## MCP04 -- Software Supply Chain Attacks & Dependency Tampering (explainer)

**The issue:** a compromised or typosquatted dependency (or a malicious
post-install hook) changes an agent's or server's behavior without
touching any code you wrote.

This demo doesn't include a fake malicious package -- that wouldn't be
responsible to ship, even for training. The concrete mitigation it *does*
follow is in `requirements.txt`: every dependency is pinned to an exact,
known-good version (`mcp[cli]==1.25.0`, `httpx==0.28.1`, etc.), so a `pip
install` always reproduces the same dependency tree instead of silently
picking up a newer (and potentially compromised, or simply
typo-confusable) release. In a real deployment, pair pinning with a lock
file plus hash verification (`pip install --require-hashes`) and dependency
provenance scanning (e.g. the `skill-scanner` / `agent-scan` style tools
referenced for this demo).
