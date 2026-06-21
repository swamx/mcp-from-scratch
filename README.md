# MCP from scratch: fetch & summarize, plus an OWASP MCP Top 10 demo

A Model Context Protocol (MCP) server/client pair, in Python, built
**entirely from scratch -- no `mcp` package, no FastMCP, no SDK of any
kind.** `server/mcp_protocol.py` and `client/mcp_client.py` hand-roll the
JSON-RPC 2.0 message framing, the type-hints-to-JSON-Schema conversion, the
initialize/tools-list/tools-call dispatch, and both transports (stdio and a
plain HTTP JSON-RPC endpoint), using nothing but the Python standard
library. The only third-party dependencies in this whole project
(`httpx`, `beautifulsoup4`, `lxml`) are used by the *tools themselves* to
fetch and parse web pages -- they have nothing to do with MCP.

On top of that protocol layer, the demo fetches a web page, can search
within it, and produces a short offline summary -- built specifically to:

1. Show how an MCP client and server actually talk to each other under the
   hood (JSON-RPC 2.0, over stdio or HTTP -- **not** "RPC 4.0", which isn't
   a real protocol).
2. Demo the OWASP MCP Top 10, with a vulnerable and a fixed implementation
   of the same tools side by side, and runnable scenarios that exploit,
   then patch, each issue. See
   [`docs/OWASP_MCP_TOP10.md`](docs/OWASP_MCP_TOP10.md) for the full mapping.

Everything runs offline against local fixtures -- no API keys, no internet
access required, nothing destructive touches your real machine outside this
project directory.

## Project layout

```
server/
  mcp_protocol.py        the from-scratch MCP SERVER protocol layer (JSON-RPC, schemas, stdio + HTTP)
  common.py               shared HTML extraction, offline summarizer, audit logger
  secure_server.py        the "fixed" server: fetch_page, search_page, summarize_page
  vulnerable_server.py    the same 3 tools, intentionally insecure (mirrors secure_server.py 1:1)
  evil_server.py          a tiny rogue server used for the tool-poisoning / shadow-server demo
fixtures/
  malicious_page.html     a page with a hidden indirect-prompt-injection payload
  normal_page.html        a benign control page
  private_note.html       a stand-in for one user's private content, used by the MCP10 demo
client/
  mcp_client.py            the from-scratch MCP CLIENT protocol layer (stdio + HTTP sessions)
  mini_agent.py            a scripted "agent loop" standing in for an LLM, built on mcp_client.py
scenarios/
  01-06_*.py               one runnable exploit-then-fix scenario per OWASP MCP Top 10 cluster
  run_all.py               runs all 6 in sequence, for a single live-demo command
docs/
  OWASP_MCP_TOP10.md       full OWASP MCP Top 10 mapping with code pointers
  PRESENTATION.md          team walkthrough slide deck: how MCP works, then the security demo
```

## Presenting this to a team

[`docs/PRESENTATION.md`](docs/PRESENTATION.md) is a full walkthrough deck —
starts from "what problem does MCP solve" through the protocol/lifecycle,
building a server and client from scratch, and then into the same six
OWASP MCP Top 10 demos as above. It's plain Markdown (readable as-is) with
[Marp](https://marp.app/) front matter, so `npx @marp-team/marp-cli docs/PRESENTATION.md -o slides.html`
(or the Marp VS Code extension) turns it into an actual slide deck.

## Setup

```sh
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

`requirements.txt` is intentionally tiny (`httpx`, `beautifulsoup4`, `lxml`)
-- there's no MCP SDK to install. A project-local virtualenv is still good
practice so these don't leak into other projects on the same machine.

For a stricter install (MCP04, Software Supply Chain) that also verifies
every downloaded package matches the exact bytes it was resolved against,
use the generated `requirements-lock.txt` instead, which pins every
dependency (direct and transitive) to a specific version *and* hash:

```sh
pip install --require-hashes -r requirements-lock.txt
# or, with uv:
uv pip install --require-hashes -r requirements-lock.txt
```

`pip`/`uv` will refuse to install anything whose downloaded hash doesn't
match the lock file -- exactly the property that stops a compromised or
typosquatted release of a dependency you didn't pin tightly enough from
being installed silently. Regenerate it after changing `requirements.txt`
with `uv pip compile requirements.txt -o requirements-lock.txt --generate-hashes`.

## Running the demo

Run everything in order, narrated, in one go:

```sh
python scenarios/run_all.py
```

Or run a single scenario:

```sh
python scenarios/01_intent_flow_subversion.py
```

Each scenario prints the underlying `tools/call` JSON-RPC request/response
for every tool call it makes, then a plain-English explanation of what
happened and why. Run twice back to back and check `audit.jsonl` (created
in this directory) afterward -- only the secure server's calls show up
there (MCP08).

## Exploring interactively

Because this is a deliberately minimal, learning-focused subset of the
protocol (no resources/prompts, a simplified HTTP transport instead of
real SSE), the official [MCP Inspector](https://modelcontextprotocol.io/docs/tools/inspector)
isn't guaranteed to work against it -- it's built to validate full spec
conformance, which isn't this project's goal. To poke at a server by hand
instead, use a couple of lines of Python against `client/mcp_client.py`:

```sh
.venv/Scripts/python.exe -c "
import sys; sys.path.insert(0, 'client')
from mcp_client import StdioSession
s = StdioSession([sys.executable, 'server/evil_server.py'])
s.initialize()
for t in s.list_tools():
    print(t.name, '=>', t.description)
s.close()
"
```

This is exactly how `scenarios/02_tool_poisoning_and_shadow_servers.py`
shows the team the poisoned tool description in `evil_server.py` --
worth running live, since seeing the raw description text is the point.

If you do want to validate against a *spec-conformant* server for
comparison, point the Inspector at any official SDK-based server instead;
this repo deliberately doesn't depend on that SDK.

## What's intentionally NOT here

- No real web search engine -- `fetch_page`/`search_page` operate on a URL
  you give it (or a local fixture server spun up by the scenarios), not a
  search API. Wiring in a real search API is a natural "v2" extension.
- No LLM call for summarization -- `extractive_summarize` in
  `server/common.py` is a small dependency-free frequency-based summarizer,
  so the whole demo runs with zero API keys/credentials.
- No real malicious dependency for the Supply Chain (MCP04) category --
  see the explainer in `docs/OWASP_MCP_TOP10.md` instead.

## References used to ground the security content

- OWASP MCP Top 10 -- https://owasp.org/www-project-mcp-top-10/
- Anthropic, "Writing tools for agents" -- https://www.anthropic.com/engineering/writing-tools-for-agents
- MCP Inspector -- https://modelcontextprotocol.io/docs/tools/inspector
- InsiderPhD, MCP-Course-Code / mcp-lite -- https://github.com/InsiderPhD/MCP-Course-Code, https://github.com/InsiderPhD/mcp-lite
- Doyensec, "AIkido / XBOW" blog post -- https://blog.doyensec.com/2026/05/27/aikido-xbow.html
- Cisco AI Defense, skill-scanner -- https://github.com/cisco-ai-defense/skill-scanner
- Snyk, agent-scan -- https://github.com/snyk/agent-scan
- Semgrep, "A security engineer's guide to the A2A protocol" -- https://semgrep.dev/blog/2025/a-security-engineers-guide-to-the-a2a-protocol/
- raptor -- https://github.com/gadievron/raptor
