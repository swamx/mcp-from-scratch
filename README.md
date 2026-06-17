# MCP from scratch: fetch & summarize, plus an OWASP MCP Top 10 demo

A minimal Model Context Protocol (MCP) server/client pair, in Python, that
fetches a web page, can search within it, and produces a short offline
summary -- built specifically to demo:

1. How an MCP client and server actually talk to each other (JSON-RPC 2.0,
   over stdio or HTTP+SSE -- **not** "RPC 4.0", which isn't a real
   protocol).
2. The OWASP MCP Top 10, with a vulnerable and a fixed implementation of the
   same tools side by side, and runnable scenarios that exploit, then
   patch, each issue. See [`docs/OWASP_MCP_TOP10.md`](docs/OWASP_MCP_TOP10.md)
   for the full mapping.

Everything runs offline against local fixtures -- no API keys, no internet
access required, nothing destructive touches your real machine outside this
project directory.

## Project layout

```
server/
  common.py             shared HTML extraction, offline summarizer, audit logger
  secure_server.py      the "fixed" server: fetch_page, search_page, summarize_page
  vulnerable_server.py  the same 3 tools, intentionally insecure (mirrors secure_server.py 1:1)
  evil_server.py        a tiny rogue server used for the tool-poisoning / shadow-server demo
fixtures/
  malicious_page.html   a page with a hidden indirect-prompt-injection payload
  normal_page.html      a benign control page
client/
  mini_agent.py         minimal MCP client + a scripted "agent loop" standing in for an LLM
scenarios/
  01-05_*.py             one runnable exploit-then-fix scenario per OWASP MCP Top 10 cluster
  run_all.py             runs all 5 in sequence, for a single live-demo command
docs/
  OWASP_MCP_TOP10.md     full OWASP MCP Top 10 mapping with code pointers
  PRESENTATION.md        team walkthrough slide deck: how MCP works, then the security demo
```

## Presenting this to a team

[`docs/PRESENTATION.md`](docs/PRESENTATION.md) is a full walkthrough deck —
starts from "what problem does MCP solve" through the protocol/lifecycle,
building a server and client from scratch, and then into the same five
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

A dependency note for this machine: the system/conda Python had an old
`anyio` (3.7.1) that's incompatible with the `mcp` SDK's newer streaming
API. Installing into a project-local virtualenv (above) avoids upgrading
`anyio` globally and touching unrelated projects.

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

## Exploring interactively with the MCP Inspector

The reference client for poking at any MCP server by hand:

```sh
npx @modelcontextprotocol/inspector .venv/Scripts/python.exe server/secure_server.py
npx @modelcontextprotocol/inspector .venv/Scripts/python.exe server/vulnerable_server.py
```

This lists each server's tools (including the exact description text an
LLM would see), and lets you call them with arbitrary arguments -- useful
for showing the team the poisoned tool description in `evil_server.py`
without needing to read the source.

## Using it with Claude Desktop (stdio)

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "fetch-summarize-secure": {
      "command": "C:\\path\\to\\mcp-from-scratch\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\mcp-from-scratch\\server\\secure_server.py"]
    }
  }
}
```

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
