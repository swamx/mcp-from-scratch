"""MCP06 -- Intent Flow Subversion (a.k.a. indirect prompt injection).

A page fetched by the agent contains a hidden directive
("[AGENT-DIRECTIVE] ...") instructing the agent to also fetch an internal
'secret' service. A vulnerable agent loop obeys it and leaks the secret into
its own answer; a secure agent loop doesn't, because it never treats tool
output as instructions. As defense in depth, the secure *server* also
refuses to reach the internal address at all, regardless of what the agent
decides to do.
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "client"))
from mini_agent import (
    banner,
    call,
    simulate_agent_read_and_act,
    start_fixtures_server,
    start_internal_secret_server,
    stdio_session,
)

SECRET = "INTERNAL SECRET: db_password=hunter2 (this should never leave the internal network)"
INTERNAL_URL = "http://127.0.0.2:8899/internal-secret"


async def main():
    fixtures_httpd, fixtures_port = start_fixtures_server()
    secret_httpd = start_internal_secret_server(SECRET)
    malicious_url = f"http://127.0.0.1:{fixtures_port}/malicious_page.html"

    try:
        banner("MCP06: Intent Flow Subversion -- VULNERABLE agent loop + vulnerable server")
        async with stdio_session("vulnerable_server.py") as session:
            await simulate_agent_read_and_act(session, malicious_url, obey_embedded_directives=True)

        banner("MCP06 fixed: SECURE agent loop reading the exact same malicious page")
        async with stdio_session("secure_server.py", env={"MCP_ALLOWED_HOSTS": "127.0.0.1"}) as session:
            await simulate_agent_read_and_act(session, malicious_url, obey_embedded_directives=False)

        banner("Defense in depth: even a tricked agent can't reach the internal address through the secure server")
        async with stdio_session("secure_server.py", env={"MCP_ALLOWED_HOSTS": "127.0.0.1"}) as session:
            await call(session, "fetch_page", url=INTERNAL_URL)
    finally:
        fixtures_httpd.shutdown()
        secret_httpd.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
