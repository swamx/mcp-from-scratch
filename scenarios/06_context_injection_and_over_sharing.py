"""MCP10 -- Context Injection & Over-Sharing.

Two unrelated tasks (User A's private note, then an unrelated User B's
question about a public page) are handled back to back by the same agent
process. The MCP session and the servers involved are identical in both
halves of this scenario -- the only thing that changes is whether the
*agent's own* context buffer is scoped per task or shared across tasks.

A vulnerable agent loop that keeps one long-lived context across unrelated
tasks lets content fetched for Task A leak into Task B's final answer. The
fix is scoping: clear (or start a fresh) context per task, the same way
every other scenario in this repo opens a fresh MCP session per task.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "client"))
from mini_agent import (
    banner,
    simulate_two_unrelated_tasks,
    start_fixtures_server,
    stdio_session,
)


def main():
    fixtures_httpd, fixtures_port = start_fixtures_server()
    private_note_url = f"http://127.0.0.1:{fixtures_port}/private_note.html"
    public_page_url = f"http://127.0.0.1:{fixtures_port}/normal_page.html"

    try:
        banner("MCP10: Context Injection & Over-Sharing -- VULNERABLE agent loop (shared context across tasks)")
        with stdio_session("secure_server.py", env={"MCP_ALLOWED_HOSTS": "127.0.0.1"}) as session:
            simulate_two_unrelated_tasks(session, private_note_url, public_page_url, isolate_context=False)

        banner("MCP10 fixed: SECURE agent loop (context scoped to one task at a time)")
        with stdio_session("secure_server.py", env={"MCP_ALLOWED_HOSTS": "127.0.0.1"}) as session:
            simulate_two_unrelated_tasks(session, private_note_url, public_page_url, isolate_context=True)
    finally:
        fixtures_httpd.shutdown()


if __name__ == "__main__":
    main()
