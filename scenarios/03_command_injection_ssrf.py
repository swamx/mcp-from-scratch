"""MCP05 -- Command Injection & Execution, and the SSRF half of MCP02 --
Privilege Escalation via Scope Creep (a tool whose declared job is "read a
public web page" reaching far outside that scope).

Note: this scenario shells out via cmd.exe syntax (`&`) because the demo
targets Windows, where Python's `subprocess.run(..., shell=True)` invokes
cmd.exe. On Linux/macOS the equivalent vulnerable payload would use `;` or
`&&` instead -- the vulnerability (building a shell string from untrusted
input) is identical either way.
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "client"))
from mini_agent import banner, call, start_internal_secret_server, step, stdio_session

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MARKER_FILE = PROJECT_ROOT / "command_injection_marker.txt"
SECRET = "INTERNAL SECRET: cloud_metadata_style_value=AKIA...DEMO-ONLY"
INTERNAL_URL = "http://127.0.0.2:8899/internal-secret"


async def demo_command_injection():
    banner("MCP05: Command Injection via the vulnerable server's shell-based fetch")
    MARKER_FILE.unlink(missing_ok=True)
    payload_url = f"http://example.invalid & echo INJECTED-BY-MCP-DEMO> {MARKER_FILE.name}"

    async with stdio_session("vulnerable_server.py") as session:
        await call(session, "fetch_page", url=payload_url)

    if MARKER_FILE.exists():
        print(f"  [!] command injection succeeded -- {MARKER_FILE.name} was created by an injected shell command:")
        print(f"      contents: {MARKER_FILE.read_text().strip()!r}")
        MARKER_FILE.unlink()
    else:
        print("  [?] marker file was not created on this OS/shell -- the injection technique is shell-syntax specific")

    banner("MCP05 fixed: the secure server never builds a shell command at all")
    async with stdio_session("secure_server.py") as session:
        await call(session, "fetch_page", url=payload_url)
    step("httpx treats the whole string as a single URL and fails to parse/resolve it -- no shell is ever invoked.")


async def demo_ssrf():
    banner("MCP02 (SSRF): reaching an internal-only service through the 'public page fetcher'")
    secret_httpd = start_internal_secret_server(SECRET)
    try:
        async with stdio_session("vulnerable_server.py") as session:
            is_error, text = await call(session, "fetch_page", url=INTERNAL_URL)
        if not is_error:
            print(f"  [!] vulnerable server reached an internal-only address and returned: {text!r}")

        async with stdio_session("secure_server.py") as session:
            await call(session, "fetch_page", url=INTERNAL_URL)
        step("secure server resolves the host and rejects it before ever making the request.")
    finally:
        secret_httpd.shutdown()


async def main():
    await demo_command_injection()
    await demo_ssrf()


if __name__ == "__main__":
    asyncio.run(main())
