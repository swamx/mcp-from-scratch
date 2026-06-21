"""MCP07 -- Insufficient Authentication & Authorization, and MCP01 -- Token
Mismanagement & Secret Exposure, demonstrated over the project's actual
HTTP transport rather than stdio.

(Our hand-rolled HTTP transport is a plain JSON-RPC `POST /rpc` endpoint,
not true Server-Sent Events -- see the note at the top of
server/mcp_protocol.py. The auth lesson is identical either way: this is a
network-reachable endpoint, and it either checks who's calling or it
doesn't.)
"""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "client"))
from mini_agent import banner, http_session, step

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PROJECT_ROOT / "server"
DEMO_TOKEN = "rotate-me-this-comes-from-an-env-var-not-source-code"


def wait_for_port(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"{host}:{port} did not come up in time")


def start_http_server(script_name: str, port: int, extra_env: dict) -> subprocess.Popen:
    env = {**os.environ, "TRANSPORT": "http", "MCP_PORT": str(port), **extra_env}
    proc = subprocess.Popen(
        [sys.executable, str(SERVER_DIR / script_name)],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_port("127.0.0.1", port)
    return proc


def demo_vulnerable(port: int):
    banner("MCP07: VULNERABLE server over HTTP -- no authentication at all")
    step(f"connecting to http://127.0.0.1:{port}/rpc with NO Authorization header...")
    with http_session(f"http://127.0.0.1:{port}") as session:
        tools = session.list_tools()
        print(f"  [!] unauthenticated client listed and can call every tool: {[t.name for t in tools]}")


def demo_secure(port: int, token: str):
    banner("MCP07 fixed: SECURE server over HTTP requires a bearer token")
    step(f"raw HTTP POST http://127.0.0.1:{port}/rpc with NO Authorization header...")
    response = httpx.post(
        f"http://127.0.0.1:{port}/rpc",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        timeout=5,
    )
    print(f"  [+] server responded {response.status_code} {response.json()}")

    step(f"MCP client connect to http://127.0.0.1:{port} with NO Authorization header...")
    try:
        with http_session(f"http://127.0.0.1:{port}") as session:
            session.list_tools()
            print("  [?] unexpectedly succeeded without a token")
    except Exception:
        print("  [+] MCP client session also fails without a token -- the 401 stops it before tools/list runs")

    step(f"connecting to http://127.0.0.1:{port} WITH the correct bearer token...")
    with http_session(f"http://127.0.0.1:{port}", token=token) as session:
        tools = session.list_tools()
        print(f"  [+] authenticated client listed tools: {[t.name for t in tools]}")


def main():
    vuln_port, secure_port = 18766, 18765
    vuln_proc = start_http_server("vulnerable_server.py", vuln_port, {})
    secure_proc = start_http_server("secure_server.py", secure_port, {"MCP_DEMO_TOKEN": DEMO_TOKEN})

    try:
        demo_vulnerable(vuln_port)
        demo_secure(secure_port, DEMO_TOKEN)
    finally:
        vuln_proc.terminate()
        secure_proc.terminate()
        try:
            _, vuln_err = vuln_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            vuln_err = ""
        try:
            _, secure_err = secure_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            secure_err = ""

        banner("MCP01: Token Mismanagement -- what each server printed on startup")
        first_line = next((l for l in vuln_err.splitlines() if l.strip()), "(no output)")
        print(f"  vulnerable_server stderr: {first_line}")
        print("  secure_server stderr:    ", secure_err.strip() or "(nothing -- the token is never printed or logged)")


if __name__ == "__main__":
    main()
