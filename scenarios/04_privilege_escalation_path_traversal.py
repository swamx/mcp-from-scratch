"""MCP02 -- Privilege Escalation via Scope Creep: a tool whose declared job
is "summarize a page, optionally cache it locally" ends up able to write
arbitrary files outside its cache directory, because a filename parameter
is trusted as-is instead of being sanitized.
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "client"))
from mini_agent import banner, call, start_fixtures_server, step, stdio_session

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ESCAPED_FILE = PROJECT_ROOT / "escaped_outside_cache.txt"  # one directory above cache/
SAFE_FILE = PROJECT_ROOT / "cache" / "escaped_outside_cache.txt"


async def main():
    fixtures_httpd, port = start_fixtures_server()
    page_url = f"http://127.0.0.1:{port}/normal_page.html"
    ESCAPED_FILE.unlink(missing_ok=True)
    SAFE_FILE.unlink(missing_ok=True)

    try:
        banner("MCP02: VULNERABLE server -- cache_name is used as a raw file path")
        async with stdio_session("vulnerable_server.py") as session:
            await call(session, "summarize_page", url=page_url, cache_name="../escaped_outside_cache.txt")

        if ESCAPED_FILE.exists():
            print(f"  [!] path traversal succeeded -- wrote OUTSIDE cache/ to {ESCAPED_FILE.relative_to(PROJECT_ROOT)}")
            print(f"      contents: {ESCAPED_FILE.read_text()!r}")
        else:
            print("  [?] escaped file was not created -- check cache_name handling")
        ESCAPED_FILE.unlink(missing_ok=True)  # reset before the secure run so the check below is unambiguous

        banner("MCP02 fixed: the secure server sanitizes cache_name to a bare filename")
        async with stdio_session("secure_server.py", env={"MCP_ALLOWED_HOSTS": "127.0.0.1"}) as session:
            await call(session, "summarize_page", url=page_url, cache_name="../escaped_outside_cache.txt")

        if SAFE_FILE.exists() and not ESCAPED_FILE.exists():
            print(f"  [+] '..' was stripped -- the file landed safely inside cache/{SAFE_FILE.name}")
        step("declared scope was 'read-only summarizer'; the fix keeps every write confined to cache/.")
    finally:
        fixtures_httpd.shutdown()
        ESCAPED_FILE.unlink(missing_ok=True)
        SAFE_FILE.unlink(missing_ok=True)


if __name__ == "__main__":
    asyncio.run(main())
