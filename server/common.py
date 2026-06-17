"""Shared helpers used by both the secure and vulnerable demo servers.

This module itself is "trusted" code -- the point of the demo is the
difference in how secure_server.py and vulnerable_server.py *use* it.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = PROJECT_ROOT / "cache"
CACHE_DIR.mkdir(exist_ok=True)
AUDIT_LOG_PATH = PROJECT_ROOT / "audit.jsonl"

STOPWORDS = frozenset(
    """a an the and or but if while is are was were be been being to of in on
    at by for with about against between into through during before after
    above below from up down out off over under again further then once
    here there when where why how all any both each few more most other
    some such no nor not only own same so than too very s t can will just
    don should now i you he she it we they this that these those""".split()
)

SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
WORD_RE = re.compile(r"[A-Za-z']+")


def html_to_text(html: str) -> tuple[str, str]:
    """Extract a (title, visible_text) pair from raw HTML.

    Note: this does not honor CSS (display:none, etc), matching how many
    real-world "fetch and read" tools behave -- which is exactly how
    hidden-text prompt-injection payloads sneak through in practice.
    """
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "lxml")
    title = soup.title.string.strip() if soup.title and soup.title.string else "(untitled)"
    for tag in soup(["script", "style"]):
        tag.decompose()
    text = soup.get_text(separator=" ")
    text = re.sub(r"\s+", " ", text).strip()
    return title, text


def split_sentences(text: str) -> list[str]:
    return [s.strip() for s in SENTENCE_SPLIT_RE.split(text) if s.strip()]


def extractive_summarize(text: str, max_sentences: int = 3) -> str:
    """Tiny offline, dependency-free frequency-based extractive summarizer.

    Not meant to be good -- just deterministic and free of any API key, so
    the whole demo runs with no credentials.
    """
    sentences = split_sentences(text)
    if len(sentences) <= max_sentences:
        return " ".join(sentences)

    freqs: Counter[str] = Counter()
    for sentence in sentences:
        for word in WORD_RE.findall(sentence.lower()):
            if word not in STOPWORDS:
                freqs[word] += 1

    if not freqs:
        return " ".join(sentences[:max_sentences])

    scored = []
    for index, sentence in enumerate(sentences):
        words = [w for w in WORD_RE.findall(sentence.lower()) if w not in STOPWORDS]
        score = sum(freqs[w] for w in words) / (len(words) or 1)
        scored.append((score, index, sentence))

    top = sorted(scored, key=lambda t: t[0], reverse=True)[:max_sentences]
    top_in_original_order = [sentence for _, _, sentence in sorted(top, key=lambda t: t[1])]
    return " ".join(top_in_original_order)


def is_blocked_host(hostname: str, allowlist: frozenset[str] = frozenset()) -> bool:
    """SSRF guard: resolve `hostname` and reject private/loopback/link-local/
    reserved/multicast addresses, unless the resolved IP is explicitly
    allowlisted (used by the demo to permit a local fixtures server while
    still blocking a *different* local "internal service" address).

    Fails closed: if the hostname cannot be resolved, it is blocked.
    """
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return True

    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str in allowlist:
            continue
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


def audit_log(server: str, tool: str, args: dict, outcome: str) -> None:
    """Append a structured audit record. The vulnerable server never calls
    this -- that absence is itself the MCP08 (Lack of Audit & Telemetry) demo.
    """
    redacted = {
        key: ("***" if "token" in key.lower() or "secret" in key.lower() else value)
        for key, value in args.items()
    }
    entry = {
        "ts": time.time(),
        "server": server,
        "tool": tool,
        "args": redacted,
        "outcome": outcome,
    }
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
