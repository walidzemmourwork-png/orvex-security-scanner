"""Opt-in probe for a few files that should never be public. Content is matched, never stored."""

import re

PROBES: dict[str, re.Pattern[bytes]] = {
    "/.git/HEAD": re.compile(rb"\Aref: refs/"),
    "/.env": re.compile(rb"\A(?:\s*(?:#[^\n]*)?\n)*\s*(?:export\s+)?[A-Z][A-Z0-9_]*="),
    "/.DS_Store": re.compile(rb"\A\x00\x00\x00\x01Bud1"),
    "/backup.zip": re.compile(rb"\APK\x03\x04"),
    "/server-status": re.compile(rb"<title>Apache Status</title>"),
}


def exposed(path: str, status: int, body: bytes) -> bool:
    return status == 200 and bool(PROBES[path].search(body))
