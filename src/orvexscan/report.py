import json

from . import __version__
from .findings import SEVERITIES, Finding

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITIES.index(f.severity), f.id, f.evidence))


def _printable(text: str) -> str:
    """Remote data must not inject terminal control sequences."""
    return "".join(c if c.isprintable() else "?" for c in text)


def render_text(url: str, findings: list[Finding], notes: list[str], requests: int) -> str:
    lines = [f"ORVEX Security Scanner {__version__}", f"Target: {url}", f"HTTP requests sent: {requests}", ""]
    for f in ordered(findings):
        lines.append(f"[{f.severity.upper()}] {f.id}: {f.title}")
        if f.evidence:
            lines.append(f"    evidence: {_printable(f.evidence)[:200]}")
        lines.append(f"    fix: {f.remediation}")
    if not findings:
        lines.append("No findings from the checks that ran. This is not proof of security.")
    lines += [""] + [f"Not checked: {_printable(n)}" for n in notes]
    return "\n".join(lines).rstrip() + "\n"


def render_json(url: str, findings: list[Finding], notes: list[str], requests: int) -> str:
    return (
        json.dumps(
            {
                "tool": "orvexscan",
                "version": __version__,
                "target": url,
                "requests": requests,
                "findings": [vars(f) for f in ordered(findings)],
                "not_checked": notes,
            },
            indent=2,
        )
        + "\n"
    )


def render_sarif(url: str, findings: list[Finding], notes: list[str], requests: int) -> str:
    rules = {
        f.id: {"id": f.id, "shortDescription": {"text": f.title}, "help": {"text": f.remediation}} for f in ordered(findings)
    }
    results = [
        {
            "ruleId": f.id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.title + (f" ({_printable(f.evidence)[:200]})" if f.evidence else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": url}}}],
        }
        for f in ordered(findings)
    ]
    run = {
        "tool": {"driver": {"name": "orvexscan", "version": __version__, "rules": list(rules.values())}},
        "results": results,
        "properties": {"requests": requests, "notChecked": notes},
    }
    return (
        json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}, indent=2)
        + "\n"
    )


RENDERERS = {"text": render_text, "json": render_json, "sarif": render_sarif}
