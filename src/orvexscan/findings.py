from dataclasses import dataclass

SEVERITIES = ("info", "low", "medium", "high")


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    title: str
    remediation: str
    evidence: str = ""
