import datetime as dt

from ..findings import Finding


def analyze_securitytxt(status: int, content_type: str, body: str, now: dt.datetime) -> list[Finding]:
    """RFC 9116: Contact and exactly one Expires field are required."""
    if status != 200 or not content_type.lower().startswith("text/plain"):
        return [Finding("SECTXT-MISSING", "info", "No security.txt", "Publish /.well-known/security.txt (RFC 9116).")]
    fields: dict[str, list[str]] = {}
    for line in body.splitlines():
        if ":" in line and not line.startswith("#"):
            key, value = line.split(":", 1)
            fields.setdefault(key.strip().lower(), []).append(value.strip())
    out = []
    if not fields.get("contact"):
        out.append(Finding("SECTXT-CONTACT", "low", "security.txt has no Contact", "Add a Contact field."))
    expires = fields.get("expires", [])
    try:
        if len(expires) != 1:
            raise ValueError
        when = dt.datetime.fromisoformat(expires[0].upper().replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError
    except ValueError:
        out.append(Finding("SECTXT-EXPIRES", "low", "security.txt needs exactly one valid Expires", "Use an RFC 3339 date."))
    else:
        if when <= now:
            out.append(
                Finding("SECTXT-EXPIRED", "low", "security.txt has expired", "Review the file and renew Expires.", expires[0])
            )
    return out
