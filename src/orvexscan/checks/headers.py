import re

from ..findings import Finding

SIX_MONTHS = 15_552_000
MAX_POLICIES = 32  # no real site needs more; the number is remote input
BROAD_SOURCES = {"*", "http:", "https:", "data:"}
SCRIPT_WEAKNESSES = {"CSP-UNSAFE-INLINE", "CSP-UNSAFE-EVAL", "CSP-WILDCARD"}
LEAKY_REFERRER_POLICIES = {"unsafe-url", "no-referrer-when-downgrade"}
REFERRER_POLICIES = LEAKY_REFERRER_POLICIES | {
    "no-referrer",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def parse_csp(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens:  # per the CSP spec the first occurrence wins
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def _csp_findings(d: dict[str, list[str]]) -> list[Finding]:
    out = []
    scripts = d.get("script-src", d.get("default-src"))
    if scripts is None:
        out.append(
            Finding("CSP-NO-SCRIPT-RESTRICTION", "medium", "CSP does not restrict scripts", "Add default-src or script-src.")
        )
    else:
        hardened = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in scripts)
        if "'unsafe-inline'" in scripts and not hardened:
            out.append(
                Finding(
                    "CSP-UNSAFE-INLINE", "medium", "CSP allows inline scripts", "Use nonces or hashes instead of 'unsafe-inline'."
                )
            )
        if "'unsafe-eval'" in scripts:
            out.append(Finding("CSP-UNSAFE-EVAL", "low", "CSP allows eval()", "Remove 'unsafe-eval'."))
        if BROAD_SOURCES & set(scripts) and "'strict-dynamic'" not in scripts:
            out.append(
                Finding(
                    "CSP-WILDCARD",
                    "medium",
                    "CSP allows scripts from a whole scheme or any host",
                    "List exact origins or use nonces.",
                )
            )
    if d.get("object-src", d.get("default-src")) != ["'none'"]:
        out.append(Finding("CSP-OBJECT-SRC", "low", "CSP does not block plugins", "Add object-src 'none'."))
    if "base-uri" not in d:
        out.append(Finding("CSP-BASE-URI", "low", "CSP does not restrict <base>", "Add base-uri 'self' or 'none'."))
    return out


def _combined_csp_findings(policies: list[dict[str, list[str]]]) -> list[Finding]:
    """A weakness stands only if no policy closes it. A policy without script rules cannot close a script weakness."""
    weaknesses = [{f.id: f for f in _csp_findings(policy)} for policy in policies]
    script_rules = [w for p, w in zip(policies, weaknesses, strict=True) if "script-src" in p or "default-src" in p]
    out = []
    for finding_id, finding in {i: f for w in weaknesses for i, f in w.items()}.items():
        relevant = script_rules if finding_id in SCRIPT_WEAKNESSES else weaknesses
        if relevant and all(finding_id in w for w in relevant):
            out.append(finding)
    return out


def _cookie_findings(cookie: str, https: bool) -> list[Finding]:
    first, *attributes = cookie.split(";")
    name = first.split("=", 1)[0].strip()[:60]  # never report the value
    flags = {a.split("=", 1)[0].strip().lower() for a in attributes}
    checks = [
        ("secure", "COOKIE-SECURE", "medium", "Secure"),
        ("httponly", "COOKIE-HTTPONLY", "low", "HttpOnly"),
        ("samesite", "COOKIE-SAMESITE", "low", "SameSite"),
    ]
    return [
        Finding(
            i, sev, f"Cookie without {label}", f"Set {label} unless the application requires otherwise.", f"cookie name: {name}"
        )
        for flag, i, sev, label in checks
        if flag not in flags and (flag != "secure" or https)
    ]


def _referrer_findings(lines: list[str]) -> list[Finding]:
    fix = "Send strict-origin-when-cross-origin or stricter."
    if not lines:
        return [Finding("HDR-REFERRER", "low", "No Referrer-Policy", fix)]
    # Browsers apply the last value they recognise.
    known = [t for line in lines for t in (v.strip().lower() for v in line.split(",")) if t in REFERRER_POLICIES]
    if known and known[-1] in LEAKY_REFERRER_POLICIES:
        return [Finding("HDR-REFERRER-WEAK", "low", "Referrer-Policy can leak full URLs", fix, known[-1])]
    return []


def _is_framable(policies: list[dict[str, list[str]]], x_frame_options: str) -> bool:
    ancestors = [set(p["frame-ancestors"]) for p in policies if "frame-ancestors" in p]
    if ancestors:  # browsers then ignore X-Frame-Options
        return all(BROAD_SOURCES & sources for sources in ancestors)
    return x_frame_options.lower() not in ("deny", "sameorigin")


def analyze_headers(headers: list[tuple[str, str]], https: bool) -> list[Finding]:
    values: dict[str, list[str]] = {}
    for key, value in headers:
        values.setdefault(key.lower(), []).append(value)

    def first(key: str) -> str:
        return values.get(key, [""])[0].strip()

    out: list[Finding] = []
    if https:
        hsts = first("strict-transport-security").lower()
        age = re.search(r'max-age\s*=\s*"?(\d+)', hsts)
        if not age:
            out.append(
                Finding("HDR-HSTS-MISSING", "medium", "No usable Strict-Transport-Security", "Send max-age of at least 6 months.")
            )
        else:
            if int(age.group(1).lstrip("0")[:10] or "0") < SIX_MONTHS:  # bounded: the value is remote input
                out.append(Finding("HDR-HSTS-SHORT", "low", "HSTS max-age is short", "Use max-age=31536000.", hsts))
            if "includesubdomains" not in hsts:
                out.append(
                    Finding(
                        "HDR-HSTS-SUBDOMAINS",
                        "info",
                        "HSTS does not cover subdomains",
                        "Add includeSubDomains once every subdomain serves HTTPS.",
                        hsts,
                    )
                )
    # Several policies (repeated header or comma separated) are all enforced.
    texts = (p.strip() for line in values.get("content-security-policy", []) for p in line.split(","))
    policies = [parse_csp(p) for p in list(dict.fromkeys(t for t in texts if t))[:MAX_POLICIES]]
    if policies:
        out += _combined_csp_findings(policies)
    else:
        out.append(
            Finding("HDR-CSP-MISSING", "medium", "No Content-Security-Policy", "Define a policy; start in report-only mode.")
        )
    if first("x-content-type-options").lower() != "nosniff":
        out.append(Finding("HDR-NOSNIFF", "low", "MIME sniffing is not disabled", "Send X-Content-Type-Options: nosniff."))
    out += _referrer_findings(values.get("referrer-policy", []))
    if _is_framable(policies, first("x-frame-options")):
        out.append(Finding("HDR-FRAMING", "medium", "Page can be framed (clickjacking)", "Add frame-ancestors 'none' or 'self'."))
    if "permissions-policy" not in values:
        out.append(Finding("HDR-PERMISSIONS", "info", "No Permissions-Policy", "Disable browser features the site does not use."))
    for cookie in values.get("set-cookie", []):
        out += _cookie_findings(cookie, https)
    if first("access-control-allow-origin") == "*" and first("access-control-allow-credentials").lower() == "true":
        out.append(
            Finding(
                "CORS-WILDCARD-CREDENTIALS",
                "medium",
                "Contradictory CORS policy (wildcard with credentials)",
                "Allow explicit origins only.",
            )
        )
    for key in ("server", "x-powered-by"):
        if re.search(r"\d\.\d", first(key)):
            out.append(
                Finding(
                    "HDR-VERSION-DISCLOSURE",
                    "info",
                    "Software version disclosed",
                    f"Remove the version from {key}.",
                    first(key)[:80],
                )
            )
    return out
