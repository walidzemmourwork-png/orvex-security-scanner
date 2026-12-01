from ..findings import Finding


def analyze_email_dns(txt: list[str], dmarc_txt: list[str], ds: list[str]) -> list[Finding]:
    out = []
    spf = [r for r in txt if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]
    if not spf:
        out.append(Finding("DNS-SPF-MISSING", "medium", "No SPF record", "Publish v=spf1 with your senders, or v=spf1 -all."))
    elif len(spf) > 1:
        out.append(Finding("DNS-SPF-MULTIPLE", "medium", "Several SPF records (permanent error)", "Merge them into one."))
    else:
        terms = spf[0].lower().split()
        if "+all" in terms or "all" in terms:
            out.append(Finding("DNS-SPF-ALLOW-ALL", "high", "SPF authorizes every sender", "End with ~all or -all.", spf[0]))
        elif "?all" in terms:
            out.append(
                Finding("DNS-SPF-NEUTRAL", "low", "SPF gives no verdict for other senders", "End with ~all or -all.", spf[0])
            )
        elif "~all" in terms:
            out.append(
                Finding("DNS-SPF-SOFTFAIL", "info", "SPF ends in softfail", "Consider -all once all senders are listed.", spf[0])
            )
        elif not any(t.lstrip("+-~?") == "all" or t.startswith("redirect=") for t in terms):
            out.append(
                Finding("DNS-SPF-NEUTRAL", "low", "SPF gives no verdict for other senders", "End with ~all or -all.", spf[0])
            )

    dmarc = [r for r in dmarc_txt if r.lower().startswith("v=dmarc1")]
    if len(dmarc) != 1:
        out.append(
            Finding(
                "DNS-DMARC-MISSING",
                "medium",
                "No single valid DMARC record",
                "Publish one record at _dmarc, starting with p=none and reports.",
            )
        )
    else:
        pairs = (part.partition("=") for part in dmarc[0].split(";"))
        tags = {key.strip().lower(): value.strip().lower() for key, _, value in pairs}
        policy = tags.get("p")
        if policy not in ("quarantine", "reject"):
            out.append(
                Finding(
                    "DNS-DMARC-NONE",
                    "medium",
                    "DMARC does not act on spoofed mail",
                    "After reviewing reports, move to quarantine then reject.",
                    dmarc[0],
                )
            )
        elif tags.get("pct", "100") != "100":
            out.append(Finding("DNS-DMARC-PARTIAL", "low", "DMARC applies to a fraction of mail", "Raise pct to 100.", dmarc[0]))
    if not ds:
        out.append(
            Finding("DNS-DNSSEC", "low", "No DS record: DNSSEC is not enabled", "Enable DNSSEC at the DNS host and registrar.")
        )
    return out
