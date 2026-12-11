"""Markdown report generator for email authentication checks."""


def to_markdown(audit):
    lines = []
    lines.append("# Email Authentication Check — %s" % audit.get("domain", ""))
    lines.append("")
    lines.append("**Score:** %s/100 (grade %s)" % (audit.get("score"), audit.get("grade")))
    lines.append("**Spoofable:** %s" % ("YES — anyone can forge mail from this domain"
                                        if audit.get("spoofable") else "No"))
    lines.append("")
    counts = audit.get("counts", {})
    parts = ["%s: %d" % (sev, counts.get(sev, 0))
             for sev in ("critical", "high", "medium", "low", "info")
             if counts.get(sev, 0)]
    lines.append("**Findings:** " + (", ".join(parts) if parts else "none"))
    lines.append("")
    lines.append("## Records")
    lines.append("")
    lines.append("| Check | Result |")
    lines.append("| --- | --- |")
    spf = audit.get("spf", {})
    dkim = audit.get("dkim", {})
    dmarc = audit.get("dmarc", {})
    mx = audit.get("mx", {})
    if spf.get("found"):
        parsed = spf.get("parsed") or {}
        lines.append("| SPF | %s (ending %s, %d DNS lookups) |" % (
            "valid" if parsed.get("valid") else "INVALID",
            parsed.get("all") or "?",
            parsed.get("lookup_count", 0)))
    else:
        lines.append("| SPF | MISSING |")
    if dkim.get("found"):
        parsed = dkim.get("parsed") or {}
        lines.append("| DKIM | found (selector '%s', ~%s-bit key) |" % (
            dkim.get("selector"), parsed.get("key_bits") or "?"))
    else:
        lines.append("| DKIM | NOT FOUND (tried: %s) |" % ", ".join(dkim.get("tried", [])))
    if dmarc.get("found"):
        parsed = dmarc.get("parsed") or {}
        lines.append("| DMARC | policy '%s'%s |" % (
            parsed.get("policy"),
            (", pct=%d" % parsed["pct"]) if parsed.get("pct") is not None else ""))
    else:
        lines.append("| DMARC | MISSING |")
    if mx.get("found"):
        lines.append("| MX | %s |" % ", ".join(
            "%s (pref %d)" % (host, pref) for pref, host in mx.get("records", [])))
    else:
        lines.append("| MX | MISSING |")
    lines.append("")
    if spf.get("records"):
        lines.append("**SPF record:** `%s`" % spf["records"][0])
        lines.append("")
    if dkim.get("record"):
        lines.append("**DKIM record (%s):** `%s`" % (dkim.get("selector"), dkim["record"][:80] + "…"))
        lines.append("")
    if dmarc.get("records"):
        lines.append("**DMARC record:** `%s`" % dmarc["records"][0])
        lines.append("")
    lines.append("## Findings and fixes")
    lines.append("")
    if audit.get("findings"):
        for finding in audit["findings"]:
            lines.append("- **[%s] %s** — %s" % (
                finding["severity"].upper(), finding.get("check", "site"), finding["message"]))
            lines.append("  - Fix: %s" % finding["fix"])
    else:
        lines.append("No problems found.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("Made with the Email Authentication Checker. BY: KADIM Mohamed.")
    lines.append("")
    lines.append("Legal note: only check domains you own or have written "
                 "permission to test. This tool only reads public DNS records "
                 "and never sends email or spoofs anything.")
    return "\n".join(lines) + "\n"
