"""Email Authentication Checker — defensive SPF / DKIM / DMARC checks.

Passive DNS reads only: it looks up the TXT and MX records of a domain
the user owns (or has permission to test) and checks whether the domain
is protected against email spoofing. It never sends email, never spoofs
anything and never attacks anything.

DNS lookups use dnspython when it is installed, otherwise they fall back
to the system ``nslookup`` command. Only check domains you own or have
written permission to test.
"""

from __future__ import annotations

import re
import subprocess
from urllib.parse import urlparse

__all__ = [
    "clean_domain",
    "parse_spf",
    "parse_dmarc",
    "parse_dkim",
    "check_dkim",
    "audit_domain",
    "grade",
    "score_findings",
    "resolve_txt",
    "resolve_mx",
    "DKIM_SELECTORS",
    "SPF_LOOKUP_LIMIT",
]

WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

SPF_LOOKUP_LIMIT = 10

# Selectors tried when looking for a DKIM record, in order.
DKIM_SELECTORS = ("default", "mail", "google", "selector1", "selector2")

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)

# SPF terms that each cost one DNS lookup (RFC 7208, section 10.1).
SPF_LOOKUP_TERMS = ("include", "a", "mx", "ptr", "exists", "redirect")


def clean_domain(domain):
    """Strip scheme/path/whitespace and validate a domain name.

    Returns the cleaned domain, or "" when it is not a valid domain.
    """
    raw = (domain or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    raw = raw.strip().rstrip(".")
    if raw.startswith("www."):
        raw = raw[4:]
    if not raw or not _DOMAIN_RE.match(raw):
        return ""
    return raw


# ---------------------------------------------------------------------------
# DNS lookups
# ---------------------------------------------------------------------------

def _resolve_with_dnspython(name, rtype):
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, rtype)
    except Exception:
        return []
    out = []
    for rdata in answers:
        if rtype == "TXT":
            out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
        else:  # MX
            out.append((int(rdata.preference), str(rdata.exchange).rstrip(".")))
    return out


def _nslookup_txt_lines(text):
    """Parse nslookup TXT output into one record per answer line."""
    records = []
    for line in text.splitlines():
        if "text =" not in line:
            continue
        chunks = re.findall(r'"([^"]*)"', line)
        if chunks:
            records.append("".join(chunks))
    return records


def _nslookup_mx_lines(text):
    records = []
    for line in text.splitlines():
        m = re.search(r"mail exchanger\s*=\s*(\d+)\s+(\S+)", line)
        if m:
            records.append((int(m.group(1)), m.group(2).rstrip(".")))
    return records


def _resolve_with_nslookup(name, rtype):
    try:
        proc = subprocess.run(
            ["nslookup", "-type=%s" % rtype, name],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return []
    if rtype == "TXT":
        return _nslookup_txt_lines(proc.stdout)
    return _nslookup_mx_lines(proc.stdout)


def _resolve(name, rtype):
    """One DNS lookup. Returns a list of records, or None if no lookup
    method is available on this machine."""
    try:
        import dns  # noqa: F401  (dnspython)
        return _resolve_with_dnspython(name, rtype)
    except ImportError:
        pass
    return _resolve_with_nslookup(name, rtype)


def resolve_txt(name):
    """All TXT records for a name. None = no DNS lookup method available."""
    return _resolve(name, "TXT")


def resolve_mx(name):
    """All MX records for a name as (preference, host) pairs.
    None = no DNS lookup method available."""
    return _resolve(name, "MX")


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------

def parse_spf(record):
    """Parse an SPF record string into a dict of its parts.

    Returns keys: raw, valid, version, mechanisms (list of terms),
    all (the 'all' mechanism, e.g. '-all'), includes, lookup_count,
    redirect, errors.
    """
    parsed = {
        "raw": record,
        "valid": False,
        "version": None,
        "mechanisms": [],
        "all": None,
        "includes": [],
        "lookup_count": 0,
        "redirect": None,
        "errors": [],
    }
    text = (record or "").strip()
    if not text:
        parsed["errors"].append("Empty SPF record.")
        return parsed
    terms = text.split()
    if not terms or terms[0].lower() != "v=spf1":
        parsed["errors"].append("SPF record must start with 'v=spf1'.")
        return parsed
    parsed["version"] = "v=spf1"
    for term in terms[1:]:
        parsed["mechanisms"].append(term)
        qualifier = term[0] if term and term[0] in "+-~?" else "+"
        body = term[1:] if qualifier != "+" or term[0] in "+-~?" else term
        # Split mechanism name from its value, e.g. include:_spf.example.com
        if ":" in body:
            name, value = body.split(":", 1)
        elif "=" in body:
            name, value = body.split("=", 1)
        else:
            name, value = body, None
        name = name.lower()
        if name == "all":
            if parsed["all"] is not None:
                parsed["errors"].append("More than one 'all' mechanism.")
            parsed["all"] = qualifier + "all"
        elif name == "include":
            if not value:
                parsed["errors"].append("include: without a domain.")
            else:
                parsed["includes"].append(value)
            parsed["lookup_count"] += 1
        elif name in ("a", "mx", "ptr", "exists"):
            parsed["lookup_count"] += 1
        elif name == "redirect":
            parsed["redirect"] = value
            parsed["lookup_count"] += 1
        elif name in ("ip4", "ip6"):
            if not value:
                parsed["errors"].append("%s without a value." % name)
        elif name in ("exp",):
            pass  # explanation record, no DNS lookup counted here
        else:
            parsed["errors"].append("Unknown SPF mechanism '%s'." % name)
    if parsed["all"] is None and parsed["redirect"] is None:
        parsed["errors"].append("SPF record has no 'all' mechanism and no redirect.")
    if parsed["lookup_count"] > SPF_LOOKUP_LIMIT:
        parsed["errors"].append(
            "SPF uses %d DNS lookups, over the limit of %d — some receivers "
            "will treat it as a permanent error." % (parsed["lookup_count"], SPF_LOOKUP_LIMIT))
    parsed["valid"] = not parsed["errors"]
    return parsed


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------

def parse_dmarc(record):
    """Parse a DMARC record string into a dict of its tags.

    Returns keys: raw, valid, policy, subdomain_policy, pct, rua, ruf,
    adkim, aspf, fo, errors.
    """
    parsed = {
        "raw": record,
        "valid": False,
        "policy": None,
        "subdomain_policy": None,
        "pct": None,
        "rua": None,
        "ruf": None,
        "adkim": None,
        "aspf": None,
        "fo": None,
        "errors": [],
    }
    text = (record or "").strip()
    if not text:
        parsed["errors"].append("Empty DMARC record.")
        return parsed
    tags = {}
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            parsed["errors"].append("DMARC tag '%s' has no '='." % part)
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in tags:
            parsed["errors"].append("DMARC tag '%s' appears twice." % key)
        tags[key] = value
    if tags.get("v", "").upper() != "DMARC1":
        parsed["errors"].append("DMARC record must start with 'v=DMARC1'.")
        return parsed
    parsed["policy"] = tags.get("p")
    if parsed["policy"] not in ("none", "quarantine", "reject"):
        parsed["errors"].append(
            "DMARC policy must be none, quarantine or reject (got '%s')."
            % parsed["policy"])
    parsed["subdomain_policy"] = tags.get("sp")
    if parsed["subdomain_policy"] is not None and parsed["subdomain_policy"] not in ("none", "quarantine", "reject"):
        parsed["errors"].append(
            "DMARC subdomain policy must be none, quarantine or reject.")
    pct = tags.get("pct")
    if pct is not None:
        try:
            parsed["pct"] = int(pct)
            if not 0 <= parsed["pct"] <= 100:
                parsed["errors"].append("DMARC pct must be between 0 and 100.")
        except ValueError:
            parsed["errors"].append("DMARC pct is not a number: '%s'." % pct)
    parsed["rua"] = tags.get("rua")
    parsed["ruf"] = tags.get("ruf")
    parsed["adkim"] = tags.get("adkim")
    parsed["aspf"] = tags.get("aspf")
    parsed["fo"] = tags.get("fo")
    parsed["valid"] = not parsed["errors"]
    return parsed


# ---------------------------------------------------------------------------
# DKIM
# ---------------------------------------------------------------------------

def parse_dkim(record):
    """Parse a DKIM public-key record. Returns dict with valid, key_type,
    key_bits (estimated from the base64 public key) and errors."""
    parsed = {"raw": record, "valid": False, "key_type": None,
              "key_bits": None, "errors": []}
    text = (record or "").strip()
    if not text:
        parsed["errors"].append("Empty DKIM record.")
        return parsed
    tags = {}
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            parsed["errors"].append("DKIM tag '%s' has no '='." % part)
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    if tags.get("v", "").upper() != "DKIM1":
        parsed["errors"].append("DKIM record must start with 'v=DKIM1'.")
        return parsed
    parsed["key_type"] = tags.get("k", "rsa")
    pubkey = tags.get("p")
    if not pubkey:
        parsed["errors"].append("DKIM record has no public key (p=).")
    else:
        # Base64: 4 characters carry 24 bits, minus padding.
        clean = pubkey.rstrip("=")
        parsed["key_bits"] = len(clean) * 6
    parsed["valid"] = not parsed["errors"]
    return parsed


def check_dkim(domain, txt_resolver=None, selectors=DKIM_SELECTORS):
    """Try common DKIM selectors. Returns a dict with found (bool),
    selector, record and parsed DKIM data."""
    resolver = txt_resolver or resolve_txt
    result = {"found": False, "selector": None, "record": None,
              "parsed": None, "tried": list(selectors)}
    for selector in selectors:
        name = "%s._domainkey.%s" % (selector, domain)
        try:
            records = resolver(name)
        except Exception:
            records = []
        if records is None:
            continue
        for record in records:
            if record.strip().lower().startswith("v=dkim1"):
                result["found"] = True
                result["selector"] = selector
                result["record"] = record
                result["parsed"] = parse_dkim(record)
                return result
    return result


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def score_findings(findings):
    """0-100 score: start at 100, subtract a weight per finding."""
    total = sum(WEIGHTS.get(f["severity"], 0) for f in findings)
    return max(0, 100 - total)


def grade(score):
    """Letter grade for a 0-100 score."""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


# ---------------------------------------------------------------------------
# Full audit
# ---------------------------------------------------------------------------

def _find_spf(records):
    """SPF records among a domain's TXT records (can be 0, 1 or more)."""
    return [r for r in records
            if r.strip().lower().startswith("v=spf1")]


def _find_dmarc(records):
    return [r for r in records
            if r.strip().lower().startswith("v=dmarc1")]


def audit_domain(domain, txt_resolver=None, mx_resolver=None):
    """Audit one domain's email authentication. Returns a result dict.

    txt_resolver / mx_resolver let callers (tests, demos) inject fake DNS
    data; by default the real DNS lookup is used.
    """
    domain = clean_domain(domain)
    result = {
        "domain": domain,
        "error": None,
        "score": None,
        "grade": None,
        "findings": [],
        "counts": {},
        "spf": {"found": False, "records": [], "parsed": None},
        "dkim": {"found": False, "selector": None, "record": None,
                 "parsed": None, "tried": list(DKIM_SELECTORS)},
        "dmarc": {"found": False, "records": [], "parsed": None},
        "mx": {"found": False, "records": []},
        "spoofable": False,
    }
    if not domain:
        result["error"] = "Not a valid domain name."
        return result

    txt = txt_resolver or resolve_txt
    mx = mx_resolver or resolve_mx

    try:
        txt_records = txt(domain)
    except Exception as exc:
        result["error"] = "DNS lookup failed: %s" % exc
        return result
    if txt_records is None:
        result["error"] = ("No DNS lookup method is available on this machine "
                           "(install dnspython or make sure nslookup exists).")
        return result

    try:
        mx_records = mx(domain)
    except Exception:
        mx_records = []
    if mx_records:
        result["mx"]["found"] = True
        result["mx"]["records"] = sorted(mx_records)

    findings = []

    def add(severity, code, message, fix):
        findings.append({
            "check": code,
            "severity": severity,
            "code": code,
            "message": message,
            "fix": fix,
        })

    # ---- MX ----
    if not result["mx"]["found"]:
        add("medium", "no-mx",
            "No MX record: this domain cannot receive email, so its mail "
            "setup is incomplete.",
            "Add an MX record pointing to your mail provider (for example "
            "Google Workspace or Microsoft 365).")

    # ---- SPF ----
    spf_records = _find_spf(txt_records)
    if not spf_records:
        add("critical", "no-spf",
            "No SPF record: anyone on the internet can send email that "
            "claims to be from @%s." % domain,
            "Publish a TXT record for %s starting with 'v=spf1' and ending "
            "with '-all', listing only the servers allowed to send your mail." % domain)
    else:
        result["spf"]["found"] = True
        result["spf"]["records"] = spf_records
        if len(spf_records) > 1:
            add("high", "multiple-spf",
                "More than one SPF record (%d) — receivers treat this as a "
                "permanent error and ignore SPF." % len(spf_records),
                "Merge all your SPF rules into a single TXT record for %s." % domain)
        parsed = parse_spf(spf_records[0])
        result["spf"]["parsed"] = parsed
        if not parsed["valid"]:
            for err in parsed["errors"]:
                add("high", "spf-invalid",
                    "SPF record problem: %s" % err,
                    "Fix the SPF record so it is valid: 'v=spf1' followed by "
                    "your allowed senders, ending with '-all'.")
        elif parsed["all"] == "+all":
            add("critical", "spf-plus-all",
                "SPF ends with +all: it allows every server in the world to "
                "send mail as @%s." % domain,
                "Change '+all' to '-all' at the end of the SPF record.")
        elif parsed["all"] == "~all":
            add("medium", "spf-softfail",
                "SPF ends with ~all (softfail): receivers may still accept "
                "forged mail from @%s." % domain,
                "When you are sure your SPF lists all your senders, change "
                "'~all' to '-all'.")
        elif parsed["all"] == "?all":
            add("medium", "spf-neutral",
                "SPF ends with ?all (neutral): it tells receivers nothing "
                "about forged mail.",
                "Change '?all' to '-all' once your sender list is complete.")
        if parsed["lookup_count"] > SPF_LOOKUP_LIMIT:
            add("high", "spf-too-many-lookups",
                "SPF needs %d DNS lookups, over the limit of %d — receivers "
                "may reject it." % (parsed["lookup_count"], SPF_LOOKUP_LIMIT),
                "Remove unused 'include:' entries or flatten them into 'ip4:' "
                "addresses to get under 10 lookups.")
        if parsed["includes"]:
            add("info", "spf-includes",
                "SPF includes %d other domain(s): %s."
                % (len(parsed["includes"]), ", ".join(parsed["includes"])),
                "Keep includes to services you still use; remove old ones.")

    # ---- DKIM ----
    dkim = check_dkim(domain, txt_resolver=txt)
    result["dkim"] = dkim
    if not dkim["found"]:
        add("high", "no-dkim",
            "No DKIM record found for the usual selectors (%s) — mail from "
            "@%s is not signed." % (", ".join(DKIM_SELECTORS), domain),
            "Turn on DKIM signing at your mail provider and publish the "
            "public key as a TXT record under <selector>._domainkey.%s." % domain)
    elif dkim["parsed"] and not dkim["parsed"]["valid"]:
        for err in dkim["parsed"]["errors"]:
            add("high", "dkim-invalid",
                "DKIM record problem (selector '%s'): %s" % (dkim["selector"], err),
                "Re-publish the DKIM public key from your mail provider.")
    elif dkim["parsed"] and dkim["parsed"]["key_bits"] is not None \
            and dkim["parsed"]["key_bits"] < 1024:
        add("high", "dkim-weak-key",
            "DKIM key (selector '%s') is only about %d bits — too short to "
            "trust." % (dkim["selector"], dkim["parsed"]["key_bits"]),
            "Generate a new DKIM key of at least 2048 bits at your mail provider.")

    # ---- DMARC ----
    dmarc_records = _find_dmarc(_dmarc_txt(txt, domain))
    if not dmarc_records:
        add("critical", "no-dmarc",
            "No DMARC record: receivers get no instruction about what to do "
            "with mail that fails SPF/DKIM for @%s." % domain,
            "Publish a TXT record for _dmarc.%s, starting with "
            "'v=DMARC1; p=quarantine; rua=mailto:dmarc@%s'." % (domain, domain))
    else:
        result["dmarc"]["found"] = True
        result["dmarc"]["records"] = dmarc_records
        parsed = parse_dmarc(dmarc_records[0])
        result["dmarc"]["parsed"] = parsed
        if not parsed["valid"]:
            for err in parsed["errors"]:
                add("high", "dmarc-invalid",
                    "DMARC record problem: %s" % err,
                    "Fix the DMARC record: it must start with 'v=DMARC1' and "
                    "include a policy (p=none, quarantine or reject).")
        elif parsed["policy"] == "none":
            add("medium", "dmarc-policy-none",
                "DMARC policy is 'none': it only monitors — forged mail is "
                "still delivered.",
                "After a few weeks of monitoring, move the policy to "
                "'p=quarantine', then 'p=reject'.")
        elif parsed["policy"] == "quarantine":
            add("low", "dmarc-policy-quarantine",
                "DMARC policy is 'quarantine': forged mail goes to spam, "
                "which is good but not the strongest setting.",
                "When you are confident, move the policy to 'p=reject'.")
        if parsed["pct"] is not None and parsed["pct"] < 100:
            add("low", "dmarc-pct",
                "DMARC applies to only %d%% of mail (pct=%d)."
                % (parsed["pct"], parsed["pct"]),
                "Raise 'pct' to 100 once you are confident the policy is safe.")
        if not parsed["rua"]:
            add("low", "dmarc-no-rua",
                "DMARC has no rua= address, so you get no reports about who "
                "sends mail as @%s." % domain,
                "Add 'rua=mailto:dmarc@%s' to the DMARC record." % domain)

    # ---- Spoofable? ----
    if not result["spf"]["found"] and not result["dmarc"]["found"]:
        result["spoofable"] = True
        add("critical", "spoofable",
            "This domain is spoofable: with no SPF and no DMARC, anyone can "
            "send email pretending to be @%s." % domain,
            "Publish an SPF record ending with '-all' AND a DMARC record "
            "with p=reject — that is the minimum that stops spoofing.")

    result["findings"] = findings
    result["score"] = score_findings(findings)
    result["grade"] = grade(result["score"])
    result["counts"] = {sev: sum(1 for f in findings if f["severity"] == sev)
                        for sev in ("critical", "high", "medium", "low", "info")}
    return result


def _dmarc_txt(txt_resolver, domain):
    """TXT records of the _dmarc subdomain (empty list on any failure)."""
    try:
        records = txt_resolver("_dmarc.%s" % domain)
    except Exception:
        return []
    return records or []
