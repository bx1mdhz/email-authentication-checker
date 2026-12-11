"""Email Authentication Checker — command-line interface.

Usage:
    python cli.py --domain your-domain.com
    python cli.py --demo good
    python cli.py --demo no-spf --out report.md
    python cli.py --domain your-domain.com --db checks.db --out report.md

Passive DNS reads only. Only check domains you own or have written
permission to test. Never sends email, never spoofs anything.
"""

import argparse
import sys

import db as dbmod
from checker import audit_domain
from demo_data import DEMO_DOMAINS, run_demo
from report import to_markdown


def print_result(result):
    print("Domain: %s" % result.get("domain", ""))
    print("Score: %s/100 (grade %s)" % (result["score"], result["grade"]))
    print("Spoofable: %s" % ("YES" if result.get("spoofable") else "no"))
    print("")
    spf = result.get("spf", {})
    dkim = result.get("dkim", {})
    dmarc = result.get("dmarc", {})
    mx = result.get("mx", {})
    print("SPF:   %s" % ("; ".join(spf["records"]) if spf.get("found") else "MISSING"))
    if spf.get("parsed"):
        print("       ending %s, %d DNS lookups, %d include(s)"
              % (spf["parsed"].get("all"), spf["parsed"].get("lookup_count", 0),
                 len(spf["parsed"].get("includes", []))))
    if dkim.get("found"):
        print("DKIM:  selector '%s' found" % dkim["selector"])
    else:
        print("DKIM:  NOT FOUND (tried: %s)" % ", ".join(dkim.get("tried", [])))
    if dmarc.get("found"):
        parsed = dmarc.get("parsed") or {}
        print("DMARC: policy '%s'%s" % (
            parsed.get("policy"),
            (", pct=%d" % parsed["pct"]) if parsed.get("pct") is not None else ""))
    else:
        print("DMARC: MISSING")
    print("MX:    %s" % (", ".join("%s (pref %d)" % (h, p) for p, h in mx["records"])
                         if mx.get("found") else "MISSING"))
    print("")
    counts = result.get("counts", {})
    parts = ["%s: %d" % (sev, counts.get(sev, 0))
             for sev in ("critical", "high", "medium", "low", "info")
             if counts.get(sev, 0)]
    print("Findings: " + (", ".join(parts) if parts else "none"))
    print("")
    for finding in result.get("findings", []):
        print("[%s] %s: %s" % (finding["severity"].upper(),
                               finding.get("check", "site"), finding["message"]))
        print("       Fix: %s" % finding["fix"])


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check SPF, DKIM and DMARC for your own domain (passive DNS reads only).")
    parser.add_argument("--domain", help="domain to check (your own, or with written permission)")
    parser.add_argument("--demo", choices=sorted(DEMO_DOMAINS),
                        help="check a built-in demo domain instead of a live domain")
    parser.add_argument("--out", help="write a Markdown report to this file")
    parser.add_argument("--db", help="SQLite file to store the check in")
    args = parser.parse_args(argv)

    if args.demo:
        result = run_demo(args.demo)
    elif args.domain:
        result = audit_domain(args.domain)
    else:
        parser.error("give --domain or --demo")

    if result is None or result.get("error"):
        print("Error: %s" % (result.get("error") if result else "unknown demo"),
              file=sys.stderr)
        return 1

    print_result(result)

    if args.db:
        with dbmod.init_db(args.db) as c:
            audit_id = dbmod.save_audit(c, result)
        print("\nSaved as check #%d in %s" % (audit_id, args.db))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(result))
        print("Markdown report written to %s" % args.out)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
