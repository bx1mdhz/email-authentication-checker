"""Demo domains for the Email Authentication Checker.

These are invented domains with invented DNS records — no real domain,
no real mail. They let anyone try the checker without a live domain.
The demo data is served through a fake DNS resolver that answers only
for these names.
"""

from checker import audit_domain

# Fake DNS records, keyed by the exact DNS name queried.
# TXT values are lists of record strings; MX values are (preference, host).
FAKE_DNS = {
    "demo-good.example": {
        "TXT": [
            "v=spf1 include:_spf.google.com -all",
            "google-site-verification=demo-only-not-real",
        ],
        "MX": [(1, "aspmx.l.google.com"), (10, "alt1.aspmx.l.google.com")],
    },
    "google._domainkey.demo-good.example": {
        "TXT": [
            "v=DKIM1; k=rsa; p=" + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
            "x" * 300,
        ],
    },
    "_dmarc.demo-good.example": {
        "TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@demo-good.example; pct=100"],
    },
    "demo-shop.example": {
        "TXT": [
            "v=spf1 include:spf.protection.outlook.com ~all",
        ],
        "MX": [(0, "demo-shop-example.mail.protection.outlook.com")],
    },
    "selector1._domainkey.demo-shop.example": {
        "TXT": [
            "v=DKIM1; k=rsa; p=" + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
            "y" * 300,
        ],
    },
    "_dmarc.demo-shop.example": {
        "TXT": [],
    },
    "demo-blog.example": {
        "TXT": [
            "google-site-verification=demo-only-not-real",
        ],
        "MX": [(10, "mail.demo-blog.example")],
    },
    "_dmarc.demo-blog.example": {
        "TXT": [],
    },
}

DEMO_DOMAINS = {
    "good": {
        "label": "Good shop — SPF, DKIM and DMARC all set",
        "domain": "demo-good.example",
        "description": "A small shop with SPF ending in -all, a DKIM key and a DMARC policy of reject. Scores 100.",
    },
    "no-dmarc": {
        "label": "Shop missing DMARC",
        "domain": "demo-shop.example",
        "description": "SPF with a softfail (~all) and a DKIM key, but no DMARC record at all — receivers get no instructions for forged mail.",
    },
    "no-spf": {
        "label": "Blog with no SPF at all",
        "domain": "demo-blog.example",
        "description": "No SPF, no DKIM and no DMARC. Anyone can send mail pretending to be this domain — fully spoofable.",
    },
}


def _fake_resolver(rtype):
    def lookup(name):
        entry = FAKE_DNS.get(name, {})
        return list(entry.get(rtype, []))
    return lookup


def run_demo(name):
    """Audit one demo domain using the fake DNS data. Returns the audit
    result dict, or None for an unknown demo name."""
    demo = DEMO_DOMAINS.get(name)
    if demo is None:
        return None
    result = audit_domain(
        demo["domain"],
        txt_resolver=_fake_resolver("TXT"),
        mx_resolver=_fake_resolver("MX"),
    )
    result["demo"] = name
    result["demo_label"] = demo["label"]
    return result
