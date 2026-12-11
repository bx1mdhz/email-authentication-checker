"""Tests for the Email Authentication Checker.

All DNS lookups are mocked — tests never touch the network.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import db as dbmod
from app import create_app
from checker import (
    DKIM_SELECTORS,
    audit_domain,
    check_dkim,
    clean_domain,
    grade,
    parse_dkim,
    parse_dmarc,
    parse_spf,
    score_findings,
)
from demo_data import DEMO_DOMAINS, run_demo
from report import to_markdown

GOOD_KEY = "v=DKIM1; k=rsa; p=" + "A" * 344  # ~2064 bits


def make_resolvers(records):
    """Fake DNS resolvers from a dict: name -> {"TXT": [...], "MX": [...]}."""
    def txt(name):
        return list(records.get(name, {}).get("TXT", []))

    def mx(name):
        return list(records.get(name, {}).get("MX", []))

    return txt, mx


def good_records(domain="example.com"):
    return {
        domain: {
            "TXT": ["v=spf1 include:_spf.google.com -all"],
            "MX": [(1, "mx.%s" % domain)],
        },
        "google._domainkey.%s" % domain: {"TXT": [GOOD_KEY]},
        "_dmarc.%s" % domain: {
            "TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@%s; pct=100" % domain],
        },
    }


# --- domain cleaning ---------------------------------------------------------

def test_clean_domain_strips_scheme_www_and_dot():
    assert clean_domain("https://WWW.Example.com/path") == "example.com"
    assert clean_domain("  example.com. ") == "example.com"


def test_clean_domain_rejects_invalid():
    assert clean_domain("") == ""
    assert clean_domain("not a domain") == ""
    assert clean_domain("http://") == ""
    assert clean_domain("-bad-.com") == ""


# --- SPF parsing -------------------------------------------------------------

def test_parse_spf_valid_strict():
    p = parse_spf("v=spf1 include:_spf.google.com ip4:1.2.3.4 -all")
    assert p["valid"] is True
    assert p["all"] == "-all"
    assert p["includes"] == ["_spf.google.com"]
    assert p["lookup_count"] == 1


def test_parse_spf_plus_all_detected():
    p = parse_spf("v=spf1 +all")
    assert p["all"] == "+all"
    assert p["valid"] is True  # syntactically valid, but dangerous


def test_parse_spf_missing_version_invalid():
    p = parse_spf("include:_spf.google.com -all")
    assert p["valid"] is False
    assert any("v=spf1" in e for e in p["errors"])


def test_parse_spf_too_many_lookups():
    terms = " ".join("include:spf%d.example.com" % i for i in range(11))
    p = parse_spf("v=spf1 %s -all" % terms)
    assert p["lookup_count"] == 11
    assert p["valid"] is False
    assert any("11" in e for e in p["errors"])


def test_parse_spf_no_all_mechanism():
    p = parse_spf("v=spf1 include:_spf.google.com")
    assert p["valid"] is False
    assert any("all" in e for e in p["errors"])


# --- DMARC parsing -----------------------------------------------------------

def test_parse_dmarc_reject_with_rua_and_pct():
    p = parse_dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100")
    assert p["valid"] is True
    assert p["policy"] == "reject"
    assert p["rua"] == "mailto:dmarc@example.com"
    assert p["pct"] == 100


def test_parse_dmarc_policy_none():
    p = parse_dmarc("v=DMARC1; p=none")
    assert p["valid"] is True
    assert p["policy"] == "none"
    assert p["rua"] is None


def test_parse_dmarc_invalid_version():
    p = parse_dmarc("v=DMARC2; p=reject")
    assert p["valid"] is False


def test_parse_dmarc_bad_policy():
    p = parse_dmarc("v=DMARC1; p=delete")
    assert p["valid"] is False
    assert p["policy"] == "delete"


# --- DKIM parsing ------------------------------------------------------------

def test_parse_dkim_valid_key_bits():
    p = parse_dkim(GOOD_KEY)
    assert p["valid"] is True
    assert p["key_type"] == "rsa"
    assert p["key_bits"] == 344 * 6


def test_parse_dkim_missing_public_key():
    p = parse_dkim("v=DKIM1; k=rsa;")
    assert p["valid"] is False
    assert any("p=" in e for e in p["errors"])


def test_check_dkim_finds_selector():
    txt, _ = make_resolvers({
        "mail._domainkey.example.com": {"TXT": [GOOD_KEY]},
    })
    result = check_dkim("example.com", txt_resolver=txt)
    assert result["found"] is True
    assert result["selector"] == "mail"
    assert result["parsed"]["valid"] is True


def test_check_dkim_not_found():
    txt, _ = make_resolvers({})
    result = check_dkim("example.com", txt_resolver=txt)
    assert result["found"] is False
    assert result["selector"] is None
    assert result["tried"] == list(DKIM_SELECTORS)


# --- scoring / grading -------------------------------------------------------

def test_score_findings_weights():
    findings = [
        {"severity": "critical"},
        {"severity": "high"},
        {"severity": "medium"},
        {"severity": "low"},
        {"severity": "info"},
    ]
    assert score_findings(findings) == 100 - 25 - 15 - 8 - 3
    assert score_findings([{"severity": "critical"}] * 10) == 0


def test_grade_boundaries():
    assert grade(100) == "A" and grade(90) == "A"
    assert grade(89) == "B" and grade(75) == "B"
    assert grade(74) == "C" and grade(60) == "C"
    assert grade(59) == "D" and grade(40) == "D"
    assert grade(39) == "F" and grade(0) == "F"


# --- full audits (mocked DNS) ------------------------------------------------

def test_audit_good_domain_scores_100():
    txt, mx = make_resolvers(good_records())
    result = audit_domain("example.com", txt_resolver=txt, mx_resolver=mx)
    assert result["error"] is None
    assert result["score"] == 100
    assert result["grade"] == "A"
    assert result["spoofable"] is False
    assert result["spf"]["found"] is True
    assert result["dkim"]["found"] is True
    assert result["dmarc"]["found"] is True
    assert result["mx"]["found"] is True


def test_audit_no_spf_is_spoofable_and_fails():
    txt, mx = make_resolvers({
        "example.com": {"TXT": [], "MX": [(10, "mail.example.com")]},
        "_dmarc.example.com": {"TXT": []},
    })
    result = audit_domain("example.com", txt_resolver=txt, mx_resolver=mx)
    assert result["spoofable"] is True
    assert result["score"] == 10  # 100 - 25 (no SPF) - 25 (no DMARC) - 15 (no DKIM) - 25 (spoofable)
    assert result["grade"] == "F"
    codes = {f["code"] for f in result["findings"]}
    assert {"no-spf", "no-dmarc", "no-dkim", "spoofable"} <= codes


def test_audit_plus_all_is_critical():
    records = good_records()
    records["example.com"]["TXT"] = ["v=spf1 +all"]
    txt, mx = make_resolvers(records)
    result = audit_domain("example.com", txt_resolver=txt, mx_resolver=mx)
    codes = {f["code"] for f in result["findings"]}
    assert "spf-plus-all" in codes
    assert result["score"] == 75  # one critical finding


def test_audit_missing_mx_is_medium():
    records = good_records()
    records["example.com"]["MX"] = []
    txt, mx = make_resolvers(records)
    result = audit_domain("example.com", txt_resolver=txt, mx_resolver=mx)
    assert result["mx"]["found"] is False
    assert any(f["code"] == "no-mx" for f in result["findings"])
    assert result["score"] == 92


def test_audit_multiple_spf_records():
    records = good_records()
    records["example.com"]["TXT"] = [
        "v=spf1 include:_spf.google.com -all",
        "v=spf1 ip4:1.2.3.4 -all",
    ]
    txt, mx = make_resolvers(records)
    result = audit_domain("example.com", txt_resolver=txt, mx_resolver=mx)
    assert any(f["code"] == "multiple-spf" for f in result["findings"])
    assert result["score"] == 85


def test_audit_invalid_domain_returns_error():
    result = audit_domain("not a domain")
    assert result["error"] is not None
    assert result["score"] is None


def test_audit_dns_failure_returns_error():
    def failing_txt(name):
        raise RuntimeError("boom")

    result = audit_domain("example.com", txt_resolver=failing_txt)
    assert result["error"] is not None
    assert "boom" in result["error"]


# --- demos -------------------------------------------------------------------

def test_demos_exist_and_score_as_expected():
    assert set(DEMO_DOMAINS) == {"good", "no-dmarc", "no-spf"}
    assert run_demo("good")["score"] == 100
    assert run_demo("no-dmarc")["score"] == 67  # 100 - 25 (no DMARC) - 8 (~all)
    assert run_demo("no-spf")["score"] == 10
    assert run_demo("no-spf")["spoofable"] is True
    assert run_demo("unknown") is None


# --- database ----------------------------------------------------------------

def test_db_save_list_get_round_trip(tmp_path):
    db_path = str(tmp_path / "checks.db")
    txt, mx = make_resolvers(good_records())
    result = audit_domain("example.com", txt_resolver=txt, mx_resolver=mx)
    with dbmod.init_db(db_path) as c:
        audit_id = dbmod.save_audit(c, result)
        rows = dbmod.list_audits(c)
    assert len(rows) == 1
    assert rows[0]["domain"] == "example.com"
    assert rows[0]["score"] == 100
    with dbmod.init_db(db_path) as c:
        loaded = dbmod.get_audit(c, audit_id)
    assert loaded["domain"] == "example.com"
    assert loaded["dmarc"]["parsed"]["policy"] == "reject"
    assert loaded["dkim"]["selector"] == "google"
    with dbmod.init_db(db_path) as c:
        assert dbmod.get_audit(c, 9999) is None


# --- report ------------------------------------------------------------------

def test_report_markdown_contains_key_facts():
    result = run_demo("no-spf")
    md = to_markdown(result)
    assert "# Email Authentication Check — demo-blog.example" in md
    assert "**Score:** 10/100 (grade F)" in md
    assert "Spoofable:** YES" in md
    assert "| SPF | MISSING |" in md
    assert "BY: KADIM Mohamed" in md


# --- CLI ---------------------------------------------------------------------

def test_cli_demo_returns_zero(capsys):
    from cli import main

    assert main(["--demo", "good"]) == 0
    out = capsys.readouterr().out
    assert "Score: 100/100 (grade A)" in out


def test_cli_no_args_errors():
    from cli import main

    try:
        main([])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("expected SystemExit")


# --- Flask app ---------------------------------------------------------------

def test_flask_index_and_demo_audit(tmp_path):
    app = create_app(db_path=str(tmp_path / "web.db"))
    client = app.test_client()
    assert client.get("/").status_code == 200
    resp = client.post("/audit", data={"demo": "no-dmarc"}, follow_redirects=True)
    assert resp.status_code == 200
    assert b"demo-shop.example" in resp.data
    assert b"67/100" in resp.data
    assert client.get("/report/9999").status_code == 404
    assert client.get("/report/1.md").status_code == 200
