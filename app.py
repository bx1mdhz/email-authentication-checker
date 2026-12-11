"""Email Authentication Checker — Flask web UI (port 3131).

Passive DNS reads only: it looks up SPF, DKIM, DMARC and MX records for
a domain the user owns or has written permission to test. Never sends
email, never spoofs anything.
"""

import os

from flask import Flask, abort, redirect, render_template, request, url_for

import db as dbmod
from checker import audit_domain
from demo_data import DEMO_DOMAINS, run_demo
from report import to_markdown

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "email_auth_checks.db")


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or DEFAULT_DB

    def conn():
        return dbmod.init_db(app.config["DB_PATH"])

    @app.route("/")
    def index():
        with conn() as c:
            history = dbmod.list_audits(c)
        return render_template("index.html", demos=DEMO_DOMAINS, history=history)

    @app.route("/audit", methods=["POST"])
    def audit():
        domain = (request.form.get("domain") or "").strip()
        demo = (request.form.get("demo") or "").strip()
        if demo:
            result = run_demo(demo)
            if result is None:
                abort(404)
        elif domain:
            result = audit_domain(domain)
        else:
            return redirect(url_for("index"))
        if result.get("error"):
            return render_template("index.html", demos=DEMO_DOMAINS,
                                   history=dbmod.list_audits(conn()),
                                   error=result["error"]), 400
        with conn() as c:
            audit_id = dbmod.save_audit(c, result)
        return redirect(url_for("show_report", audit_id=audit_id))

    @app.route("/report/<int:audit_id>")
    def show_report(audit_id):
        with conn() as c:
            audit = dbmod.get_audit(c, audit_id)
        if audit is None:
            abort(404)
        return render_template("report.html", audit=audit, audit_id=audit_id)

    @app.route("/report/<int:audit_id>.md")
    def show_report_md(audit_id):
        with conn() as c:
            audit = dbmod.get_audit(c, audit_id)
        if audit is None:
            abort(404)
        return app.response_class(to_markdown(audit), mimetype="text/markdown")

    return app


if __name__ == "__main__":
    # Port 3131 always — never 5000.
    create_app().run(host="127.0.0.1", port=3131, debug=False)
