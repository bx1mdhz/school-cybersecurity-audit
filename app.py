#!/usr/bin/env python3
"""School Cybersecurity Audit Platform v1 — Flask web UI.

Defensive / legal only. Only audit a school you belong to or have written
permission to audit (for example a school project with the teacher's
permission). Website checks are passive and never change anything.
"""
from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
from auditor import (CATEGORIES, CHECKLIST, render_report_markdown,
                     run_audit)

app = Flask(__name__)
app.secret_key = "school-audit-local-only-change-me"


def _checklist_by_category():
    grouped = []
    for cat in CATEGORIES:
        items = [d for d in CHECKLIST if d["category"] == cat["id"]]
        grouped.append({**cat, "items": items})
    return grouped


@app.route("/", methods=["GET"])
def index():
    audits = dbmod.list_audits()
    return render_template("index.html", audits=audits,
                           grouped=_checklist_by_category(),
                           message=None)


@app.route("/audit", methods=["POST"])
def do_audit():
    school_name = request.form.get("school_name", "").strip()
    city = request.form.get("city", "").strip()
    website = request.form.get("website", "").strip()
    contact = request.form.get("contact", "").strip()
    if not school_name:
        return render_template("index.html", audits=dbmod.list_audits(),
                               grouped=_checklist_by_category(),
                               message="Please enter the school name.")
    answers = {}
    for d in CHECKLIST:
        if d["kind"] != "manual":
            continue
        status = request.form.get(f"status_{d['id']}", "na")
        evidence = request.form.get(f"evidence_{d['id']}", "").strip()
        answers[d["id"]] = {"status": status, "evidence": evidence}
    try:
        audit = run_audit(school_name, city, website=website,
                          contact=contact, answers=answers)
    except Exception as exc:  # noqa: BLE001 - show the error in the UI
        return render_template("index.html", audits=dbmod.list_audits(),
                               grouped=_checklist_by_category(),
                               message=f"Audit failed: {exc}")
    audit_id = dbmod.save_audit(audit)
    return redirect(url_for("report", audit_id=audit_id))


@app.route("/report/<int:audit_id>", methods=["GET"])
def report(audit_id):
    audit = dbmod.get_audit(audit_id)
    if not audit:
        return "Report not found.", 404
    lang = request.args.get("lang", "en")
    fmt = request.args.get("format", "html")
    if fmt == "md":
        md = render_report_markdown(audit, lang=lang)
        return md, 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition":
                f"attachment; filename=school-audit-{audit_id}-{lang}.md",
        }
    return render_template("report.html", audit=audit, lang=lang,
                           grouped=_checklist_by_category())


if __name__ == "__main__":
    print("School Cybersecurity Audit Platform v1 — http://127.0.0.1:3131")
    print("Defensive use only: only audit a school with permission.")
    app.run(host="127.0.0.1", port=3131, debug=False)
