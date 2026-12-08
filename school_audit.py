#!/usr/bin/env python3
"""School Cybersecurity Audit Platform v1 — command-line interface.

Defensive / legal only. Only audit a school you belong to or have written
permission to audit. Website checks are passive and never change anything.
"""
import argparse
import json
import sys
from pathlib import Path

import db as dbmod
from auditor import check_website, render_report_markdown, run_audit


def _print_audit(audit):
    print(f"School : {audit.school_name} ({audit.city})")
    print(f"Website: {audit.website or '—'}")
    print(f"Score  : {audit.score}/100 — {audit.level}")
    print()
    for item in audit.items:
        status = {"pass": "PASS", "fail": "FAIL", "na": "n/a"}.get(item.status, "?")
        print(f"[{status}] {item.title}")
        print(f"        {item.evidence}")
    print()


def cmd_website(args):
    items = check_website(args.url)
    for item in items:
        status = {"pass": "PASS", "fail": "FAIL", "na": "n/a"}.get(item.status, "?")
        print(f"[{status}] {item.title}")
        print(f"        {item.evidence}")
    return 0


def cmd_audit(args):
    answers = {}
    if args.answers:
        try:
            answers = json.loads(Path(args.answers).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Error reading answers file: {exc}", file=sys.stderr)
            return 2
    audit = run_audit(args.school, args.city, website=args.website or "",
                      contact=args.contact or "", answers=answers)
    _print_audit(audit)
    audit_id = dbmod.save_audit(audit)
    print(f"Saved as audit #{audit_id}.")
    if args.output:
        Path(args.output).write_text(
            render_report_markdown(audit.to_dict(), lang=args.lang),
            encoding="utf-8")
        print(f"Report written to {args.output}")
    return 0


def cmd_report(args):
    audit = dbmod.get_audit(args.audit_id)
    if not audit:
        print(f"Error: audit #{args.audit_id} not found.", file=sys.stderr)
        return 2
    md = render_report_markdown(audit, lang=args.lang)
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(md)
    return 0


def cmd_history(args):
    rows = dbmod.list_audits(limit=args.limit)
    if not rows:
        print("No audits recorded yet.")
        return 0
    for r in rows:
        print(f"#{r['id']}  {r['created_at']}  {r['school_name']} ({r['city']})"
              f"  {r['score']:3}/100 {r['level']}")
    return 0


def cmd_demo(args):
    from create_demo_school import build_demo
    audit_id = build_demo()
    print(f"Demo school audit saved as #{audit_id}.")
    print(f"View it: python app.py, then open the report, or run:")
    print(f"  python school_audit.py report {audit_id} --lang en")
    print(f"  python school_audit.py report {audit_id} --lang fr")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="School Cybersecurity Audit Platform — defensive only. "
                    "Only audit a school with permission.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("website", help="Passive website checks for a URL")
    p.add_argument("url")
    p.set_defaults(func=cmd_website)

    p = sub.add_parser("audit", help="Run a full audit for a school")
    p.add_argument("--school", required=True)
    p.add_argument("--city", default="")
    p.add_argument("--website", default="")
    p.add_argument("--contact", default="")
    p.add_argument("--answers", help="JSON file with manual answers "
                   "{item_id: {status, evidence}}")
    p.add_argument("--output", help="Write a Markdown report to this file")
    p.add_argument("--lang", default="en", choices=["en", "fr"])
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("report", help="Render a Markdown report for a saved audit")
    p.add_argument("audit_id", type=int)
    p.add_argument("--lang", default="en", choices=["en", "fr"])
    p.add_argument("--output", help="Write the report to this file")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("history", help="List past audits")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("demo", help="Seed a demo school audit")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
