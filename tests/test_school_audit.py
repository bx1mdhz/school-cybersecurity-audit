"""Tests for the School Cybersecurity Audit Platform v1.

Website checks are mocked — no real site is contacted.
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
from auditor import (  # noqa: E402
    CHECKLIST,
    _level,
    _score,
    check_website,
    render_report_markdown,
    run_audit,
)
from create_demo_school import DEMO_ANSWERS, DEMO_SCHOOL  # noqa: E402


def _all_answers(status):
    return {d["id"]: {"status": status, "evidence": "test"}
            for d in CHECKLIST if d["kind"] == "manual"}


def test_checklist_weights_sum_to_100():
    assert sum(d["weight"] for d in CHECKLIST) == 100
    assert len(CHECKLIST) == 18
    kinds = {d["kind"] for d in CHECKLIST}
    assert kinds == {"auto", "manual"}
    assert sum(1 for d in CHECKLIST if d["kind"] == "auto") == 5
    assert sum(1 for d in CHECKLIST if d["kind"] == "manual") == 13


def test_all_pass_scores_100():
    audit = run_audit("Test School", "Agadir", answers=_all_answers("pass"))
    assert audit.score == 100
    assert audit.level == "Excellent"
    assert len(audit.items) == 18


def test_all_fail_scores_0():
    audit = run_audit("Test School", "Agadir", answers=_all_answers("fail"))
    assert audit.score == 0
    assert audit.level == "At risk"


def test_na_items_excluded_from_score():
    answers = _all_answers("pass")
    answers["pwd_2fa"] = {"status": "na", "evidence": "not offered"}
    audit = run_audit("Test School", "Agadir", answers=answers)
    assert audit.score == 100  # the n/a item simply does not count


def test_partial_score_is_weighted():
    answers = {d["id"]: {"status": "fail", "evidence": "test"}
               for d in CHECKLIST if d["kind"] == "manual"}
    # Only the 10-weight data_inventory passes: 10 / 75 applicable = 13.
    answers["data_inventory"] = {"status": "pass", "evidence": "test"}
    audit = run_audit("Test School", "Agadir", answers=answers)
    assert audit.score == 13


def test_level_boundaries():
    assert _level(100) == "Excellent"
    assert _level(80) == "Excellent"
    assert _level(79) == "Good"
    assert _level(60) == "Good"
    assert _level(59) == "Needs work"
    assert _level(40) == "Needs work"
    assert _level(39) == "At risk"
    assert _level(0) == "At risk"


def test_demo_audit_is_mixed():
    audit = run_audit(answers=DEMO_ANSWERS, **DEMO_SCHOOL)
    assert audit.school_name == "Lycée Al Idrissi (DEMO)"
    assert audit.score == 43
    assert audit.level == "Needs work"
    assert audit.passed_count == 5
    assert len(audit.failed) == 7


def test_no_website_marks_auto_items_na():
    audit = run_audit("Test School", "Agadir", answers=_all_answers("pass"))
    auto = [i for i in audit.items if i.kind == "auto"]
    assert len(auto) == 5
    assert all(i.status == "na" for i in auto)
    assert all("No website URL" in i.evidence for i in auto)


class _FakeResponse:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


def _fake_session(monkeypatch, mapping):
    """mapping: path suffix -> _FakeResponse. '/' key is the home page."""
    session = MagicMock()

    def _get(url, timeout=10, allow_redirects=True):
        # Longest suffix first, so "/wp-content/uploads/" beats "/".
        for suffix, resp in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
            if url.endswith(suffix):
                return resp
        return _FakeResponse(404, "")

    session.get.side_effect = _get
    monkeypatch.setattr("auditor.requests.Session", lambda: session)


def test_website_all_good(monkeypatch):
    good_headers = {"Strict-Transport-Security": "max-age=1",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "geolocation=()"}
    _fake_session(monkeypatch, {
        "/": _FakeResponse(200, "<html><head></head></html>", good_headers),
        "/readme.html": _FakeResponse(404, ""),
        "/xmlrpc.php": _FakeResponse(404, ""),
        "/wp-content/uploads/": _FakeResponse(403, ""),
    })
    items = check_website("https://school.example.ma")
    assert len(items) == 5
    assert all(i.status == "pass" for i in items), \
        [(i.id, i.status, i.evidence) for i in items]


def test_website_all_bad(monkeypatch):
    _fake_session(monkeypatch, {
        "/": _FakeResponse(200,
                           '<html><meta name="generator" content="WordPress 6.7"></html>',
                           {}),
        "/readme.html": _FakeResponse(200, "WordPress readme"),
        "/xmlrpc.php": _FakeResponse(405, "XML-RPC server accepts POST requests only."),
        "/wp-content/uploads/": _FakeResponse(200, "<title>Index of /wp-content/uploads/</title>"),
    })
    items = check_website("https://school.example.ma")
    assert len(items) == 5
    assert all(i.status == "fail" for i in items), \
        [(i.id, i.status, i.evidence) for i in items]
    assert "Missing headers" in next(i for i in items if i.id == "web_headers").evidence


def test_website_unreachable_marks_na(monkeypatch):
    session = MagicMock()
    session.get.side_effect = Exception("connection failed")
    # check_website catches requests.RequestException only; simulate that:
    import requests as req
    session.get.side_effect = req.RequestException("down")
    monkeypatch.setattr("auditor.requests.Session", lambda: session)
    items = check_website("https://down.example.ma")
    assert len(items) == 5
    assert all(i.status == "na" for i in items)
    assert all("Could not reach" in i.evidence for i in items)


def test_report_markdown_english():
    audit = run_audit(answers=DEMO_ANSWERS, **DEMO_SCHOOL)
    md = render_report_markdown(audit.to_dict(), lang="en")
    assert "# School Cybersecurity Audit Report" in md
    assert "Lycée Al Idrissi (DEMO)" in md
    assert "43/100" in md
    assert "Needs work" in md
    assert "## Student data handling" in md
    assert "BY: KADIM Mohamed" in md


def test_report_markdown_french():
    audit = run_audit(answers=DEMO_ANSWERS, **DEMO_SCHOOL)
    md = render_report_markdown(audit.to_dict(), lang="fr")
    assert "# Rapport d'audit cybersécurité — école" in md
    assert "## Gestion des données des élèves" in md
    assert "## Sauvegardes" in md
    assert "43/100" in md


def test_db_save_and_get(tmp_path):
    dbpath = tmp_path / "test-audit.db"
    audit = run_audit(answers=DEMO_ANSWERS, **DEMO_SCHOOL)
    audit_id = dbmod.save_audit(audit, path=dbpath)
    row = dbmod.get_audit(audit_id, path=dbpath)
    assert row["school_name"] == "Lycée Al Idrissi (DEMO)"
    assert row["score"] == 43
    assert len(row["items"]) == 18
    assert dbmod.get_audit(9999, path=dbpath) is None
    assert len(dbmod.list_audits(path=dbpath)) == 1


def test_flask_audit_flow(tmp_path, monkeypatch):
    dbpath = tmp_path / "flask-audit.db"
    import app as appmod
    monkeypatch.setattr(appmod.dbmod, "DB_PATH", dbpath)
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"School Cybersecurity Audit" in resp.data
    form = {"school_name": "Lycée Test", "city": "Agadir",
            "website": "", "contact": ""}
    for item_id, ans in DEMO_ANSWERS.items():
        form[f"status_{item_id}"] = ans["status"]
        form[f"evidence_{item_id}"] = ans["evidence"]
    resp = client.post("/audit", data=form, follow_redirects=True)
    assert resp.status_code == 200
    assert b"43/100" in resp.data
    resp = client.get("/report/1?format=md&lang=fr")
    assert resp.status_code == 200
    assert "Rapport d'audit".encode("utf-8") in resp.data
    resp = client.get("/report/9999")
    assert resp.status_code == 404
