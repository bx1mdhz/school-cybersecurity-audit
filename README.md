# School Cybersecurity Audit Platform v1

**A teacher-friendly cybersecurity audit for a school — with a real score and a report in French and English.**

A defensive Python tool built for a school project report. It audits a
school in 5 areas — website, student-data handling, password policy,
Wi-Fi and backups — with each item pass/fail and evidence, an overall
score 0–100, and a Markdown report in French and English that a teacher
can read.

> ⚠️ **Legal warning — read this first.**
> Only audit a school **you belong to** or have **written permission**
> to audit (for example a school project with your teacher's permission).
> Website checks are passive — they only read public pages and headers
> and never change anything. This tool contains no exploit code and no
> attack features.

## What it audits (18 items, 0–100 score)

| Area | Items | Weight | How it is checked |
|---|---|---|---|
| School website | 5 | 25 | Automatic, passive URL checks (headers, version exposed, readme.html, xmlrpc.php, directory listing) |
| Student-data handling | 4 | 25 | Checklist: inventory, access, consent, retention |
| Password policy | 3 | 20 | Checklist: length ≥ 12, unique admin passwords, 2FA |
| Wi-Fi | 3 | 15 | Checklist: password, router admin password, guest network |
| Backups | 3 | 15 | Checklist: backups exist, off-site copy, restore tested |

## Score levels

- **80–100 Excellent** · **60–79 Good** · **40–59 Needs work** · **0–39 At risk**

## Run it

```bash
cd school-cybersecurity-audit
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Enter the school name, city and (optional) website URL.
2. Answer each checklist item: Pass / Fail / N/A, with evidence.
3. Click **Run audit & get score** — website checks run automatically.
4. Download the report in English or French.

## CLI

```bash
# Passive website checks only
python school_audit.py website https://example-school.ma

# Full audit (manual answers from a JSON file, see demo_answers.json)
python school_audit.py audit --school "Lycée Al Idrissi" --city "Agadir" \
    --website https://example-school.ma --answers demo_answers.json \
    --output report.md --lang fr

# Render a report for a saved audit
python school_audit.py report 1 --lang fr --output report-fr.md

# Past audits
python school_audit.py history

# Seed a demo school audit (fictional school, runs offline)
python school_audit.py demo
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (audit form, score, reports EN/FR) |
| `school_audit.py` | Command-line interface |
| `auditor.py` | 18-item checklist, passive website checks, 0–100 score, EN/FR reports |
| `db.py` | SQLite audit history (`school_audit.db`) |
| `templates/`, `static/` | Web UI |
| `tests/test_school_audit.py` | Unit tests (pytest) |
| `create_demo_school.py` | Seeds a demo school profile + sample audit |
| `demo_answers.json` | Example manual answers for the CLI |

## Test it (no real school needed)

```bash
pip install pytest
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
