#!/usr/bin/env python3
"""Seed a demo school audit for the School Cybersecurity Audit Platform.

Demo school (fictional, for a school project report):
  Lycée Al Idrissi — Agadir, Morocco.

The demo audit has a mix of passes and fails, no real website URL
(website checks are marked n/a), so it runs fully offline.

Run: python create_demo_school.py
"""
import db as dbmod
from auditor import run_audit

DEMO_SCHOOL = {
    "school_name": "Lycée Al Idrissi (DEMO)",
    "city": "Agadir, Morocco",
    "website": "",
    "contact": "demo@example.com",
}

# Honest demo answers: a typical school — some good habits, some gaps.
DEMO_ANSWERS = {
    "data_inventory": {"status": "pass",
                       "evidence": "The secretary keeps a list of student files."},
    "data_access": {"status": "fail",
                    "evidence": "Student files are in an unlocked cabinet in the office."},
    "data_consent": {"status": "pass",
                     "evidence": "Parents sign a form about photos on the school website."},
    "data_retention": {"status": "fail",
                       "evidence": "Old lists of ex-students are kept forever, never deleted."},
    "pwd_length": {"status": "fail",
                   "evidence": "Most staff passwords are 8 characters."},
    "pwd_unique": {"status": "fail",
                   "evidence": "One shared 'admin' account for the computer room."},
    "pwd_2fa": {"status": "na",
                "evidence": "The school email service does not offer two-factor auth."},
    "wifi_password": {"status": "pass",
                      "evidence": "Staff and students use different Wi-Fi networks."},
    "wifi_admin": {"status": "fail",
                   "evidence": "Router still uses the factory admin password."},
    "wifi_guest": {"status": "pass",
                   "evidence": "Guest Wi-Fi is a separate network."},
    "backup_exists": {"status": "pass",
                      "evidence": "Grades are copied to a USB stick every Friday."},
    "backup_offsite": {"status": "fail",
                       "evidence": "The USB stick stays in the same office as the computer."},
    "backup_tested": {"status": "fail",
                      "evidence": "Nobody has ever tried to restore a file from the backup."},
}


def build_demo():
    audit = run_audit(answers=DEMO_ANSWERS, **DEMO_SCHOOL)
    return dbmod.save_audit(audit)


if __name__ == "__main__":
    audit_id = build_demo()
    audit = dbmod.get_audit(audit_id)
    print(f"Demo audit #{audit_id}: {audit['school_name']} — "
          f"{audit['score']}/100 ({audit['level']})")
