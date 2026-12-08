#!/usr/bin/env python3
"""Tiny SQLite store for school audit history (optional — audits work without it)."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "school_audit.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audits (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               school_name TEXT, city TEXT, website TEXT, contact TEXT,
               score INTEGER, level TEXT, created_at TEXT, items_json TEXT)"""
    )
    conn.commit()
    return conn


def save_audit(audit, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO audits (school_name, city, website, contact, score,"
        " level, created_at, items_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (audit.school_name, audit.city, audit.website, audit.contact,
         audit.score, audit.level, audit.created_at,
         json.dumps([i.to_dict() for i in audit.items])))
    audit_id = cur.lastrowid
    conn.commit()
    conn.close()
    return audit_id


def list_audits(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, school_name, city, website, score, level, created_at"
        " FROM audits ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "school_name": r[1], "city": r[2], "website": r[3],
             "score": r[4], "level": r[5], "created_at": r[6]} for r in rows]


def get_audit(audit_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, school_name, city, website, contact, score, level,"
        " created_at, items_json FROM audits WHERE id = ?",
        (audit_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "school_name": row[1], "city": row[2],
            "website": row[3], "contact": row[4], "score": row[5],
            "level": row[6], "created_at": row[7],
            "items": json.loads(row[8])}
