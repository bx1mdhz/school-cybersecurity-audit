#!/usr/bin/env python3
"""Cybersecurity Audit Platform for Schools — core logic.

Defensive / legal only. Only audit a school you belong to or have written
permission to audit (for example a school project with the teacher's
permission). Website checks are passive: they only read public pages and
headers, never change anything. This tool contains no exploit code and no
attack features.

Checklist (18 items, weights sum to 100):
    website (5 auto checks, passive URL checks) — 25
    student data handling (4 items)              — 25
    password policy (3 items)                    — 20
    Wi-Fi (3 items)                              — 15
    backups (3 items)                            — 15
"""
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import requests

CATEGORIES = [
    {"id": "website", "title": "School website", "title_fr": "Site web de l'école"},
    {"id": "student_data", "title": "Student data handling",
     "title_fr": "Gestion des données des élèves"},
    {"id": "password_policy", "title": "Password policy",
     "title_fr": "Politique des mots de passe"},
    {"id": "wifi", "title": "Wi-Fi", "title_fr": "Wi-Fi"},
    {"id": "backups", "title": "Backups", "title_fr": "Sauvegardes"},
]

CHECKLIST = [
    # --- Website (auto, passive) ---
    {"id": "web_headers", "category": "website", "kind": "auto",
     "title": "Security headers present on the school website",
     "title_fr": "En-têtes de sécurité présents sur le site web",
     "weight": 5,
     "question": "Does the website send security headers (HSTS, X-Frame-Options, "
                 "X-Content-Type-Options, Referrer-Policy, Permissions-Policy)?",
     "guidance": "Headers are checked automatically (passive request, no change)."},
    {"id": "web_version", "category": "website", "kind": "auto",
     "title": "Website software version is not exposed",
     "title_fr": "La version du logiciel du site n'est pas exposée",
     "weight": 5,
     "question": "Does the home page hide its generator / version (no <meta generator>)?",
     "guidance": "Checked automatically from the public home page."},
    {"id": "web_readme", "category": "website", "kind": "auto",
     "title": "readme.html is not publicly accessible",
     "title_fr": "readme.html n'est pas accessible publiquement",
     "weight": 5,
     "question": "Is /readme.html NOT reachable (it reveals the WordPress version)?",
     "guidance": "Checked automatically with a passive GET request."},
    {"id": "web_xmlrpc", "category": "website", "kind": "auto",
     "title": "xmlrpc.php is not reachable",
     "title_fr": "xmlrpc.php n'est pas accessible",
     "weight": 5,
     "question": "Is /xmlrpc.php NOT reachable (it is abused for brute-force attacks)?",
     "guidance": "Checked automatically with a passive GET request."},
    {"id": "web_listing", "category": "website", "kind": "auto",
     "title": "No directory listing on uploads",
     "title_fr": "Pas de listage des dossiers sur les fichiers",
     "weight": 5,
     "question": "Does /wp-content/uploads/ NOT show a file listing?",
     "guidance": "Checked automatically with a passive GET request."},
    # --- Student data handling (manual) ---
    {"id": "data_inventory", "category": "student_data", "kind": "manual",
     "title": "The school knows what student data it stores and where",
     "title_fr": "L'école sait quelles données d'élèves elle stocke et où",
     "weight": 10,
     "question": "Is there a written list of student data (names, grades, photos, "
                 "health notes) and where each one is stored (paper, computer, cloud)?",
     "guidance": "Ask the school director / secretary. Evidence: the list itself."},
    {"id": "data_access", "category": "student_data", "kind": "manual",
     "title": "Only staff who need student data can access it",
     "title_fr": "Seuls les employés qui en ont besoin accèdent aux données",
     "weight": 5,
     "question": "Are student files (paper and digital) locked away from people "
                 "who do not need them?",
     "guidance": "Check who has the keys / passwords to student records."},
    {"id": "data_consent", "category": "student_data", "kind": "manual",
     "title": "Parents and students are informed about data use",
     "title_fr": "Les parents et les élèves sont informés de l'utilisation des données",
     "weight": 5,
     "question": "Does the school inform parents how student data is used "
                 "(photos on the website, grades online)?",
     "guidance": "Evidence: a letter, a form, or a note in the school rules."},
    {"id": "data_retention", "category": "student_data", "kind": "manual",
     "title": "Old student data is deleted when no longer needed",
     "title_fr": "Les anciennes données sont supprimées quand elles ne servent plus",
     "weight": 5,
     "question": "Does the school delete old student data (ex-students, old lists) "
                 "instead of keeping it forever?",
     "guidance": "Evidence: a deletion routine, or an empty old-students folder."},
    # --- Password policy (manual) ---
    {"id": "pwd_length", "category": "password_policy", "kind": "manual",
     "title": "Passwords are at least 12 characters",
     "title_fr": "Les mots de passe font au moins 12 caractères",
     "weight": 10,
     "question": "Do staff and admin accounts use passwords of 12 characters or more?",
     "guidance": "Ask (do not ask for the passwords themselves)."},
    {"id": "pwd_unique", "category": "password_policy", "kind": "manual",
     "title": "Admin accounts use unique passwords, never shared",
     "title_fr": "Les comptes admin ont des mots de passe uniques, jamais partagés",
     "weight": 5,
     "question": "Does every admin / teacher have their own password (no shared "
                 "'admin123' account)?",
     "guidance": "Evidence: separate accounts for each person."},
    {"id": "pwd_2fa", "category": "password_policy", "kind": "manual",
     "title": "Two-factor authentication on admin accounts where possible",
     "title_fr": "Double authentification sur les comptes admin quand c'est possible",
     "weight": 5,
     "question": "Is two-factor authentication (code by SMS / app) turned on for "
                 "admin and email accounts?",
     "guidance": "Mark 'n/a' if the service does not offer two-factor auth."},
    # --- Wi-Fi (manual) ---
    {"id": "wifi_password", "category": "wifi", "kind": "manual",
     "title": "Wi-Fi password is strong and not shared with students",
     "title_fr": "Le mot de passe Wi-Fi est fort et pas partagé avec les élèves",
     "weight": 5,
     "question": "Is the staff Wi-Fi password strong, and do students use a "
                 "different network (or none)?",
     "guidance": "Evidence: separate staff / student networks, or a written rule."},
    {"id": "wifi_admin", "category": "wifi", "kind": "manual",
     "title": "Router admin password changed from the factory default",
     "title_fr": "Le mot de passe admin du routeur a été changé",
     "weight": 5,
     "question": "Was the router's admin password changed from the default "
                 "(admin / admin)?",
     "guidance": "Ask the person who manages the router (do not ask for the password)."},
    {"id": "wifi_guest", "category": "wifi", "kind": "manual",
     "title": "Guest network is separated from the school network",
     "title_fr": "Le réseau invité est séparé du réseau de l'école",
     "weight": 5,
     "question": "Can guests / visitors reach school computers and printers from "
                 "the guest Wi-Fi? (They should NOT.)",
     "guidance": "Evidence: a separate guest SSID, or the router's guest mode on."},
    # --- Backups (manual) ---
    {"id": "backup_exists", "category": "backups", "kind": "manual",
     "title": "Important school files are backed up regularly",
     "title_fr": "Les fichiers importants sont sauvegardés régulièrement",
     "weight": 5,
     "question": "Are important files (student lists, grades, accounts) copied "
                 "to a backup at least once a week?",
     "guidance": "Evidence: the backup folder and its dates."},
    {"id": "backup_offsite", "category": "backups", "kind": "manual",
     "title": "A backup copy is kept off-site / on a different drive",
     "title_fr": "Une copie est gardée ailleurs / sur un autre disque",
     "weight": 5,
     "question": "Is one backup copy kept outside the school (USB stick taken "
                 "home, cloud) or on a different drive?",
     "guidance": "A backup on the same computer dies with the computer."},
    {"id": "backup_tested", "category": "backups", "kind": "manual",
     "title": "A restore from backup was tested at least once",
     "title_fr": "Une restauration depuis la sauvegarde a été testée",
     "weight": 5,
     "question": "Has anyone actually tried to restore a file from the backup "
                 "(not just made the backup)?",
     "guidance": "Evidence: a restored test file, or a note with the test date."},
]

REQUIRED_HEADERS = [
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


@dataclass
class ItemResult:
    id: str
    title: str
    title_fr: str
    category: str
    kind: str
    weight: int
    status: str  # "pass", "fail", "na"
    evidence: str
    question: str = ""
    guidance: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class AuditResult:
    school_name: str
    city: str
    website: str
    contact: str
    score: int
    level: str
    items: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {
            "school_name": self.school_name,
            "city": self.city,
            "website": self.website,
            "contact": self.contact,
            "score": self.score,
            "level": self.level,
            "created_at": self.created_at,
            "items": [i.to_dict() for i in self.items],
        }

    @property
    def failed(self):
        return [i for i in self.items if i.status == "fail"]

    @property
    def passed_count(self):
        return sum(1 for i in self.items if i.status == "pass")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _def(item_id):
    return next(d for d in CHECKLIST if d["id"] == item_id)


def _score(items):
    applicable = [i for i in items if i.status in ("pass", "fail")]
    total = sum(i.weight for i in applicable)
    if total == 0:
        return 100
    earned = sum(i.weight for i in applicable if i.status == "pass")
    return max(0, round(100 * earned / total))


def _level(score):
    if score >= 80:
        return "Excellent"
    if score >= 60:
        return "Good"
    if score >= 40:
        return "Needs work"
    return "At risk"


# ---------------------------------------------------------------------------
# Passive website checks (read public pages only — never change anything)
# ---------------------------------------------------------------------------

def check_website(url, timeout=10):
    """Run the 5 automatic website checks. Returns a list of ItemResult."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")
    session = requests.Session()
    session.headers.update(
        {"User-Agent": "School-Cybersecurity-Audit/1.0 (defensive passive check)"})
    items = []

    def _get(path):
        try:
            return session.get(url + path, timeout=timeout, allow_redirects=True)
        except requests.RequestException:
            return None

    home = _get("/")
    if home is None:
        for d in CHECKLIST:
            if d["kind"] != "auto":
                continue
            items.append(ItemResult(
                id=d["id"], title=d["title"], title_fr=d["title_fr"],
                category=d["category"], kind="auto", weight=d["weight"],
                status="na", evidence="Could not reach the website — check the URL.",
                question=d["question"], guidance=d["guidance"]))
        return items

    home_text = home.text or ""
    home_headers = home.headers or {}

    missing = [h for h in REQUIRED_HEADERS if h not in home_headers]
    d = _def("web_headers")
    items.append(ItemResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        category=d["category"], kind="auto", weight=d["weight"],
        status="pass" if not missing else "fail",
        evidence=("All 5 security headers present." if not missing
                  else f"Missing headers: {', '.join(missing)}"),
        question=d["question"], guidance=d["guidance"]))

    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]*>',
                    home_text, re.IGNORECASE)
    d = _def("web_version")
    items.append(ItemResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        category=d["category"], kind="auto", weight=d["weight"],
        status="fail" if gen else "pass",
        evidence=(f"Version exposed: {gen.group(0)[:120]}" if gen
                  else "No generator meta tag found."),
        question=d["question"], guidance=d["guidance"]))

    readme = _get("/readme.html")
    d = _def("web_readme")
    items.append(ItemResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        category=d["category"], kind="auto", weight=d["weight"],
        status="fail" if (readme is not None and readme.status_code == 200) else "pass",
        evidence=("readme.html is publicly accessible (HTTP 200)."
                  if readme is not None and readme.status_code == 200
                  else "readme.html is not publicly accessible."),
        question=d["question"], guidance=d["guidance"]))

    xmlrpc = _get("/xmlrpc.php")
    d = _def("web_xmlrpc")
    items.append(ItemResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        category=d["category"], kind="auto", weight=d["weight"],
        status="fail" if (xmlrpc is not None and xmlrpc.status_code in (200, 405)) else "pass",
        evidence=(f"xmlrpc.php responds with HTTP {xmlrpc.status_code}."
                  if xmlrpc is not None and xmlrpc.status_code in (200, 405)
                  else "xmlrpc.php is not reachable."),
        question=d["question"], guidance=d["guidance"]))

    listing = _get("/wp-content/uploads/")
    listed = (listing is not None and listing.status_code == 200
              and ("Index of" in (listing.text or "")
                   or "Parent Directory" in (listing.text or "")))
    d = _def("web_listing")
    items.append(ItemResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        category=d["category"], kind="auto", weight=d["weight"],
        status="fail" if listed else "pass",
        evidence=("Directory listing is enabled on /wp-content/uploads/."
                  if listed else "No directory listing on /wp-content/uploads/."),
        question=d["question"], guidance=d["guidance"]))

    return items


# ---------------------------------------------------------------------------
# Full audit: website auto-checks + manual answers
# ---------------------------------------------------------------------------

def run_audit(school_name, city, website="", contact="", answers=None,
              timeout=10):
    """Build a full audit.

    answers: {item_id: {"status": "pass"/"fail"/"na", "evidence": "..."}}
    for the manual items. Website items are checked automatically when a
    website URL is given; otherwise they are marked "na".
    """
    answers = answers or {}
    items = []
    if website.strip():
        items.extend(check_website(website, timeout=timeout))
    else:
        for d in CHECKLIST:
            if d["kind"] != "auto":
                continue
            items.append(ItemResult(
                id=d["id"], title=d["title"], title_fr=d["title_fr"],
                category=d["category"], kind="auto", weight=d["weight"],
                status="na", evidence="No website URL given.",
                question=d["question"], guidance=d["guidance"]))
    for d in CHECKLIST:
        if d["kind"] != "manual":
            continue
        ans = answers.get(d["id"], {})
        status = ans.get("status", "na")
        if status not in ("pass", "fail", "na"):
            status = "na"
        items.append(ItemResult(
            id=d["id"], title=d["title"], title_fr=d["title_fr"],
            category=d["category"], kind="manual", weight=d["weight"],
            status=status,
            evidence=ans.get("evidence", "") or "No evidence given.",
            question=d["question"], guidance=d["guidance"]))
    order = [d["id"] for d in CHECKLIST]
    items.sort(key=lambda i: order.index(i.id))
    score = _score(items)
    return AuditResult(
        school_name=school_name, city=city, website=website,
        contact=contact, score=score, level=_level(score),
        items=items, created_at=_now(),
    )


def render_report_markdown(audit, lang="en"):
    """Teacher-friendly Markdown report, English or French.

    `audit` may be an AuditResult or a dict (from the database).
    """
    if isinstance(audit, dict):
        get = lambda k: audit.get(k, "")
        items = audit["items"]
        item_get = lambda i, k: i.get(k, "")
    else:
        get = lambda k: getattr(audit, k)
        items = audit.items
        item_get = lambda i, k: getattr(i, k)
    fr = lang == "fr"
    title = ("Rapport d'audit cybersécurité — école" if fr
             else "School Cybersecurity Audit Report")
    lines = [f"# {title}", "",
             f"- **{'École' if fr else 'School'}:** {get('school_name')}",
             f"- **{'Ville' if fr else 'City'}:** {get('city')}",
             f"- **{'Site web' if fr else 'Website'}:** {get('website') or '—'}",
             f"- **Contact:** {get('contact') or '—'}",
             f"- **Score:** {get('score')}/100 — {get('level')}",
             f"- **Date:** {get('created_at')}", ""]
    for cat in CATEGORIES:
        cat_items = [i for i in items if item_get(i, "category") == cat["id"]]
        if not cat_items:
            continue
        cat_title = cat["title_fr"] if fr else cat["title"]
        lines.append(f"## {cat_title}")
        lines.append("")
        lines.append(f"| {'Élément' if fr else 'Item'} | "
                     f"{'Statut' if fr else 'Status'} | "
                     f"{'Preuve' if fr else 'Evidence'} |")
        lines.append("|---|---|---|")
        for i in cat_items:
            status = {"pass": "✅ PASS", "fail": "❌ FAIL",
                      "na": "➖ N/A"}.get(item_get(i, "status"), "?")
            name = item_get(i, "title_fr") if fr else item_get(i, "title")
            lines.append(f"| {name} | {status} | {item_get(i, 'evidence')} |")
        lines.append("")
    lines.append("---")
    lines.append("Audit réalisé avec l'outil School Cybersecurity Audit v1 — "
                 "BY: KADIM Mohamed" if fr else
                 "Audit made with the School Cybersecurity Audit v1 tool — "
                 "BY: KADIM Mohamed")
    return "\n".join(lines)
