"""
database.py
───────────
SQLite-backed case management for APK Forensics Intel Dashboard.
Handles cases, collaborative notes, activity logs, and attached analyses.
"""

import sqlite3
import json
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

DB_PATH = "cases.db"


def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # Better concurrency
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """Create tables if they don't exist."""
    with _conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
            id           TEXT PRIMARY KEY,
            case_number  TEXT UNIQUE NOT NULL,
            title        TEXT NOT NULL,
            description  TEXT DEFAULT '',
            status       TEXT DEFAULT 'ACTIVE',
            created_by   TEXT NOT NULL,
            badge_number TEXT NOT NULL,
            created_at   TEXT NOT NULL,
            updated_at   TEXT NOT NULL,
            notes        TEXT DEFAULT '',
            notes_version INTEGER DEFAULT 0,
            tags         TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS case_activity (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id      TEXT NOT NULL,
            officer_name TEXT NOT NULL,
            badge_number TEXT NOT NULL,
            action       TEXT NOT NULL,
            detail       TEXT DEFAULT '',
            timestamp    TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS case_analyses (
            id            TEXT PRIMARY KEY,
            case_id       TEXT NOT NULL,
            apk_filename  TEXT NOT NULL,
            threat_score  INTEGER DEFAULT 0,
            analysis_json TEXT NOT NULL,
            analyzed_by   TEXT NOT NULL,
            badge_number  TEXT NOT NULL,
            timestamp     TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS case_osint (
            id            TEXT PRIMARY KEY,
            case_id       TEXT NOT NULL,
            title         TEXT NOT NULL,
            osint_json    TEXT NOT NULL,
            created_by    TEXT NOT NULL,
            badge_number  TEXT NOT NULL,
            timestamp     TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
        );
        """)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _generate_case_number() -> str:
    """Generate sequential case number: CC-2025-XXXX"""
    year = datetime.now().year
    with _conn() as conn:
        count = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    return f"CC-{year}-{str(count + 1).zfill(4)}"


# ── Case CRUD ────────────────────────────────────────────────────────────────

def create_case(title: str, description: str,
                officer_name: str, badge_number: str,
                tags: str = "") -> Dict[str, Any]:
    case_id     = str(uuid.uuid4())
    case_number = _generate_case_number()
    now         = _now()

    with _conn() as conn:
        conn.execute("""
            INSERT INTO cases (id, case_number, title, description,
                               status, created_by, badge_number,
                               created_at, updated_at, notes, notes_version, tags)
            VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, '', 0, ?)
        """, (case_id, case_number, title, description,
              officer_name, badge_number, now, now, tags))

        conn.execute("""
            INSERT INTO case_activity (case_id, officer_name, badge_number,
                                       action, detail, timestamp)
            VALUES (?, ?, ?, 'CREATED', ?, ?)
        """, (case_id, officer_name, badge_number,
              f"Case '{title}' created", now))

    return get_case(case_id)


def get_all_cases(limit: int = 100, offset: int = 0) -> List[Dict]:
    with _conn() as conn:
        rows = conn.execute("""
            SELECT c.*,
                   (SELECT COUNT(*) FROM case_analyses WHERE case_id = c.id) as analysis_count,
                   (SELECT COUNT(*) FROM case_activity WHERE case_id = c.id) as activity_count
            FROM cases c
            ORDER BY c.updated_at DESC
            LIMIT ? OFFSET ?
        """, (limit, offset)).fetchall()
    return [dict(r) for r in rows]


def search_cases(query: str) -> List[Dict]:
    terms = [f"%{term.strip()}%" for term in query.split() if term.strip()]
    if not terms:
        return []
    
    # We want matching to satisfy ALL terms (AND relation)
    # Each term must match at least one of (title, case_number, description, tags, created_by)
    where_clauses = []
    params = []
    for term in terms:
        where_clauses.append("""
            (c.title LIKE ?
             OR c.case_number LIKE ?
             OR c.description LIKE ?
             OR c.tags LIKE ?
             OR c.created_by LIKE ?)
        """)
        params.extend([term, term, term, term, term])
        
    where_sql = " AND ".join(where_clauses)
    
    with _conn() as conn:
        rows = conn.execute(f"""
            SELECT c.*,
                   (SELECT COUNT(*) FROM case_analyses WHERE case_id = c.id) as analysis_count,
                   (SELECT COUNT(*) FROM case_activity WHERE case_id = c.id) as activity_count
            FROM cases c
            WHERE {where_sql}
            ORDER BY c.updated_at DESC
            LIMIT 50
        """, params).fetchall()
    return [dict(r) for r in rows]


def get_case(case_id: str) -> Optional[Dict]:
    with _conn() as conn:
        row = conn.execute("""
            SELECT c.*,
                   (SELECT COUNT(*) FROM case_analyses WHERE case_id = c.id) as analysis_count
            FROM cases c WHERE c.id = ?
        """, (case_id,)).fetchone()
    if not row:
        return None
    case = dict(row)
    case["activity"]  = get_case_activity(case_id)
    case["analyses"]  = get_case_analyses(case_id)
    case["osint_reports"] = get_case_osint(case_id)
    return case


def update_case_notes(case_id: str, notes: str,
                      officer_name: str, badge_number: str) -> Dict:
    """Update shared notes — optimistic last-write-wins."""
    now = _now()
    with _conn() as conn:
        conn.execute("""
            UPDATE cases
            SET notes = ?, notes_version = notes_version + 1, updated_at = ?
            WHERE id = ?
        """, (notes, now, case_id))

        conn.execute("""
            INSERT INTO case_activity (case_id, officer_name, badge_number,
                                       action, detail, timestamp)
            VALUES (?, ?, ?, 'NOTES_UPDATED', 'Collaborative notes updated', ?)
        """, (case_id, officer_name, badge_number, now))

    return get_case(case_id)


def update_case_status(case_id: str, status: str,
                       officer_name: str, badge_number: str) -> Dict:
    now = _now()
    with _conn() as conn:
        conn.execute("""
            UPDATE cases SET status = ?, updated_at = ? WHERE id = ?
        """, (status, now, case_id))
        conn.execute("""
            INSERT INTO case_activity (case_id, officer_name, badge_number,
                                       action, detail, timestamp)
            VALUES (?, ?, ?, 'STATUS_CHANGED', ?, ?)
        """, (case_id, officer_name, badge_number, f"Status changed to {status}", now))
    return get_case(case_id)


def get_case_version(case_id: str) -> Optional[Dict]:
    """Lightweight endpoint for polling — returns only version metadata."""
    with _conn() as conn:
        row = conn.execute("""
            SELECT notes_version, updated_at,
                   (SELECT officer_name FROM case_activity
                    WHERE case_id = ? ORDER BY id DESC LIMIT 1) as last_editor
            FROM cases WHERE id = ?
        """, (case_id, case_id)).fetchone()
    return dict(row) if row else None


# ── Activity Log ──────────────────────────────────────────────────────────────

def get_case_activity(case_id: str, limit: int = 50) -> List[Dict]:
    with _conn() as conn:
        rows = conn.execute("""
            SELECT * FROM case_activity
            WHERE case_id = ?
            ORDER BY id DESC LIMIT ?
        """, (case_id, limit)).fetchall()
    return [dict(r) for r in rows]


def add_case_activity(case_id: str, officer_name: str,
                      badge_number: str, action: str, detail: str = ""):
    with _conn() as conn:
        conn.execute("""
            INSERT INTO case_activity (case_id, officer_name, badge_number,
                                       action, detail, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (case_id, officer_name, badge_number, action, detail, _now()))


# ── Analyses ──────────────────────────────────────────────────────────────────

def attach_analysis(case_id: str, apk_filename: str,
                    threat_score: int, analysis_data: dict,
                    officer_name: str, badge_number: str) -> str:
    analysis_id = str(uuid.uuid4())
    now = _now()
    with _conn() as conn:
        conn.execute("""
            INSERT INTO case_analyses (id, case_id, apk_filename, threat_score,
                                       analysis_json, analyzed_by, badge_number, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (analysis_id, case_id, apk_filename, threat_score,
              json.dumps(analysis_data), officer_name, badge_number, now))
        conn.execute("""
            UPDATE cases SET updated_at = ? WHERE id = ?
        """, (now, case_id))
        conn.execute("""
            INSERT INTO case_activity (case_id, officer_name, badge_number,
                                       action, detail, timestamp)
            VALUES (?, ?, ?, 'ANALYSIS_ATTACHED', ?, ?)
        """, (case_id, officer_name, badge_number,
              f"APK analysis attached: {apk_filename} (Score: {threat_score}/100)", now))
    return analysis_id


def get_case_analyses(case_id: str) -> List[Dict]:
    with _conn() as conn:
        rows = conn.execute("""
            SELECT id, case_id, apk_filename, threat_score,
                   analyzed_by, badge_number, timestamp
            FROM case_analyses WHERE case_id = ?
            ORDER BY timestamp DESC
        """, (case_id,)).fetchall()
    return [dict(r) for r in rows]


def get_analysis_json(analysis_id: str) -> Optional[Dict]:
    with _conn() as conn:
        row = conn.execute("""
            SELECT analysis_json FROM case_analyses WHERE id = ?
        """, (analysis_id,)).fetchone()
    if not row:
        return None
    return json.loads(row["analysis_json"])


def attach_osint(case_id: str, title: str, osint_data: dict,
                 officer_name: str, badge_number: str) -> str:
    osint_id = str(uuid.uuid4())
    now = _now()
    with _conn() as conn:
        conn.execute("""
            INSERT INTO case_osint (id, case_id, title, osint_json,
                                    created_by, badge_number, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (osint_id, case_id, title, json.dumps(osint_data), officer_name, badge_number, now))
        conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        conn.execute("""
            INSERT INTO case_activity (case_id, officer_name, badge_number,
                                       action, detail, timestamp)
            VALUES (?, ?, ?, 'OSINT_ATTACHED', ?, ?)
        """, (case_id, officer_name, badge_number, f"OSINT report attached: {title}", now))
    return osint_id


def get_case_osint(case_id: str) -> List[Dict]:
    with _conn() as conn:
        rows = conn.execute("""
            SELECT id, case_id, title, created_by, badge_number, timestamp
            FROM case_osint WHERE case_id = ?
            ORDER BY timestamp DESC
        """, (case_id,)).fetchall()
    return [dict(r) for r in rows]


def get_osint_json(osint_id: str) -> Optional[Dict]:
    with _conn() as conn:
        row = conn.execute("SELECT osint_json FROM case_osint WHERE id = ?", (osint_id,)).fetchone()
    if not row:
        return None
    return json.loads(row["osint_json"])


def delete_case(case_id: str) -> bool:
    """Purge a case from the database; cascade delete automatically drops attached activities/reports."""
    with _conn() as conn:
        cursor = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        return cursor.rowcount > 0

# ── Init on import ────────────────────────────────────────────────────────────
init_db()
