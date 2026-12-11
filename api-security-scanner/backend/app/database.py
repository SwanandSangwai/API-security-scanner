"""SQLite storage layer. One file, zero external services, so the whole tool
runs locally with nothing to configure beyond `pip install`."""
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "scanner.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    spec_filename TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    method TEXT NOT NULL,
    summary TEXT,
    operation_id TEXT,
    tags TEXT,
    parameters TEXT,      -- JSON list
    request_body TEXT,    -- JSON or null
    responses TEXT,       -- JSON
    security_schemes TEXT,-- JSON list of scheme names required
    auth_required INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS security_schemes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    type TEXT,
    scheme TEXT,
    bearer_format TEXT,
    in_location TEXT,
    details TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    endpoint_id INTEGER,
    module TEXT NOT NULL,
    owasp_category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    cvss_vector TEXT,
    evidence TEXT,        -- JSON, redacted
    remediation TEXT,
    dedupe_hash TEXT UNIQUE,
    created_at REAL NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (endpoint_id) REFERENCES endpoints(id)
);

CREATE TABLE IF NOT EXISTS test_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    module TEXT NOT NULL,
    started_at REAL NOT NULL,
    finished_at REAL,
    endpoints_tested INTEGER DEFAULT 0,
    findings_created INTEGER DEFAULT 0,
    status TEXT DEFAULT 'completed',
    summary TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);
"""


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_conn()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


@contextmanager
def db_session():
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def row_to_dict(row: sqlite3.Row) -> dict:
    return {k: row[k] for k in row.keys()}


def jdump(obj) -> str:
    return json.dumps(obj if obj is not None else None, default=str)


def jload(text, default=None):
    if text is None:
        return default
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return default


def now() -> float:
    return time.time()
