import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / 'database' / 'siem.db'


def connect():
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _columns(conn, table):
    return {row['name'] for row in conn.execute(f'PRAGMA table_info({table})')}


def init_db():
    with connect() as conn:
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT,
            username TEXT,
            event_type TEXT NOT NULL,
            status TEXT,
            details TEXT,
            raw_log TEXT,
            log_source TEXT DEFAULT 'custom'
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            severity TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            source_ip TEXT,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Open',
            risk_score INTEGER DEFAULT 0,
            mitre_id TEXT,
            mitre_technique TEXT,
            evidence_count INTEGER DEFAULT 1
        );
        ''')
        event_cols = _columns(conn, 'events')
        if 'log_source' not in event_cols:
            conn.execute("ALTER TABLE events ADD COLUMN log_source TEXT DEFAULT 'custom'")
        alert_cols = _columns(conn, 'alerts')
        migrations = {
            'risk_score': "ALTER TABLE alerts ADD COLUMN risk_score INTEGER DEFAULT 0",
            'mitre_id': "ALTER TABLE alerts ADD COLUMN mitre_id TEXT",
            'mitre_technique': "ALTER TABLE alerts ADD COLUMN mitre_technique TEXT",
            'evidence_count': "ALTER TABLE alerts ADD COLUMN evidence_count INTEGER DEFAULT 1",
        }
        for column, sql in migrations.items():
            if column not in alert_cols:
                conn.execute(sql)
