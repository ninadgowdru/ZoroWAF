"""
ZoroWAF - Persistent SQLite Security Audit Storage
Stores intercepted incidents and traffic audit logs persistently on disk
and provides JSON/CSV forensic export capabilities.
"""
import csv
import io
import json
import sqlite3
import threading
from pathlib import Path
from typing import Dict, Any, List, Optional

from zorowaf.core.config import AUDIT_DB_FILE


class AuditStorage:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or AUDIT_DB_FILE
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self):
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS security_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        client_ip TEXT NOT NULL,
                        method TEXT NOT NULL,
                        path TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        attack_type TEXT NOT NULL,
                        confidence REAL NOT NULL,
                        location TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        normalized_payload TEXT NOT NULL,
                        latency_ms REAL NOT NULL,
                        explanation TEXT NOT NULL,
                        features_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_verdict ON security_events(verdict)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_attack ON security_events(attack_type)"
                )
                conn.commit()

    def log_event(self, event: Dict[str, Any]):
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO security_events (
                        incident_id, timestamp, client_ip, method, path,
                        verdict, attack_type, confidence, location,
                        payload, normalized_payload, latency_ms, explanation, features_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.get("incident_id", ""),
                        event.get("timestamp", ""),
                        event.get("client_ip", ""),
                        event.get("method", ""),
                        event.get("path", ""),
                        event.get("verdict", ""),
                        event.get("attack_type", ""),
                        float(event.get("confidence", 0.0)),
                        event.get("location", ""),
                        event.get("payload", ""),
                        event.get("normalized_payload", ""),
                        float(event.get("latency_ms", 0.0)),
                        event.get("explanation", ""),
                        json.dumps(event.get("features", {})),
                    ),
                )
                conn.commit()

    def get_recent_events(self, limit: int = 50, verdict: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                if verdict:
                    rows = conn.execute(
                        "SELECT * FROM security_events WHERE verdict = ? ORDER BY id DESC LIMIT ?",
                        (verdict, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM security_events ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()

        results = []
        for r in rows:
            d = dict(r)
            try:
                d["features"] = json.loads(d.pop("features_json", "{}"))
            except Exception:
                d["features"] = {}
            results.append(d)
        return results

    def export_csv(self, limit: int = 500) -> str:
        events = self.get_recent_events(limit=limit)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "incident_id", "timestamp", "client_ip", "method", "path",
            "verdict", "attack_type", "confidence", "location", "payload", "latency_ms", "explanation",
        ])
        for ev in events:
            writer.writerow([
                ev.get("incident_id"),
                ev.get("timestamp"),
                ev.get("client_ip"),
                ev.get("method"),
                ev.get("path"),
                ev.get("verdict"),
                ev.get("attack_type"),
                ev.get("confidence"),
                ev.get("location"),
                ev.get("payload"),
                ev.get("latency_ms"),
                ev.get("explanation"),
            ])
        return buf.getvalue()
