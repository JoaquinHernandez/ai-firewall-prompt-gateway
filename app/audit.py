import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List
from app.config import settings


def init_db() -> None:
    os.makedirs(os.path.dirname(settings.sqlite_db_path) or ".", exist_ok=True)
    with sqlite3.connect(settings.sqlite_db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS firewall_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                client_ip TEXT,
                action TEXT NOT NULL,
                risk_score INTEGER,
                matched_rules TEXT,
                redactions TEXT,
                prompt_sha256 TEXT
            )
            """
        )


def log_event(
    client_ip: str,
    action: str,
    risk_score: int,
    matched_rules: List[str],
    redactions: Dict[str, int],
    prompt_text: str,
) -> None:
    prompt_hash = hashlib.sha256(prompt_text.encode("utf-8", errors="ignore")).hexdigest()
    with sqlite3.connect(settings.sqlite_db_path) as conn:
        conn.execute(
            """
            INSERT INTO firewall_events (
                timestamp, client_ip, action, risk_score, matched_rules, redactions, prompt_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                client_ip,
                action,
                risk_score,
                json.dumps(matched_rules),
                json.dumps(redactions),
                prompt_hash,
            ),
        )


def get_recent_events(limit: int = 25) -> List[Dict[str, Any]]:
    with sqlite3.connect(settings.sqlite_db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM firewall_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
