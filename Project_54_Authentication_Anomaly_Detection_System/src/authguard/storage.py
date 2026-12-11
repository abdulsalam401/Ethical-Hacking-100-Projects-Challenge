from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .baseline.builder import Baseline
from .schema.enums import AuthMethod, AuthResult, SourceType
from .schema.events import AuthEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  fingerprint TEXT PRIMARY KEY,
  event_id TEXT,
  ts TEXT,
  source_type TEXT,
  source_name TEXT,
  user TEXT,
  user_domain TEXT,
  src_ip TEXT,
  result TEXT,
  method TEXT,
  failure_reason TEXT,
  device_id TEXT,
  user_agent TEXT,
  device_key TEXT,
  host TEXT,
  raw TEXT,
  baselined INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS baselines (
  user TEXT PRIMARY KEY,
  payload TEXT,
  built_at TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  ts TEXT,
  user TEXT,
  src_ip TEXT,
  score INTEGER,
  severity TEXT,
  findings TEXT,
  event_id TEXT
);
"""


class Store:
    def __init__(self, path: Path) -> None:
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def add_event(self, event: AuthEvent) -> bool:
        try:
            self.conn.execute(
                """
                INSERT INTO events (
                  fingerprint, event_id, ts, source_type, source_name,
                  user, user_domain, src_ip, result, method,
                  failure_reason, device_id, user_agent, device_key, host, raw, baselined
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                """,
                (
                    event.fingerprint,
                    event.event_id,
                    event.event_time.isoformat(),
                    event.source_type.value,
                    event.source_name,
                    event.user,
                    event.user_domain,
                    event.src_ip,
                    event.result.value,
                    event.method.value,
                    event.failure_reason,
                    event.device_id,
                    event.user_agent,
                    event.device_key,
                    event.host,
                    json.dumps(event.raw),
                ),
            )
        except sqlite3.IntegrityError:
            return False
        self.conn.commit()
        return True

    def load_events(self, *, only_unbaselined: bool = False) -> list[AuthEvent]:
        query = "SELECT * FROM events"
        if only_unbaselined:
            query += " WHERE baselined = 0"
        query += " ORDER BY ts"
        return [
            AuthEvent(
                event_id=row["event_id"],
                event_time=row["ts"],
                source_type=SourceType(row["source_type"]),
                source_name=row["source_name"],
                user=row["user"],
                user_domain=row["user_domain"],
                src_ip=row["src_ip"],
                result=AuthResult(row["result"]),
                method=AuthMethod(row["method"]),
                failure_reason=row["failure_reason"],
                device_id=row["device_id"],
                user_agent=row["user_agent"],
                host=row["host"],
                raw=json.loads(row["raw"]),
                fingerprint=row["fingerprint"],
            )
            for row in self.conn.execute(query)
        ]

    def mark_baselined(self) -> int:
        cur = self.conn.execute("UPDATE events SET baselined = 1 WHERE baselined = 0")
        self.conn.commit()
        return cur.rowcount

    def save_baseline(self, base: Baseline) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO baselines VALUES (?,?,datetime('now'))",
            (base.user, base.to_json()),
        )
        self.conn.commit()

    def load_baselines(self) -> dict[str, Baseline]:
        return {
            row["user"]: Baseline.from_json(row["user"], row["payload"])
            for row in self.conn.execute("SELECT * FROM baselines")
        }

    def save_alert(self, alert) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?)",
            (
                alert.id,
                alert.ts.isoformat(),
                alert.user,
                alert.src_ip,
                alert.score,
                alert.severity.value,
                json.dumps(alert.to_dict()),
                alert.event_id,
            ),
        )
        self.conn.commit()

    def alerts(self) -> list[dict]:
        return [json.loads(r["findings"]) for r in self.conn.execute("SELECT * FROM alerts")]

    def close(self) -> None:
        self.conn.close()
