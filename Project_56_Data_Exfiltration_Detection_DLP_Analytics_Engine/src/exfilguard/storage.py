from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .baseline.builder import EntityBaseline
from .schema.enums import SensitivityLevel, SourceType
from .schema.events import ExfilEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  fingerprint TEXT PRIMARY KEY,
  event_id TEXT,
  ts TEXT,
  source_type TEXT,
  source_name TEXT,
  user TEXT,
  host TEXT,
  action TEXT,
  file_path TEXT,
  dest_path TEXT,
  file_name TEXT,
  file_size INTEGER,
  file_count INTEGER,
  sensitivity TEXT,
  content_tags TEXT,
  dest_domain TEXT,
  url TEXT,
  bytes_out INTEGER,
  provider TEXT,
  approved_tenant INTEGER,
  device_id TEXT,
  volume_label TEXT,
  tool TEXT,
  query_type TEXT,
  dns_entropy REAL,
  raw TEXT,
  baselined INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS baselines (
  entity_key TEXT PRIMARY KEY,
  payload TEXT,
  built_at TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  ts TEXT,
  user TEXT,
  host TEXT,
  score INTEGER,
  severity TEXT,
  bytes_transferred INTEGER,
  payload TEXT,
  event_id TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  ts TEXT,
  user TEXT,
  host TEXT,
  score INTEGER,
  severity TEXT,
  bytes_transferred INTEGER,
  payload TEXT
);
"""


class Store:
    def __init__(self, path: Path) -> None:
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def add_event(self, event: ExfilEvent) -> bool:
        approved_int = (
            None if event.approved_tenant is None else (1 if event.approved_tenant else 0)
        )
        try:
            self.conn.execute(
                """
                INSERT INTO events (
                  fingerprint, event_id, ts, source_type, source_name, user, host, action,
                  file_path, dest_path, file_name, file_size, file_count, sensitivity,
                  content_tags, dest_domain, url, bytes_out, provider, approved_tenant,
                  device_id, volume_label, tool, query_type, dns_entropy, raw, baselined
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                """,
                (
                    event.fingerprint,
                    event.event_id,
                    event.event_time.isoformat(),
                    event.source_type.value,
                    event.source_name,
                    event.user,
                    event.host,
                    event.action,
                    event.file_path,
                    event.dest_path,
                    event.file_name,
                    event.file_size,
                    event.file_count,
                    event.sensitivity.value,
                    json.dumps(event.content_tags),
                    event.dest_domain,
                    event.url,
                    event.bytes_out,
                    event.provider,
                    approved_int,
                    event.device_id,
                    event.volume_label,
                    event.tool,
                    event.query_type,
                    event.dns_entropy,
                    json.dumps(event.raw),
                ),
            )
        except sqlite3.IntegrityError:
            return False
        self.conn.commit()
        return True

    def load_events(self, *, only_unbaselined: bool = False) -> list[ExfilEvent]:
        query = "SELECT * FROM events"
        if only_unbaselined:
            query += " WHERE baselined = 0"
        query += " ORDER BY ts"
        return [
            ExfilEvent(
                event_id=row["event_id"],
                event_time=row["ts"],
                source_type=SourceType(row["source_type"]),
                source_name=row["source_name"],
                user=row["user"],
                host=row["host"],
                action=row["action"],
                file_path=row["file_path"],
                dest_path=row["dest_path"],
                file_name=row["file_name"],
                file_size=row["file_size"],
                file_count=row["file_count"],
                sensitivity=SensitivityLevel(row["sensitivity"]),
                content_tags=json.loads(row["content_tags"]),
                dest_domain=row["dest_domain"],
                url=row["url"],
                bytes_out=row["bytes_out"],
                provider=row["provider"],
                approved_tenant=(
                    None if row["approved_tenant"] is None else bool(row["approved_tenant"])
                ),
                device_id=row["device_id"],
                volume_label=row["volume_label"],
                tool=row["tool"],
                query_type=row["query_type"],
                dns_entropy=row["dns_entropy"],
                raw=json.loads(row["raw"]),
                fingerprint=row["fingerprint"],
            )
            for row in self.conn.execute(query)
        ]

    def mark_baselined(self) -> int:
        cur = self.conn.execute("UPDATE events SET baselined = 1 WHERE baselined = 0")
        self.conn.commit()
        return cur.rowcount

    def save_baseline(self, base: EntityBaseline) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO baselines VALUES (?,?,datetime('now'))",
            (base.entity_key, base.to_json()),
        )
        self.conn.commit()

    def load_baselines(self) -> dict[str, EntityBaseline]:
        return {
            row["entity_key"]: EntityBaseline.from_json(row["entity_key"], row["payload"])
            for row in self.conn.execute("SELECT * FROM baselines")
        }

    def save_alert(self, alert) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?)",
            (
                alert.id,
                alert.ts.isoformat(),
                alert.user,
                alert.host,
                alert.score,
                alert.severity.value,
                alert.estimated_bytes,
                json.dumps(alert.to_dict()),
                alert.event_id,
            ),
        )
        self.conn.commit()

    def save_incident(self, incident) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?)",
            (
                incident.id,
                incident.start_time.isoformat(),
                incident.user,
                incident.host,
                incident.score,
                incident.severity.value,
                incident.estimated_bytes,
                json.dumps(incident.to_dict()),
            ),
        )
        self.conn.commit()

    def alerts(self) -> list[dict]:
        return [json.loads(r["payload"]) for r in self.conn.execute("SELECT * FROM alerts")]

    def incidents(self) -> list[dict]:
        return [json.loads(r["payload"]) for r in self.conn.execute("SELECT * FROM incidents")]

    def close(self) -> None:
        self.conn.close()
