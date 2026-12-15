from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .analytics.baseline import AppBaseline
from .schema.enums import SourceType, WafAction
from .schema.events import WafEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  fingerprint TEXT PRIMARY KEY,
  event_id TEXT,
  ts TEXT,
  source_type TEXT,
  source_name TEXT,
  src_ip TEXT,
  method TEXT,
  uri TEXT,
  query TEXT,
  endpoint TEXT,
  host TEXT,
  user_agent TEXT,
  status INTEGER,
  waf_action TEXT,
  rule_id TEXT,
  rule_message TEXT,
  body TEXT,
  headers TEXT,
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
  src_ip TEXT,
  host TEXT,
  endpoint TEXT,
  waf_action TEXT,
  score INTEGER,
  severity TEXT,
  payload TEXT,
  event_id TEXT
);
CREATE TABLE IF NOT EXISTS campaigns (
  id TEXT PRIMARY KEY,
  src_ip TEXT,
  start_time TEXT,
  end_time TEXT,
  score INTEGER,
  severity TEXT,
  payload TEXT
);
"""


class Store:
    def __init__(self, path: Path) -> None:
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def add_event(self, event: WafEvent) -> bool:
        try:
            self.conn.execute(
                """
                INSERT INTO events (
                  fingerprint, event_id, ts, source_type, source_name, src_ip, method,
                  uri, query, endpoint, host, user_agent, status, waf_action, rule_id,
                  rule_message, body, headers, raw, baselined
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                """,
                (
                    event.fingerprint,
                    event.event_id,
                    event.event_time.isoformat(),
                    event.source_type.value,
                    event.source_name,
                    event.src_ip,
                    event.method,
                    event.uri,
                    event.query,
                    event.endpoint,
                    event.host,
                    event.user_agent,
                    event.status,
                    event.waf_action.value,
                    event.rule_id,
                    event.rule_message,
                    event.body,
                    json.dumps(event.headers),
                    json.dumps(event.raw),
                ),
            )
        except sqlite3.IntegrityError:
            return False
        self.conn.commit()
        return True

    def load_events(self, *, only_unbaselined: bool = False) -> list[WafEvent]:
        query = "SELECT * FROM events"
        if only_unbaselined:
            query += " WHERE baselined = 0"
        query += " ORDER BY ts"
        return [
            WafEvent(
                event_id=row["event_id"],
                event_time=row["ts"],
                source_type=SourceType(row["source_type"]),
                source_name=row["source_name"],
                src_ip=row["src_ip"],
                method=row["method"],
                uri=row["uri"],
                query=row["query"],
                endpoint=row["endpoint"],
                host=row["host"],
                user_agent=row["user_agent"],
                status=row["status"],
                waf_action=WafAction(row["waf_action"]),
                rule_id=row["rule_id"],
                rule_message=row["rule_message"],
                body=row["body"],
                headers=json.loads(row["headers"]),
                raw=json.loads(row["raw"]),
                fingerprint=row["fingerprint"],
            )
            for row in self.conn.execute(query)
        ]

    def mark_baselined(self) -> int:
        cur = self.conn.execute("UPDATE events SET baselined = 1 WHERE baselined = 0")
        self.conn.commit()
        return cur.rowcount

    def save_baseline(self, base: AppBaseline) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO baselines VALUES (?,?,datetime('now'))",
            (base.entity_key, base.to_json()),
        )
        self.conn.commit()

    def load_baselines(self) -> dict[str, AppBaseline]:
        return {
            row["entity_key"]: AppBaseline.from_json(row["entity_key"], row["payload"])
            for row in self.conn.execute("SELECT * FROM baselines")
        }

    def save_alert(self, alert) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                alert.id,
                alert.ts.isoformat(),
                alert.src_ip,
                alert.host,
                alert.endpoint,
                alert.waf_action.value,
                alert.score,
                alert.severity.value,
                json.dumps(alert.to_dict()),
                alert.event_id,
            ),
        )
        self.conn.commit()

    def save_campaign(self, campaign) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO campaigns VALUES (?,?,?,?,?,?,?)",
            (
                campaign.id,
                campaign.src_ip,
                campaign.start_time.isoformat(),
                campaign.end_time.isoformat(),
                campaign.score,
                campaign.severity.value,
                json.dumps(campaign.to_dict()),
            ),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
