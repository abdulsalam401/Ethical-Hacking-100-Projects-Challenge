from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .baseline.builder import HostBaseline
from .schema.enums import IntegrityLevel, OSPlatform, SourceType
from .schema.events import ProcessEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  fingerprint TEXT PRIMARY KEY,
  event_id TEXT,
  ts TEXT,
  source_type TEXT,
  source_name TEXT,
  os TEXT,
  host TEXT,
  user TEXT,
  pid INTEGER,
  ppid INTEGER,
  process_guid TEXT,
  parent_guid TEXT,
  exe_path TEXT,
  exe_name TEXT,
  cmdline TEXT,
  cwd TEXT,
  parent_exe TEXT,
  parent_name TEXT,
  parent_cmdline TEXT,
  integrity_level TEXT,
  sha256 TEXT,
  raw TEXT,
  baselined INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS baselines (
  host TEXT PRIMARY KEY,
  payload TEXT,
  built_at TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  ts TEXT,
  host TEXT,
  user TEXT,
  exe_name TEXT,
  pid INTEGER,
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

    def add_event(self, event: ProcessEvent) -> bool:
        try:
            self.conn.execute(
                """
                INSERT INTO events (
                  fingerprint, event_id, ts, source_type, source_name, os, host, user,
                  pid, ppid, process_guid, parent_guid, exe_path, exe_name, cmdline, cwd,
                  parent_exe, parent_name, parent_cmdline, integrity_level, sha256, raw, baselined
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                """,
                (
                    event.fingerprint,
                    event.event_id,
                    event.event_time.isoformat(),
                    event.source_type.value,
                    event.source_name,
                    event.os.value,
                    event.host,
                    event.user,
                    event.pid,
                    event.ppid,
                    event.process_guid,
                    event.parent_guid,
                    event.exe_path,
                    event.exe_name,
                    event.cmdline,
                    event.cwd,
                    event.parent_exe,
                    event.parent_name,
                    event.parent_cmdline,
                    event.integrity_level.value,
                    event.sha256,
                    json.dumps(event.raw),
                ),
            )
        except sqlite3.IntegrityError:
            return False
        self.conn.commit()
        return True

    def load_events(self, *, only_unbaselined: bool = False) -> list[ProcessEvent]:
        query = "SELECT * FROM events"
        if only_unbaselined:
            query += " WHERE baselined = 0"
        query += " ORDER BY ts, pid"
        return [
            ProcessEvent(
                event_id=row["event_id"],
                event_time=row["ts"],
                source_type=SourceType(row["source_type"]),
                source_name=row["source_name"],
                os=OSPlatform(row["os"]),
                host=row["host"],
                user=row["user"],
                pid=row["pid"],
                ppid=row["ppid"],
                process_guid=row["process_guid"],
                parent_guid=row["parent_guid"],
                exe_path=row["exe_path"],
                exe_name=row["exe_name"],
                cmdline=row["cmdline"],
                cwd=row["cwd"],
                parent_exe=row["parent_exe"],
                parent_name=row["parent_name"],
                parent_cmdline=row["parent_cmdline"],
                integrity_level=IntegrityLevel(row["integrity_level"]),
                sha256=row["sha256"],
                raw=json.loads(row["raw"]),
                fingerprint=row["fingerprint"],
            )
            for row in self.conn.execute(query)
        ]

    def mark_baselined(self) -> int:
        cur = self.conn.execute("UPDATE events SET baselined = 1 WHERE baselined = 0")
        self.conn.commit()
        return cur.rowcount

    def save_baseline(self, base: HostBaseline) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO baselines VALUES (?,?,datetime('now'))",
            (base.host, base.to_json()),
        )
        self.conn.commit()

    def load_baselines(self) -> dict[str, HostBaseline]:
        return {
            row["host"]: HostBaseline.from_json(row["host"], row["payload"])
            for row in self.conn.execute("SELECT * FROM baselines")
        }

    def save_alert(self, alert) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                alert.id,
                alert.ts.isoformat(),
                alert.host,
                alert.user,
                alert.exe_name,
                alert.pid,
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
