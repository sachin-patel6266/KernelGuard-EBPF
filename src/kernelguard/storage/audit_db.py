"""Thread-safe SQLite audit database with WAL mode, batch writes, and secure exports."""

from __future__ import annotations

import csv
import json
import os
import sqlite3
import threading
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from kernelguard.exceptions import StorageError
from kernelguard.models import AlertRecord, PolicyDecision, SecurityEvent

_SCHEMA_VERSION = 1

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    wall_time_utc       TEXT    NOT NULL,
    timestamp_ns        INTEGER NOT NULL,
    event_type          INTEGER NOT NULL,
    event_name          TEXT    NOT NULL,
    action              TEXT    NOT NULL,
    verdict             TEXT    NOT NULL,
    severity            TEXT    NOT NULL,
    rule_id             TEXT,
    reason              TEXT    NOT NULL,
    enforced_in_kernel  INTEGER NOT NULL,
    pid                 INTEGER NOT NULL,
    tid                 INTEGER NOT NULL,
    ppid                INTEGER NOT NULL,
    uid                 INTEGER NOT NULL,
    gid                 INTEGER NOT NULL,
    cgroup_id           INTEGER NOT NULL,
    comm                TEXT    NOT NULL,
    path                TEXT    NOT NULL,
    args                TEXT    NOT NULL,
    retval              INTEGER NOT NULL,
    family              INTEGER NOT NULL,
    ip_version          INTEGER NOT NULL,
    src_addr            TEXT    NOT NULL,
    dst_addr            TEXT    NOT NULL,
    src_port            INTEGER NOT NULL,
    dst_port            INTEGER NOT NULL,
    byte_count          INTEGER NOT NULL,
    flags               INTEGER NOT NULL,
    source              TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_wall_time ON events(wall_time_utc);
CREATE INDEX IF NOT EXISTS idx_events_name_action ON events(event_name, action);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(pid);
CREATE INDEX IF NOT EXISTS idx_events_cgroup ON events(cgroup_id);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    wall_time_utc       TEXT    NOT NULL,
    severity            TEXT    NOT NULL,
    rule_id             TEXT    NOT NULL,
    reason              TEXT    NOT NULL,
    event_name          TEXT    NOT NULL,
    action              TEXT    NOT NULL,
    pid                 INTEGER NOT NULL,
    uid                 INTEGER NOT NULL,
    cgroup_id           INTEGER NOT NULL,
    comm                TEXT    NOT NULL,
    target              TEXT    NOT NULL,
    enforced_in_kernel  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_wall_time ON alerts(wall_time_utc);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
"""

_EXPORT_COLUMNS = (
    "id",
    "wall_time_utc",
    "timestamp_ns",
    "event_type",
    "event_name",
    "action",
    "verdict",
    "severity",
    "rule_id",
    "reason",
    "enforced_in_kernel",
    "pid",
    "tid",
    "ppid",
    "uid",
    "gid",
    "cgroup_id",
    "comm",
    "path",
    "args",
    "retval",
    "family",
    "ip_version",
    "src_addr",
    "dst_addr",
    "src_port",
    "dst_port",
    "byte_count",
    "flags",
    "source",
)


def _neutralize_csv_cell(value: Any) -> Any:
    """Prevent spreadsheet formula injection when exporting untrusted strings to CSV."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value


def _ensure_secure_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and not path.exists():
        fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)


class AuditDatabase:
    """Persistent SQLite audit trail for KernelGuard events and alerts."""

    def __init__(self, db_path: Path | str) -> None:
        self._path = Path(db_path)
        self._lock = threading.RLock()
        try:
            _ensure_secure_file(self._path)
            self._conn = sqlite3.connect(
                str(self._path),
                timeout=10.0,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._init_schema()
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to initialize audit database {self._path}: {exc}") from exc

    @property
    def path(self) -> Path:
        return self._path

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            cur = self._conn.execute("PRAGMA user_version;")
            version = int(cur.fetchone()[0])
            if version < _SCHEMA_VERSION:
                self._conn.execute(f"PRAGMA user_version={_SCHEMA_VERSION};")
            self._conn.commit()

    def record_events_batch(
        self,
        records: Sequence[tuple[SecurityEvent, PolicyDecision]],
    ) -> int:
        """Persist a batch of (event, decision) rows inside a single transaction."""
        if not records:
            return 0
        rows = [
            (
                ev.wall_time_utc,
                ev.timestamp_ns,
                ev.event_type,
                ev.event_name,
                ev.action,
                dec.verdict,
                dec.severity,
                dec.matched_rule_id,
                dec.reason,
                1 if dec.enforced_in_kernel else 0,
                ev.pid,
                ev.tid,
                ev.ppid,
                ev.uid,
                ev.gid,
                ev.cgroup_id,
                ev.comm,
                ev.path,
                ev.args,
                ev.retval,
                ev.family,
                ev.ip_version,
                ev.src_addr,
                ev.dst_addr,
                ev.src_port,
                ev.dst_port,
                ev.byte_count,
                ev.flags,
                ev.source,
            )
            for ev, dec in records
        ]
        sql = """
            INSERT INTO events (
                wall_time_utc, timestamp_ns, event_type, event_name, action,
                verdict, severity, rule_id, reason, enforced_in_kernel,
                pid, tid, ppid, uid, gid, cgroup_id, comm, path, args,
                retval, family, ip_version, src_addr, dst_addr, src_port,
                dst_port, byte_count, flags, source
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
        """
        with self._lock:
            try:
                self._conn.executemany(sql, rows)
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(f"Failed to insert event batch: {exc}") from exc
        return len(rows)

    def record_alert(self, alert: AlertRecord) -> None:
        """Persist a single alert record."""
        sql = """
            INSERT INTO alerts (
                wall_time_utc, severity, rule_id, reason, event_name,
                action, pid, uid, cgroup_id, comm, target, enforced_in_kernel
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        with self._lock:
            try:
                self._conn.execute(
                    sql,
                    (
                        alert.wall_time_utc,
                        alert.severity,
                        alert.rule_id,
                        alert.reason,
                        alert.event_name,
                        alert.action,
                        alert.pid,
                        alert.uid,
                        alert.cgroup_id,
                        alert.comm,
                        alert.target,
                        1 if alert.enforced_in_kernel else 0,
                    ),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(f"Failed to insert alert record: {exc}") from exc

    def query_events(
        self,
        *,
        limit: int = 100,
        event_name: str | None = None,
        action: str | None = None,
        verdict: str | None = None,
        pid: int | None = None,
        cgroup_id: int | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query stored events using strictly parameterized filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if event_name is not None:
            clauses.append("event_name = ?")
            params.append(event_name)
        if action is not None:
            clauses.append("action = ?")
            params.append(action)
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        if pid is not None:
            clauses.append("pid = ?")
            params.append(pid)
        if cgroup_id is not None:
            clauses.append("cgroup_id = ?")
            params.append(cgroup_id)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)

        safe_limit = max(1, min(limit, 10000))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM events {where_sql} ORDER BY id DESC LIMIT ?"  # noqa: S608  # nosec B608
        )
        params.append(safe_limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def query_alerts(
        self,
        *,
        limit: int = 100,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query stored alerts using parameterized filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)

        safe_limit = max(1, min(limit, 10000))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ?"  # noqa: S608  # nosec B608
        )
        params.append(safe_limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def summary_stats(self) -> dict[str, Any]:
        """Return aggregated event and alert statistics from SQLite."""
        with self._lock:
            total_events = int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            total_alerts = int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            blocked_events = int(
                self._conn.execute("SELECT COUNT(*) FROM events WHERE action = 'block'").fetchone()[
                    0
                ]
            )
            by_event = {
                str(r[0]): int(r[1])
                for r in self._conn.execute(
                    "SELECT event_name, COUNT(*) FROM events GROUP BY event_name"
                ).fetchall()
            }
            by_verdict = {
                str(r[0]): int(r[1])
                for r in self._conn.execute(
                    "SELECT verdict, COUNT(*) FROM events GROUP BY verdict"
                ).fetchall()
            }
            by_severity = {
                str(r[0]): int(r[1])
                for r in self._conn.execute(
                    "SELECT severity, COUNT(*) FROM alerts GROUP BY severity"
                ).fetchall()
            }
        return {
            "total_events": total_events,
            "blocked_events": blocked_events,
            "total_alerts": total_alerts,
            "events_by_type": by_event,
            "events_by_verdict": by_verdict,
            "alerts_by_severity": by_severity,
        }

    def prune_older_than(self, days: int) -> tuple[int, int]:
        """Delete event and alert rows older than `days` days."""
        if days < 1:
            raise StorageError("Retention days must be >= 1")
        cutoff = (datetime.now(tz=timezone.utc) - timedelta(days=days)).isoformat()
        with self._lock:
            cur_ev = self._conn.execute("DELETE FROM events WHERE wall_time_utc < ?", (cutoff,))
            cur_al = self._conn.execute("DELETE FROM alerts WHERE wall_time_utc < ?", (cutoff,))
            self._conn.commit()
            return int(cur_ev.rowcount), int(cur_al.rowcount)

    def export_events(self, output_path: Path | str, *, fmt: str = "json") -> int:
        """Export audit events to JSON or CSV with safe permissions and CSV neutralization."""
        out = Path(output_path)
        _ensure_secure_file(out)
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY id ASC").fetchall()

        if fmt == "json":
            payload = [dict(row) for row in rows]
            out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            return len(payload)
        if fmt == "csv":
            with out.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(_EXPORT_COLUMNS)
                for row in rows:
                    writer.writerow([_neutralize_csv_cell(row[col]) for col in _EXPORT_COLUMNS])
            return len(rows)
        raise StorageError(f"Unsupported export format {fmt!r}; expected 'json' or 'csv'")

    def close(self) -> None:
        with self._lock:
            self._conn.close()
