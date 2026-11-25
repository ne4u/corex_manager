"""MCP Gateway metrics sampler — tails events.ndjson, stores McpEvent rows, prunes old data.

Mirrors the WAF metrics sampler pattern: file offset tracking, periodic sampling,
time-bucketed aggregation with breakdown support.
"""

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import cache
from ..models.mcp import McpEvent
from . import tail_state

logger = logging.getLogger(__name__)

settings = get_settings()


def _offset_path() -> str:
    path = settings.MCP_EVENTS_LOG_PATH
    base = os.path.dirname(path) or "."
    return os.path.join(base, ".mcp_metrics_offset")


def _rotated_path() -> str:
    return settings.MCP_EVENTS_LOG_PATH + ".1"


def _read_offsets() -> dict:
    return tail_state.read_offsets(_offset_path())


def _write_offsets(state: dict) -> None:
    tail_state.write_offsets(_offset_path(), state)


def _parse_event_line(line: str) -> dict[str, Any] | None:
    """Parse a single NDJSON event line."""
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            return None
        return data
    except json.JSONDecodeError:
        return None


def _ingest_file(path: str, offset: int, db: Session) -> tuple[int, int]:
    """Ingest new NDJSON lines from ``path`` at ``offset``; return (rows, new_offset)."""
    new_records = 0
    current_size = os.path.getsize(path)
    if current_size < offset:
        logger.warning("MCP events file %s shrank below sampler offset %d; resuming at 0", path, offset)
        offset = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        f.seek(offset)
        for line in f:
            parsed = _parse_event_line(line)
            if not parsed:
                continue

            ts_str = parsed.get("ts")
            try:
                captured_at = datetime.fromisoformat(ts_str).replace(tzinfo=None)
            except Exception:
                captured_at = datetime.now(UTC).replace(tzinfo=None)

            event = McpEvent(
                captured_at=captured_at,
                request_id=parsed.get("request_id"),
                session_id=parsed.get("session_id"),
                identity_id=parsed.get("identity_id"),
                identity_name=parsed.get("identity_name"),
                team_id=parsed.get("team_id"),
                team_name=parsed.get("team_name"),
                server_id=parsed.get("server_id"),
                server_name=parsed.get("server_name"),
                jsonrpc_method=parsed.get("method"),
                tool=parsed.get("tool"),
                resource_uri=parsed.get("resource_uri"),
                prompt=parsed.get("prompt"),
                action=parsed.get("action"),
                status=parsed.get("status"),
                latency_ms=parsed.get("latency_ms"),
                error=parsed.get("error"),
                bytes_in=parsed.get("bytes_in"),
                bytes_out=parsed.get("bytes_out"),
                dlp_hits=parsed.get("dlp_hits"),
                guardrail_hits=parsed.get("guardrail_hits"),
            )
            db.add(event)
            new_records += 1
        new_offset = f.tell()
    if new_records:
        logger.info("Stored %d MCP events from %s", new_records, path)
    return new_records, new_offset


def sample_mcp_metrics() -> None:
    """Read new lines from the events log and store them as McpEvent rows."""
    live = settings.MCP_EVENTS_LOG_PATH
    rotated = _rotated_path()
    if not os.path.exists(live) and not os.path.exists(rotated):
        return

    db = None
    state: dict | None = None
    try:
        # reconcile detects rotations the gateway performed since the last
        # run (by inode) and carries the live offset into .1 so the unsampled
        # tail is drained instead of lost.
        state = tail_state.reconcile(_read_offsets(), live, rotated)

        db = SessionLocal()

        # Drain the rotated file first, then the live file.
        for path, key in ((rotated, "rotated"), (live, "live")):
            if not os.path.exists(path):
                state[key] = 0
                continue
            _, new_offset = _ingest_file(path, int(state.get(key, 0)), db)
            state[key] = new_offset
        db.commit()
    except Exception as exc:
        logger.exception("Failed to sample MCP metrics: %s", exc)
    finally:
        if state is not None:
            _write_offsets(state)
        if db:
            try:
                db.close()
            except Exception:
                pass


def prune_mcp_metrics(db: Session) -> int:
    """Delete McpEvent rows older than retention period."""
    cutoff = (datetime.now(UTC) - timedelta(days=settings.MCP_METRICS_RETENTION_DAYS)).replace(tzinfo=None)
    result = db.query(McpEvent).filter(McpEvent.captured_at < cutoff).delete()
    db.commit()
    return result


def _mcp_sampler_loop() -> None:
    while True:
        try:
            time.sleep(settings.MCP_METRICS_SAMPLE_INTERVAL_SECONDS)
            sample_mcp_metrics()
            try:
                db = SessionLocal()
                prune_mcp_metrics(db)
                db.close()
            except Exception:
                pass
        except Exception as exc:
            logger.exception("MCP metrics sampler loop error: %s", exc)


def start_mcp_sampler() -> None:
    """Start the MCP metrics sampler background thread."""
    thread = threading.Thread(target=_mcp_sampler_loop, daemon=True)
    thread.start()


# ---------------------------------------------------------------------------
# Aggregation / API
# ---------------------------------------------------------------------------


def _bucket(ts: datetime, step: int) -> datetime:
    epoch = ts.replace(tzinfo=UTC).timestamp()
    return datetime.fromtimestamp((epoch // step) * step, tz=UTC)


def _auto_step(start: datetime, end: datetime) -> int:
    """Pick a reasonable aggregation step based on the requested range.

    Finer than the WAF metrics schedule because MCP events are individual
    requests (not continuous samples), so sparse traffic needs small buckets
    to produce a meaningful chart.
    """
    duration = (end - start).total_seconds()
    if duration <= 300:  # <= 5 min
        return 10
    if duration <= 3600:  # <= 1 hour
        return 60
    if duration <= 86400:  # <= 1 day
        return 300  # 5 min
    if duration <= 604800:  # <= 7 days
        return 1800  # 30 min
    return 86400


_BREAKDOWN_FIELDS = {
    "method": "jsonrpc_method",
    "tool": "tool",
    "identity": "identity_id",
    "server": "server_id",
    "action": "action",
    "status": "status",
}


@cache(ttl=10, key_prefix="mcp_metrics")
def get_mcp_metrics(
    db: Session,
    start: datetime,
    end: datetime | None = None,
    step: int | None = None,
    breakdown: str = "action",
) -> dict[str, Any]:
    """Aggregate MCP events into time-bucketed series by breakdown field."""
    end = (end or datetime.now(UTC)).replace(tzinfo=None)
    start = start.replace(tzinfo=None) if start else (end - timedelta(minutes=5))
    step = step or _auto_step(start, end)

    breakdown_col = _BREAKDOWN_FIELDS.get(breakdown, "action")

    rows = (
        db.query(McpEvent)
        .filter(
            McpEvent.captured_at >= start,
            McpEvent.captured_at <= end,
        )
        .order_by(McpEvent.captured_at)
        .limit(10000)
        .all()
    )

    if not rows:
        return {"time": [], "series": [], "breakdown": breakdown, "totals": {}, "latency": []}

    # Build time buckets
    buckets: dict[datetime, list[McpEvent]] = {}
    for row in rows:
        ts = _bucket(row.captured_at, step)
        buckets.setdefault(ts, []).append(row)

    # Determine breakdown keys and totals
    series_keys: set = set()
    totals: dict[str, int] = {}
    for row in rows:
        val = str(getattr(row, breakdown_col) or "unknown")
        series_keys.add(val)
        totals[val] = totals.get(val, 0) + 1

    # Build a continuous time axis from the floored start to the floored end
    # at step intervals. This ensures the chart always shows the full selected
    # range with regular intervals, even when traffic is sparse (e.g. a handful
    # of requests during a day should produce many buckets, not a single bar).
    start_bucket = _bucket(start.replace(tzinfo=UTC), step)
    end_bucket = _bucket(end.replace(tzinfo=UTC), step)
    timestamps: list[datetime] = []
    cur = start_bucket
    while cur <= end_bucket:
        timestamps.append(cur)
        cur = datetime.fromtimestamp(cur.timestamp() + step, tz=UTC)

    series: list[dict[str, Any]] = []
    for key in sorted(series_keys):
        data = []
        for ts in timestamps:
            count = sum(1 for row in buckets.get(ts, []) if str(getattr(row, breakdown_col) or "unknown") == key)
            data.append({"time": ts.isoformat(), "count": count})
        series.append({"key": key, "data": data})

    # Latency stats per bucket
    latency_data: list[dict[str, Any]] = []
    for ts in timestamps:
        bucket_rows = buckets.get(ts, [])
        latencies = [r.latency_ms for r in bucket_rows if r.latency_ms is not None]
        if latencies:
            latencies.sort()
            p50 = latencies[len(latencies) // 2]
            p99 = latencies[min(int(len(latencies) * 0.99), len(latencies) - 1)]
            avg = sum(latencies) / len(latencies)
            latency_data.append(
                {
                    "time": ts.isoformat(),
                    "p50": p50,
                    "p99": p99,
                    "avg": int(avg),
                    "count": len(latencies),
                }
            )
        else:
            latency_data.append({"time": ts.isoformat(), "p50": 0, "p99": 0, "avg": 0, "count": 0})

    return {
        "time": [t.isoformat() for t in timestamps],
        "series": series,
        "breakdown": breakdown,
        "totals": totals,
        "latency": latency_data,
    }
