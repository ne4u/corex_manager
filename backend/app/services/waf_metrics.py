import json
import logging
import os
import re
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import geoip2.database
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import cache
from ..models.models import WafMetric
from . import tail_state

logger = logging.getLogger(__name__)

settings = get_settings()

_ACTIONS = {
    "Access allowed": "allow",
    "Access denied": "deny",
    "Access dropped": "drop",
    "Access redirected": "redirect",
    "Warning": "pass",
}

_FIELD_RE = re.compile(r'\[(\w+) "([^"]*)"\]')
_ACTION_RE = re.compile(
    r"Coraza:\s*(Access allowed|Access denied|Access dropped|Access redirected|Warning)(?:\s+\(phase \d+\))?\."
)

# CRS anomaly-score messages include a varying total score. Collapse them into
# a single breakdown key so they group together when breaking down by message.
_ANOMALY_SCORE_RE = re.compile(r"^Inbound Anomaly Score Exceeded \(Total Score:?\s*[0-9]+\)$")


def _normalize_breakdown_value(breakdown: str, value: str) -> str:
    """Normalize a breakdown value for grouping.

    Currently collapses CRS "Inbound Anomaly Score Exceeded (Total Score N)"
    messages into a single "Inbound Anomaly Score Exceeded" key when breaking
    down by message.
    """
    if breakdown == "msg" and value and _ANOMALY_SCORE_RE.match(value):
        return "Inbound Anomaly Score Exceeded"
    return value


def _action_from_message(message: str) -> str:
    match = _ACTION_RE.search(message)
    if match:
        return _ACTIONS.get(match.group(1), "unknown")
    return "unknown"


def _parse_message(message: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for key, value in _FIELD_RE.findall(message):
        if key in ("id", "severity", "msg", "uri", "client", "unique_id") and value:
            fields[key] = value

    if "client" not in fields:
        # Old-style log starts with [client "IP"]
        client_match = re.match(r'\[client "([^"]+)"\]', message)
        if client_match:
            fields["client"] = client_match.group(1)

    # If no [msg "..."] bracket was found, extract the free-text message:
    # the text between [client "..."] and the first [file "..."] (or end).
    if "msg" not in fields:
        msg_match = re.match(r'\[client "[^"]*"\]\s*(.+?)(?:\s*\[(?:file|line|id|severity|uri|unique_id)\s)|$', message)
        if msg_match:
            fields["msg"] = msg_match.group(1).strip()

    action = _action_from_message(message)
    return {
        "action": action,
        "rule_id": fields.get("id"),
        "severity": fields.get("severity"),
        "msg": fields.get("msg"),
        "client": fields.get("client"),
        "uri": fields.get("uri"),
        "unique_id": fields.get("unique_id"),
    }


def _stringify(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    return str(value)


def _action_from_match(match: dict[str, Any]) -> str | None:
    action = match.get("action")
    if isinstance(action, str) and action:
        return action
    if match.get("disruptive") is True:
        return "deny"
    if match.get("disruptive") is False:
        return "pass"
    msg = _stringify(match.get("msg") or match.get("message")) or ""
    if not msg:
        return None
    parsed_action = _action_from_message(msg)
    if parsed_action != "unknown":
        return parsed_action
    return None


def _extract_from_match(match: dict[str, Any], time: Any = None, level: Any = None) -> dict[str, Any] | None:
    if not isinstance(match, dict):
        return None
    if not any(
        match.get(k)
        for k in ("action", "rule_id", "id", "msg", "message", "client", "uri", "unique_id", "file", "severity")
    ):
        return None

    rule_id_raw = match.get("rule_id")
    if rule_id_raw is None:
        rule_id_raw = match.get("id")
    msg_raw = match.get("msg") or match.get("message")
    client_raw = match.get("client") or match.get("client_ip")
    uri_raw = match.get("uri") or match.get("path")

    return {
        "time": _stringify(time),
        "level": _stringify(level),
        "action": _action_from_match(match),
        "rule_id": _stringify(rule_id_raw),
        "severity": _stringify(match.get("severity")),
        "msg": _stringify(msg_raw),
        "client": _stringify(client_raw),
        "uri": _stringify(uri_raw),
        "unique_id": _stringify(match.get("unique_id")),
    }


def _parse_line(line: str) -> dict[str, Any] | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            return None

        time = data.get("time") if "time" in data else data.get("timestamp")
        level = data.get("level")

        # New coraza-spoa main emits a zerolog JSON line with a "match" object.
        match = data.get("match")
        if isinstance(match, dict):
            parsed = _extract_from_match(match, time=time, level=level)
            if parsed:
                return parsed

        # Already-structured JSON, including the raw errorLog object itself.
        if any(k in data for k in ("action", "rule_id", "id")):
            return _extract_from_match(data, time=time, level=level)

        # Some SPOA versions put the structured error object under "message"/"msg".
        for key in ("message", "msg"):
            raw_msg = data.get(key)
            if isinstance(raw_msg, dict):
                parsed = _extract_from_match(raw_msg, time=time, level=level)
                if parsed:
                    return parsed

        # Bracketed string message wrapped in a zerolog JSON log line.
        raw_msg = data.get("message")
        if raw_msg is None:
            raw_msg = data.get("msg")
        message = _stringify(raw_msg)
        if not message:
            return None
        parsed = _parse_message(message)
        if parsed:
            parsed["time"] = _stringify(time)
            parsed["level"] = _stringify(level)
            # If _parse_message found no WAF fields (action is "unknown" and
            # no rule_id/severity/msg/client/uri), this is a plain log line
            # (e.g. "Starting coraza-spoa"). Use the raw message and level.
            if parsed.get("action") == "unknown" and not any(
                parsed.get(k) for k in ("rule_id", "severity", "msg", "client", "uri")
            ):
                parsed["action"] = None
                parsed["msg"] = message
                if not parsed.get("severity"):
                    parsed["severity"] = _stringify(level)
        return parsed
    except json.JSONDecodeError:
        # Fall back to plain text parsing
        return _parse_message(line)
    except Exception:
        return None


def _geo_country(ip: str | None, reader: geoip2.database.Reader | None) -> str | None:
    if not ip or not reader:
        return "unknown"
    try:
        return reader.country(ip).country.iso_code or "unknown"
    except Exception:
        return "unknown"


def _offset_path() -> str:
    path = settings.CORAZA_SPOA_LOG_PATH
    base = os.path.dirname(path) or "."
    return os.path.join(base, ".waf_metrics_offset")


def _rotated_path() -> str:
    return settings.CORAZA_SPOA_LOG_PATH + ".1"


def _read_offsets() -> dict:
    return tail_state.read_offsets(_offset_path())


def _write_offsets(state: dict) -> None:
    tail_state.write_offsets(_offset_path(), state)


def _signal_coraza_reopen() -> bool:
    """Ask coraza-spoa to reopen its log file (SIGHUP → config reload).

    On failure coraza keeps appending to the renamed file — not fatal, since
    Vector and this sampler both read coraza-spoa.log.1 — but a fresh live
    file is needed for the next rotation.
    """
    try:
        from .runtime import get_runtime

        return bool(get_runtime().reopen_coraza_log())
    except Exception as exc:
        logger.warning("coraza-spoa log reopen signal failed: %s", exc)
        return False


def _ingest_file(path: str, offset: int, db: Session, reader: geoip2.database.Reader | None) -> int:
    """Ingest new lines from ``path`` starting at ``offset``; returns new offset."""
    new_records = 0
    current_size = os.path.getsize(path)
    if current_size < offset:
        # File was replaced/truncated under us — start over. The missed tail
        # is only lost to the DB (Vector still tails the file itself).
        logger.warning("WAF log %s shrank below sampler offset %d; resuming at 0", path, offset)
        offset = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        f.seek(offset)
        for line in f:
            parsed = _parse_line(line)
            if not parsed:
                continue
            # Skip log lines that don't represent an actual WAF decision.
            # These are typically health-checks, startup noise, or plain
            # audit messages that the parser could not classify.
            if not parsed.get("action") or parsed["action"] == "unknown":
                continue
            parsed["country"] = _geo_country(parsed.get("client"), reader)
            metric = WafMetric(
                captured_at=datetime.now(UTC).replace(tzinfo=None),
                action=parsed["action"],
                rule_id=parsed.get("rule_id"),
                severity=parsed.get("severity"),
                msg=parsed.get("msg"),
                client=parsed.get("client"),
                country=parsed.get("country"),
                uri=parsed.get("uri"),
            )
            db.add(metric)
            new_records += 1
        new_offset = f.tell()
    if new_records:
        logger.info("Stored %d WAF events from %s", new_records, path)
    return new_offset


def sample_waf_metrics() -> None:
    if not settings.CORAZA_SPOA_ENABLED:
        return

    live = settings.CORAZA_SPOA_LOG_PATH
    rotated = _rotated_path()
    if not os.path.exists(live) and not os.path.exists(rotated):
        return

    db = None
    reader: geoip2.database.Reader | None = None
    state: dict | None = None
    try:
        state = tail_state.reconcile(_read_offsets(), live, rotated)

        db = SessionLocal()
        geo_path = os.path.abspath(settings.GEOIP_DB_PATH)
        if os.path.exists(geo_path):
            try:
                reader = geoip2.database.Reader(geo_path)
            except Exception:
                pass

        # Drain the rotated file first — it holds the lines that had not yet
        # been sampled when the live file was renamed away — then the live file.
        for path, key in ((rotated, "rotated"), (live, "live")):
            if not os.path.exists(path):
                state[key] = 0
                continue
            state[key] = _ingest_file(path, int(state.get(key, 0)), db, reader)
        db.commit()
    except Exception as exc:
        logger.exception("Failed to sample WAF metrics: %s", exc)
    finally:
        if reader:
            try:
                reader.close()
            except Exception:
                pass
        if state is not None:
            _write_offsets(state)
        if db:
            try:
                db.close()
            except Exception:
                pass


def prune_waf_metrics(db: Session) -> int:
    cutoff = (datetime.now(UTC) - timedelta(days=settings.WAF_METRICS_RETENTION_DAYS)).replace(tzinfo=None)
    result = db.query(WafMetric).filter(WafMetric.captured_at < cutoff).delete()
    db.commit()
    return result


def _count_lines(path: str) -> int:
    """Count newline-terminated lines without materializing the file."""
    count = 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            count += chunk.count(b"\n")
    return count


def prune_waf_log_file(max_lines: int | None = None) -> int:
    """Rotate the raw coraza-spoa.log to coraza-spoa.log.1 by rename.

    Never rewrites a file Vector is tailing: renaming preserves inode +
    content, so Vector's checksum fingerprint follows the file to its new
    name and the tail survives across rotations. coraza-spoa is then sent
    SIGHUP — its config reload re-creates the application loggers and
    re-opens ``log_file`` by name, producing a fresh live file.

    Returns the number of lines moved to the rotated file (0 if the live
    file was within the limit or didn't exist).
    """
    if max_lines is None:
        max_lines = settings.WAF_LOG_RETENTION_LINES
    if max_lines <= 0:
        return 0

    path = settings.CORAZA_SPOA_LOG_PATH
    rotated = _rotated_path()

    if not os.path.exists(path):
        # Live file missing but the rotated file is over the limit — coraza
        # is still appending to .1 (a previous reopen signal never landed).
        # Retry the signal so a fresh live file gets created.
        if os.path.exists(rotated) and _count_lines(rotated) > max_lines:
            _signal_coraza_reopen()
        return 0

    try:
        line_count = _count_lines(path)
        if line_count <= max_lines:
            return 0

        state = _read_offsets()
        # The not-yet-sampled tail (live offset .. EOF) moves to the rotated
        # file — carry the offset over so sample_waf_metrics drains it from
        # .1 instead of losing it.
        os.rename(path, rotated)
        _write_offsets(
            {
                "live": 0,
                "live_ino": 0,
                "rotated": int(state.get("live", 0)),
                "rotated_ino": os.stat(rotated).st_ino,
            }
        )

        if not _signal_coraza_reopen():
            logger.warning(
                "Could not signal coraza-spoa to reopen %s; it will keep "
                "appending to %s (Vector + the sampler still read it)",
                path,
                rotated,
            )

        logger.info("Rotated %s to %s (%d lines)", path, rotated, line_count)
        return line_count
    except Exception as exc:
        logger.exception("Failed to rotate WAF log file: %s", exc)
        return 0


def _waf_sampler_loop() -> None:
    # Stagger: no offset (baseline at t=0 within the 10s window)
    _last_prune_at = 0.0
    while True:
        try:
            time.sleep(settings.WAF_METRICS_SAMPLE_INTERVAL_SECONDS)
            sample_waf_metrics()
            now = time.monotonic()
            if now - _last_prune_at >= 3600:
                _last_prune_at = now
                try:
                    db = SessionLocal()
                    prune_waf_metrics(db)
                    db.close()
                except Exception:
                    pass
            # Rotate the raw log file after sampling so the unsampled tail
            # carried into .1 is as small as possible.
            try:
                prune_waf_log_file()
            except Exception:
                pass
        except Exception as exc:
            logger.exception("WAF metrics sampler loop error: %s", exc)


def start_waf_sampler() -> None:
    thread = threading.Thread(target=_waf_sampler_loop, daemon=True)
    thread.start()


def _bucket(ts: datetime, step: int) -> datetime:
    epoch = ts.replace(tzinfo=UTC).timestamp()
    return datetime.fromtimestamp((epoch // step) * step, tz=UTC)


def _auto_step(start: datetime, end: datetime) -> int:
    duration = (end - start).total_seconds()
    if duration <= 300:
        return 60
    if duration <= 3600:
        return 300
    if duration <= 86400:
        return 1800
    if duration <= 604800:
        return 21600
    return 86400


# Whitelisted columns selectable as a breakdown. The value comes from a query
# param and is interpolated into raw SQL (column names can't be parameterized),
# so it must be validated against this set to prevent SQL injection.
_ALLOWED_BREAKDOWN_COLS = {"action", "rule_id", "severity", "msg", "client", "country", "uri"}


@cache(ttl=10, key_prefix="waf")
def get_waf_metrics(
    db: Session,
    start: datetime,
    end: datetime | None = None,
    step: int | None = None,
    breakdown: str = "action",
) -> dict[str, Any]:
    end = (end or datetime.now(UTC)).replace(tzinfo=None)
    start = start.replace(tzinfo=None) if start else (end - timedelta(minutes=5))
    step = step or _auto_step(start, end)

    if breakdown not in _ALLOWED_BREAKDOWN_COLS:
        breakdown = "action"

    # Push bucketing + per-breakdown counting into SQL so we return one row per
    # (bucket, breakdown_value) group instead of loading every WafMetric row
    # into Python and counting in a triple-nested loop. For a busy 7-day window
    # this reduces the result set from potentially millions of rows to at most
    # (buckets × distinct breakdown values).
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        bucket_sql = "(CAST(strftime('%s', captured_at) AS INTEGER) / :step) * :step"
    else:
        bucket_sql = "FLOOR(EXTRACT(epoch FROM captured_at) / :step) * :step"

    sql = text(
        f"SELECT {bucket_sql} AS bucket, {breakdown} AS bval, COUNT(*) AS cnt "
        "FROM waf_metrics "
        "WHERE captured_at >= :start AND captured_at <= :end AND action <> 'unknown' "
        "GROUP BY bucket, bval"
    )
    raw_rows = db.execute(sql, {"start": start, "end": end, "step": step}).fetchall()

    if not raw_rows:
        return {"time": [], "series": [], "breakdown": breakdown, "totals": {}}

    # Merge groups that normalize to the same breakdown key (e.g. CRS anomaly
    # score messages with varying totals collapse to one key), and aggregate
    # totals. bucket_epoch -> {normalized_key -> count}
    bucket_counts: dict[int, dict[str, int]] = {}
    totals: dict[str, int] = {}
    for row in raw_rows:
        bucket_epoch = int(row.bucket)
        bval = row.bval
        nval = _normalize_breakdown_value(breakdown, bval or "unknown")
        d = bucket_counts.setdefault(bucket_epoch, {})
        d[nval] = d.get(nval, 0) + int(row.cnt)
        totals[nval] = totals.get(nval, 0) + int(row.cnt)

    timestamps = sorted(bucket_counts)
    series_keys = sorted({k for d in bucket_counts.values() for k in d})
    series: list[dict[str, Any]] = []
    for key in series_keys:
        data = [
            {
                "time": datetime.fromtimestamp(ts, tz=UTC).isoformat(),
                "count": bucket_counts[ts].get(key, 0),
            }
            for ts in timestamps
        ]
        series.append({"key": key, "data": data})

    return {
        "time": [datetime.fromtimestamp(ts, tz=UTC).isoformat() for ts in timestamps],
        "series": series,
        "breakdown": breakdown,
        "totals": totals,
    }
