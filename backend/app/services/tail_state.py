"""Shared byte-offset state for samplers that tail rename-rotated log files.

A tailed log pair (``app.log`` + ``app.log.1``) is tracked as a JSON dict:

    {"live": int, "live_ino": int, "rotated": int, "rotated_ino": int}

- ``live`` / ``rotated``: byte offset already consumed from each file.
- ``live_ino`` / ``rotated_ino``: inode of the file the offset refers to.

Inodes let the sampler distinguish "the file shrank" (unreliable — a new
file may already be larger than the old offset) from "the file was renamed
away": after a rename rotation, the rotated file's inode equals the live
file's previous inode, which tells us the unsampled tail continues in .1
at the same byte position.
"""

import json
import logging
import os

logger = logging.getLogger(__name__)


def read_offsets(path: str) -> dict:
    """Read the persisted offset state; tolerates legacy formats.

    A bare-integer file is interpreted as the live-file offset (the format
    used before per-file tracking). Missing inode keys mean "unknown" — the
    next reconcile seeds them without resetting offsets.
    """
    try:
        with open(path) as f:
            raw = f.read().strip()
        if not raw:
            return {}
        if raw.startswith("{"):
            data = json.loads(raw)
            return {
                "live": int(data.get("live", 0)),
                "live_ino": int(data.get("live_ino", 0)),
                "rotated": int(data.get("rotated", 0)),
                "rotated_ino": int(data.get("rotated_ino", 0)),
            }
        return {"live": int(raw), "live_ino": 0, "rotated": 0, "rotated_ino": 0}
    except Exception:
        return {"live": 0, "live_ino": 0, "rotated": 0, "rotated_ino": 0}


def write_offsets(path: str, state: dict) -> None:
    try:
        with open(path, "w") as f:
            f.write(json.dumps(state))
    except Exception:
        pass


def _ino(path: str) -> int:
    try:
        return os.stat(path).st_ino
    except OSError:
        return 0


def reconcile(state: dict, live_path: str, rotated_path: str) -> dict:
    """Update offset state for file replacements detected since the last run.

    - A new ``rotated`` inode means a rotation happened. If that inode equals
      the recorded live inode, ``.1`` is exactly the file we were sampling —
      carry the live offset over so its unsampled tail is drained. Otherwise
      the rotated content was never tracked (missed rotation, pre-existing
      file) — drain it fully.
    - A changed live inode means the live file was replaced — restart at 0.
    - An inode of 0 in state means "unseeded" (first run / legacy file) —
      adopt the current inode and keep the recorded offset.
    """
    rot_ino = _ino(rotated_path)
    live_ino = _ino(live_path)
    prev_rot_ino = int(state.get("rotated_ino", 0))
    prev_live_ino = int(state.get("live_ino", 0))

    if rot_ino and rot_ino != prev_rot_ino:
        if rot_ino == prev_live_ino:
            # Fresh rotation — .1 is exactly the live file we were sampling;
            # resume from the live offset so only its unsampled tail is read.
            state["rotated"] = int(state.get("live", 0))
        elif prev_rot_ino:
            # .1 was replaced by a newer rotation before being fully drained.
            if int(state.get("rotated", 0)):
                logger.warning(
                    "%s was overwritten before fully drained; unread tail lost",
                    rotated_path,
                )
            state["rotated"] = 0
        # else: unseeded state (first run / legacy file) and .1 was never our
        # live file — keep the recorded offset.
        state["rotated_ino"] = rot_ino
    elif not rot_ino:
        state["rotated"] = 0
        state["rotated_ino"] = 0

    if live_ino:
        if prev_live_ino and live_ino != prev_live_ino:
            state["live"] = 0
        state["live_ino"] = live_ino
    else:
        state["live"] = 0
        state["live_ino"] = 0

    return state
