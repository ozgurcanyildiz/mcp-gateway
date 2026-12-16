"""Tamper-evident JSONL audit log and a per-process rate limiter.

Every record carries ``prev``: the hash of the previous line. Editing, inserting or deleting a line
breaks the chain, and ``mcp-gateway verify-audit`` finds where. With ``MCP_GATEWAY_AUDIT_KEY`` set
the hash is an HMAC, so someone who can write the file but does not hold the key cannot recompute a
consistent chain after tampering. Cutting lines off the *end* leaves a valid shorter chain; to
catch that, keep the head hash that ``verify-audit`` prints somewhere else.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .sanitize import redact

KEY_ENV = "MCP_GATEWAY_AUDIT_KEY"
GENESIS = "0" * 64


def _digest(line: str, key: bytes | None) -> str:
    data = line.encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


def _key() -> bytes | None:
    value = os.environ.get(KEY_ENV)
    return value.encode() if value else None


class AuditLog:
    def __init__(self, path: Path, key: bytes | None = None):
        self.path = path
        self.key = key if key is not None else _key()
        self._lock = threading.Lock()
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.is_file():
            return GENESIS
        last = ""
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line.rstrip("\n")
        return _digest(last, self.key) if last else GENESIS

    def write(self, tool: str, arguments: dict[str, Any], outcome: str, duration_ms: int, detail: str = "") -> None:
        record = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"),
            "tool": tool,
            "arguments": _redact_obj(arguments),
            "outcome": outcome,  # ok | flagged | blocked | denied | error | rate_limited
            "duration_ms": duration_ms,
        }
        if detail:
            record["detail"] = detail[:500]
        with self._lock:
            record["prev"] = self._prev
            line = json.dumps(record, ensure_ascii=False)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            self._prev = _digest(line, self.key)

    def tail(self, limit: int) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()[-limit:]
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out


def verify(path: Path, key: bytes | None = None) -> tuple[bool, int, str]:
    """Check the chain. Returns (ok, records checked, head hash or a description of the first break)."""
    key = key if key is not None else _key()
    prev = GENESIS
    count = 0
    with path.open(encoding="utf-8") as fh:
        for number, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                return False, count, f"line {number} is not JSON"
            if record.get("prev") != prev:
                return False, count, f"line {number}: chain broken (edited, inserted or deleted record before it)"
            prev = _digest(line, key)
            count += 1
    return True, count, prev


class RateLimiter:
    """Sliding one-minute window shared by all tools: a runaway agent loop gets cut off."""

    def __init__(self, per_minute: int, clock=time.monotonic):
        self.per_minute = per_minute
        self.clock = clock
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = self.clock()
        with self._lock:
            while self._calls and now - self._calls[0] >= 60:
                self._calls.popleft()
            if len(self._calls) >= self.per_minute:
                return False
            self._calls.append(now)
            return True


def _redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)[0]
    if isinstance(value, dict):
        return {k: _redact_obj(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_redact_obj(v) for v in value]
    return value
