"""Structured logging with defensive secret redaction."""
from __future__ import annotations

import json
import logging
import re
import sys
from typing import Any

_SECRET_PATTERNS = [
    re.compile(r"(?i)(\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)"),
    re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"),
    re.compile(r"(?i)(token|password|secret|api[_-]?key)(\s*[:=]\s*)[^\s,;]+"),
]


def sanitize(value: Any) -> Any:
    """Recursively redact likely credentials before anything reaches logs."""
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]" if re.search(r"(?i)token|password|secret|api[_-]?key", str(k)) else sanitize(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        for pattern in _SECRET_PATTERNS:
            if pattern.groups == 1:
                value = pattern.sub("[REDACTED]", value)
            else:
                value = pattern.sub(r"\1[REDACTED]", value)
        return value
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"), "level": record.levelname, "event": record.getMessage()}
        fields = getattr(record, "fields", None)
        if fields:
            payload.update(sanitize(fields))
        if record.exc_info:
            payload["error"] = "operation failed; details omitted for safety"
        return json.dumps(sanitize(payload), ensure_ascii=False)


def get_logger(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("ara700")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def event(logger: logging.Logger, name: str, **fields: Any) -> None:
    logger.info(name, extra={"fields": fields})
