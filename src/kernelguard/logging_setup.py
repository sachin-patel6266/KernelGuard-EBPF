"""Structured JSON and human-readable logging with basic secret redaction."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

_SECRET_PATTERN = re.compile(
    r"(?i)(token|secret|password|apikey|api_key|authorization)=([^\s&;,]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._\-]+)")


def redact_sensitive(text: str) -> str:
    """Redact common credential patterns from log messages."""
    redacted = _SECRET_PATTERN.sub(r"\1=[REDACTED]", text)
    return _BEARER_PATTERN.sub(r"\1[REDACTED]", redacted)


class JsonLogFormatter(logging.Formatter):
    """Compact single-line JSON log formatter."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact_sensitive(record.getMessage()),
        }
        if (extra := getattr(record, "kg_fields", None)) and isinstance(extra, dict):
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = redact_sensitive(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class TextLogFormatter(logging.Formatter):
    """Readable plain-text formatter with credential redaction."""

    def __init__(self) -> None:
        super().__init__(fmt="%(asctime)s %(levelname)s %(name)s: %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        return redact_sensitive(super().format(record))


def _ensure_secure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and not path.exists():
        fd = os.open(str(path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)


def configure_logging(
    *,
    level: str = "INFO",
    log_format: str = "json",
    log_file: Path | None = None,
) -> logging.Logger:
    """Configure the root `kernelguard` logger cleanly without duplicating handlers."""
    logger = logging.getLogger("kernelguard")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    for existing in list(logger.handlers):
        existing.close()
        logger.removeHandler(existing)

    formatter: logging.Formatter = (
        JsonLogFormatter() if log_format.lower() == "json" else TextLogFormatter()
    )

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file is not None:
        _ensure_secure_parent(log_file)
        file_handler = RotatingFileHandler(
            filename=str(log_file),
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
