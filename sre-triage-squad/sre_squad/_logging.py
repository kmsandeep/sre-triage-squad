"""Structured logging for the squad.

One JSON object per line on stdout with the fields an on-call engineer
greps for. Deliberately dependency-free (stdlib only) so that importing the
package never fails because of a missing optional library.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from typing import Final

LOGGER_NAME: Final[str] = "sre_squad"
_CONFIGURED_MARKER: Final[str] = "_sre_squad_configured"

_RESERVED_ATTRS: Final[frozenset[str]] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


class JsonLineFormatter(logging.Formatter):
    """Render a ``LogRecord`` as a single JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "thread": record.threadName,
            "event": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED_ATTRS and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str | None = None) -> logging.Logger:
    """Attach a JSON handler to the ``sre_squad`` logger (idempotent).

    Args:
        level: Explicit level name. ``None`` falls back to ``LOG_LEVEL``
            and then to ``INFO``.

    Returns:
        The configured logger.
    """
    logger = logging.getLogger(LOGGER_NAME)
    resolved = (level or os.environ.get("LOG_LEVEL") or "INFO").upper()
    logger.setLevel(getattr(logging, resolved, logging.INFO))

    if getattr(logger, _CONFIGURED_MARKER, False):
        return logger

    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonLineFormatter())
    logger.addHandler(handler)
    # Log records must not also be duplicated by the root logger.
    logger.propagate = False
    setattr(logger, _CONFIGURED_MARKER, True)
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger of the squad logger, configuring on first use."""
    configure_logging()
    if not name or name == LOGGER_NAME:
        return logging.getLogger(LOGGER_NAME)
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
