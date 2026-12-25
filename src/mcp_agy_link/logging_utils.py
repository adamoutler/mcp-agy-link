"""Structured logging helpers with mandatory 3-stage outbound secret redaction."""

from __future__ import annotations

import logging
import os
import sys

from mcp_agy_link.security.redactor import redact

_DEFAULT_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"


class RedactingLogFilter(logging.Filter):
    """Scrub all formatted log messages and tracebacks via ``redact()`` before emission.

    Flattens ``record.msg`` and clears ``record.args = ()`` so downstream formatters
    (including ``pytest`` ``caplog``) never re-evaluate ``%`` placeholders on redacted
    user strings or leak credentials inside ``exc_info`` tracebacks.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact(rendered)
        record.args = ()
        if record.exc_info:
            formatted_exc = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact(formatted_exc)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True


_REDACTING_FILTER = RedactingLogFilter()


def get_logger(name: str) -> logging.Logger:
    """Return a module logger guaranteed to carry :class:`RedactingLogFilter`."""
    lgr = logging.getLogger(name)
    if _REDACTING_FILTER not in lgr.filters:
        lgr.addFilter(_REDACTING_FILTER)
    return lgr


def configure_logging(level: str | int | None = None) -> None:
    """Configure stderr logging for ``mcp_agy_link`` and ``mcp.server`` idempotently."""
    raw_level = level if level is not None else os.environ.get("MCP_AGY_LOG_LEVEL", "INFO")
    if isinstance(raw_level, str):
        resolved_level = getattr(logging, raw_level.strip().upper(), logging.INFO)
    else:
        resolved_level = int(raw_level)

    pkg_logger = get_logger("mcp_agy_link")
    pkg_logger.setLevel(resolved_level)
    pkg_logger.propagate = False

    has_stream = any(
        isinstance(h, logging.StreamHandler) and getattr(h, "_mcp_agy_link_handler", False)
        for h in pkg_logger.handlers
    )
    if not has_stream:
        handler = logging.StreamHandler(sys.stderr)
        handler._mcp_agy_link_handler = True  # type: ignore[attr-defined]
        handler.setLevel(resolved_level)
        handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT))
        handler.addFilter(_REDACTING_FILTER)
        pkg_logger.addHandler(handler)

    mcp_logger = logging.getLogger("mcp.server")
    if _REDACTING_FILTER not in mcp_logger.filters:
        mcp_logger.addFilter(_REDACTING_FILTER)
    if mcp_logger.level == logging.NOTSET:
        mcp_logger.setLevel(resolved_level)
