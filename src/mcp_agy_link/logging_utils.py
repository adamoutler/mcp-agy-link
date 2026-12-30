"""Structured logging helpers with mandatory 3-stage outbound secret redaction."""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Mapping
from typing import Any

from mcp_agy_link.security.redactor import redact_unclosed_secrets

_DEFAULT_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"

_ALLOWED_LOG_LEVELS: dict[str, int] = {
    "CRITICAL": logging.CRITICAL,
    "ERROR": logging.ERROR,
    "WARNING": logging.WARNING,
    "WARN": logging.WARNING,
    "INFO": logging.INFO,
    "DEBUG": logging.DEBUG,
}

_STANDARD_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "asctime",
        "taskName",
    }
)


_MAX_EXTRA_DEPTH = 16
_MAX_EXTRA_NODES = 4096
_EXTRA_MAX_DEPTH_MARKER = "[REDACTED_MAX_DEPTH]"
_EXTRA_MAX_NODES_MARKER = "[REDACTED_MAX_NODES]"
_EXTRA_CIRCULAR_MARKER = "<circular>"
_EXTRA_UNPRINTABLE_MARKER = "[REDACTED_UNPRINTABLE]"
_EXTRA_SENSITIVE_MARKER = "[REDACTED]"
_EXTRA_PRIMITIVES = (type(None), bool, int, float, complex)
_SENSITIVE_KEY_FRAGMENTS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "passwd",
    "api-key",
    "api_key",
    "apikey",
    "credential",
    "csrf",
    "private_key",
    "private-key",
    "signature",
)


def _is_sensitive_key(key: object) -> bool:
    """True for mapping keys (str or bytes/bytearray/memoryview) whose values hold secrets."""
    if isinstance(key, str):
        low = key.lower()
    elif isinstance(key, (bytes, bytearray, memoryview)):
        try:
            low = bytes(key).decode("utf-8", errors="replace").lower()
        except ValueError:
            return True
    else:
        return False
    return any(f in low for f in _SENSITIVE_KEY_FRAGMENTS)


def _redact_extra_value(
    val: object,
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
    _budget: list[int] | None = None,
) -> object:
    """Recursively redact structured log extras, failing closed on anything unbounded.

    Enforces a mutable DAG node visit budget (``_MAX_EXTRA_NODES``), cycle detection, and
    max depth 16; ``Mapping`` (including httpx/starlette ``Headers`` and byte-keyed ASGI
    dicts), sets, memoryviews, and custom objects always emit sanitized values rather than
    passing raw object references through verbatim.
    """
    budget = [_MAX_EXTRA_NODES] if _budget is None else _budget
    budget[0] -= 1
    if budget[0] < 0:
        return _EXTRA_MAX_NODES_MARKER
    if _depth > _MAX_EXTRA_DEPTH:
        return _EXTRA_MAX_DEPTH_MARKER
    if isinstance(val, str):
        return redact_unclosed_secrets(val)
    if isinstance(val, _EXTRA_PRIMITIVES):
        return val
    if isinstance(val, (bytes, bytearray, memoryview)):
        try:
            raw_bytes = bytes(val)
        except ValueError:
            return _EXTRA_UNPRINTABLE_MARKER
        decoded = raw_bytes.decode("utf-8", errors="replace")
        scrubbed = redact_unclosed_secrets(decoded)
        return scrubbed.encode("utf-8") if scrubbed != decoded else raw_bytes
    if isinstance(val, (Mapping, list, tuple, set, frozenset)):
        seen = set() if _seen is None else _seen
        obj_id = id(val)
        if obj_id in seen:
            return _EXTRA_CIRCULAR_MARKER
        seen.add(obj_id)
        try:

            def rec(item: object) -> object:
                return _redact_extra_value(item, _depth=_depth + 1, _seen=seen, _budget=budget)

            if isinstance(val, Mapping):
                out_map: dict[object, object] = {}
                for k, v in list(val.items()):
                    if budget[0] <= 0:
                        out_map[_EXTRA_MAX_NODES_MARKER] = _EXTRA_MAX_NODES_MARKER
                        break
                    rk = rec(k)
                    try:
                        hash(rk)
                    except TypeError:
                        rk = str(rk)
                    rv = _EXTRA_SENSITIVE_MARKER if _is_sensitive_key(k) else rec(v)
                    out_map[rk] = rv
                return out_map
            if isinstance(val, (list, tuple)):
                out_seq: list[object] = []
                for item in val:
                    if budget[0] <= 0:
                        out_seq.append(_EXTRA_MAX_NODES_MARKER)
                        break
                    out_seq.append(rec(item))
                return tuple(out_seq) if isinstance(val, tuple) else out_seq
            redacted_items: list[object] = []
            for item in list(val):
                if budget[0] <= 0:
                    redacted_items.append(_EXTRA_MAX_NODES_MARKER)
                    break
                red = rec(item)
                try:
                    hash(red)
                except TypeError:
                    red = str(red)
                redacted_items.append(red)
            return frozenset(redacted_items) if isinstance(val, frozenset) else set(redacted_items)
        finally:
            seen.discard(obj_id)
    try:
        rendered_str = str(val)
    except Exception:
        return _EXTRA_UNPRINTABLE_MARKER
    scrubbed_str = redact_unclosed_secrets(rendered_str)
    try:
        rendered_repr = repr(val)
    except Exception:
        rendered_repr = None
    if rendered_repr is not None and rendered_repr != rendered_str:
        scrubbed_repr = redact_unclosed_secrets(rendered_repr)
        if scrubbed_str == rendered_str and scrubbed_repr != rendered_repr:
            return scrubbed_repr
    return scrubbed_str


class RedactingLogFilter(logging.Filter):
    """Scrub all formatted log messages, extras, and tracebacks before emission.

    Flattens ``record.msg`` and clears ``record.args = ()`` so downstream formatters
    (including ``pytest`` ``caplog``) never re-evaluate ``%`` placeholders on redacted
    user strings or leak credentials inside ``exc_info`` tracebacks or ``extra`` fields.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_unclosed_secrets(rendered)
        record.args = ()
        if record.exc_info:
            try:
                formatted_exc = logging.Formatter().formatException(record.exc_info)
            except Exception:
                formatted_exc = str(record.exc_info)
            record.exc_text = redact_unclosed_secrets(formatted_exc)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact_unclosed_secrets(record.exc_text)
        if record.stack_info:
            record.stack_info = redact_unclosed_secrets(record.stack_info)
        for key, val in list(record.__dict__.items()):
            if key not in _STANDARD_RECORD_ATTRS:
                record.__dict__[key] = _redact_extra_value(val)
        return True


_REDACTING_FILTER = RedactingLogFilter()


def _attach_filter_to_handler(handler: logging.Handler) -> None:
    if _REDACTING_FILTER not in handler.filters:
        handler.addFilter(_REDACTING_FILTER)


def _resolve_log_level(level: str | int | None) -> int:
    raw_level = level if level is not None else os.environ.get("MCP_AGY_LOG_LEVEL", "INFO")
    if isinstance(raw_level, bool):
        return logging.INFO
    if isinstance(raw_level, int):
        return raw_level
    return _ALLOWED_LOG_LEVELS.get(raw_level.strip().upper(), logging.INFO)


def get_logger(name: str) -> logging.Logger:
    """Return a module logger guaranteed to carry :class:`RedactingLogFilter`."""
    lgr = logging.getLogger(name)
    if _REDACTING_FILTER not in lgr.filters:
        lgr.addFilter(_REDACTING_FILTER)
    return lgr


def _ensure_filtered_stream_logger(
    logger_name: str,
    resolved_level: int,
    *,
    has_root_stream: bool,
) -> None:
    target = logging.getLogger(logger_name)
    if _REDACTING_FILTER not in target.filters:
        target.addFilter(_REDACTING_FILTER)
    if target.level == logging.NOTSET:
        target.setLevel(resolved_level)
    target.propagate = not has_root_stream
    has_stream = any(
        isinstance(h, logging.StreamHandler) and getattr(h, "_mcp_agy_link_handler", False)
        for h in target.handlers
    )
    if not has_stream:
        handler = logging.StreamHandler(sys.stderr)
        handler._mcp_agy_link_handler = True  # type: ignore[attr-defined]
        handler.setLevel(resolved_level)
        handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT))
        _attach_filter_to_handler(handler)
        target.addHandler(handler)
    else:
        for h in target.handlers:
            _attach_filter_to_handler(h)


def build_uvicorn_log_config(level: str | int | None = None) -> dict[str, Any]:
    """Return a ``dictConfig`` mapping for ``uvicorn.run`` with mandatory redaction."""
    resolved_name = logging.getLevelName(_resolve_log_level(level))
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "filters": {
            "redacting": {
                "()": "mcp_agy_link.logging_utils.RedactingLogFilter",
            }
        },
        "formatters": {
            "default": {
                "format": _DEFAULT_FORMAT,
            },
            "access": {
                "format": "%(asctime)s %(levelname)s [%(name)s] %(message)s",
            },
        },
        "handlers": {
            "default": {
                "formatter": "default",
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stderr",
                "filters": ["redacting"],
            },
            "access": {
                "formatter": "access",
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stderr",
                "filters": ["redacting"],
            },
        },
        "loggers": {
            "uvicorn": {
                "handlers": ["default"],
                "level": resolved_name,
                "propagate": False,
            },
            "uvicorn.error": {
                "level": resolved_name,
                "handlers": ["default"],
                "propagate": False,
            },
            "uvicorn.access": {
                "handlers": ["access"],
                "level": resolved_name,
                "propagate": False,
            },
        },
    }


def configure_logging(level: str | int | None = None) -> None:
    """Configure stderr logging for ``mcp_agy_link``, ``mcp.server``, and framework loggers."""
    resolved_level = _resolve_log_level(level)

    root_logger = logging.getLogger()
    has_root_stream = any(isinstance(h, logging.StreamHandler) for h in root_logger.handlers)
    for root_h in root_logger.handlers:
        _attach_filter_to_handler(root_h)

    pkg_logger = get_logger("mcp_agy_link")
    pkg_logger.setLevel(resolved_level)
    pkg_logger.propagate = not has_root_stream

    has_stream = any(
        isinstance(h, logging.StreamHandler) and getattr(h, "_mcp_agy_link_handler", False)
        for h in pkg_logger.handlers
    )
    if not has_stream:
        handler = logging.StreamHandler(sys.stderr)
        handler._mcp_agy_link_handler = True  # type: ignore[attr-defined]
        handler.setLevel(resolved_level)
        handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT))
        _attach_filter_to_handler(handler)
        pkg_logger.addHandler(handler)
    else:
        for h in pkg_logger.handlers:
            _attach_filter_to_handler(h)

    for fw_name in (
        "mcp.server",
        "uvicorn",
        "uvicorn.error",
        "uvicorn.access",
        "httpx",
        "httpcore",
        "starlette",
    ):
        _ensure_filtered_stream_logger(fw_name, resolved_level, has_root_stream=has_root_stream)
