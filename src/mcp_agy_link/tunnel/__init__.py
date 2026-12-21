"""Persistent HTTPS ingress and tunnel readiness detection for mcp-agy-link."""

from __future__ import annotations

from mcp_agy_link.tunnel.detect import IngressKind, IngressReport, detect_ingress

__all__ = ["IngressKind", "IngressReport", "detect_ingress"]
