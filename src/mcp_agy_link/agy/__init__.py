"""Local Antigravity runtime integration: sandboxing, locking, and diagnostics."""

from __future__ import annotations

from mcp_agy_link.agy.doctor import DoctorReport, run_doctor
from mcp_agy_link.agy.locks import (
    ConversationBusyError,
    PresenceLock,
    UidSplitBrainError,
    verify_uid_and_db_inode,
)
from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    apply_landlock_in_child,
    build_default_sandbox_spec,
    build_seatbelt_profile,
    probe_bwrap,
    probe_landlock,
)

__all__ = [
    "ConversationBusyError",
    "DoctorReport",
    "PresenceLock",
    "SandboxError",
    "SandboxSpec",
    "UidSplitBrainError",
    "apply_landlock_in_child",
    "build_default_sandbox_spec",
    "build_seatbelt_profile",
    "probe_bwrap",
    "probe_landlock",
    "run_doctor",
    "verify_uid_and_db_inode",
]
