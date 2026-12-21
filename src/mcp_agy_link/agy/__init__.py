"""Local Antigravity runtime integration: sandboxing, locking, catalog, search, and quota."""

from __future__ import annotations

from mcp_agy_link.agy.brain import BrainSearchHit, sanitize_fts5_query, search_brain
from mcp_agy_link.agy.catalog import (
    AmbiguousConversationError,
    AmbiguousProjectError,
    CatalogError,
    ConversationNotFoundError,
    ConversationSummary,
    ExistingConversationTarget,
    NewConversationTarget,
    ProjectConversationMismatchError,
    ProjectEntry,
    UnknownProjectError,
    discover_projects,
    list_conversations,
    open_readonly_summary_db,
    resolve_conversation,
    resolve_workspace,
)
from mcp_agy_link.agy.doctor import DoctorReport, run_doctor
from mcp_agy_link.agy.locks import (
    ConversationBusyError,
    PresenceLock,
    UidSplitBrainError,
    verify_uid_and_db_inode,
)
from mcp_agy_link.agy.overlay import (
    OverlayContext,
    build_sanitized_child_env,
    stage_overlay,
)
from mcp_agy_link.agy.proc_safety import (
    UnsafeProcessHandleError,
    safe_terminate_async,
    safe_terminate_sync,
    validate_live_child_pid,
)
from mcp_agy_link.agy.quota import (
    QuotaBucket,
    QuotaGroup,
    QuotaStatus,
    clear_quota_cache,
    get_quota_status,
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
    "AmbiguousConversationError",
    "AmbiguousProjectError",
    "BrainSearchHit",
    "CatalogError",
    "ConversationBusyError",
    "ConversationNotFoundError",
    "ConversationSummary",
    "DoctorReport",
    "ExistingConversationTarget",
    "NewConversationTarget",
    "OverlayContext",
    "PresenceLock",
    "ProjectConversationMismatchError",
    "ProjectEntry",
    "QuotaBucket",
    "QuotaGroup",
    "QuotaStatus",
    "SandboxError",
    "SandboxSpec",
    "UidSplitBrainError",
    "UnknownProjectError",
    "UnsafeProcessHandleError",
    "apply_landlock_in_child",
    "build_default_sandbox_spec",
    "build_sanitized_child_env",
    "build_seatbelt_profile",
    "clear_quota_cache",
    "discover_projects",
    "get_quota_status",
    "list_conversations",
    "open_readonly_summary_db",
    "probe_bwrap",
    "probe_landlock",
    "resolve_conversation",
    "resolve_workspace",
    "run_doctor",
    "safe_terminate_async",
    "safe_terminate_sync",
    "sanitize_fts5_query",
    "search_brain",
    "stage_overlay",
    "validate_live_child_pid",
    "verify_uid_and_db_inode",
]
