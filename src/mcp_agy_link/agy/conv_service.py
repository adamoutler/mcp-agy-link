"""Hardened loopback client for Antigravity's local ConversationService (cli-server.json)."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

import httpx

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_CLI_SERVER_BYTES = 16_384
_MAX_CONV_RESP_BYTES = 65_536
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class ConversationServiceSecurityError(PermissionError):
    """Raised when cli-server.json exists on disk but fails UID, symlink, or mode checks."""


@dataclass(frozen=True, slots=True)
class CliServerEndpoint:
    """Validated local Connect HTTP+JSON endpoint for ConversationService."""

    port: int
    csrf_token: str

    @property
    def base_url(self) -> str:
        """Return strictly loopback base URL ignoring any host string in cli-server.json."""
        return f"http://127.0.0.1:{self.port}/product.v1.ConversationService"


def _is_printable_header_token(token: str) -> bool:
    return 16 <= len(token) <= 512 and all(0x21 <= ord(ch) <= 0x7E for ch in token)


def load_cli_server_endpoint(
    app_data_dir: Path | None = None,
    *,
    expected_uid: int | None = None,
    forbidden_ports: frozenset[int] = frozenset(),
) -> CliServerEndpoint | None:
    """Atomically read and validate ``<app_data_dir>/daemon/cli-server.json``.

    Returns ``None`` when the daemon metadata file or directory does not exist (daemon
    not running). Raises :class:`ConversationServiceSecurityError` if the directory or
    file exists with a symlink, mismatched owner UID, group/world permissions, or
    header-unsafe fields.
    """
    base = app_data_dir if app_data_dir is not None else Path.home() / ".gemini" / "antigravity-cli"
    daemon_dir = base / "daemon"
    try:
        dir_st = os.lstat(daemon_dir)
    except FileNotFoundError:
        return None

    uid = os.geteuid() if expected_uid is None else expected_uid
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise ConversationServiceSecurityError(
            "Refusing symlinked or non-directory Antigravity daemon path."
        )
    if dir_st.st_uid != uid:
        raise ConversationServiceSecurityError(
            f"Antigravity daemon directory owned by uid={dir_st.st_uid}, expected {uid}."
        )
    if (dir_st.st_mode & 0o022) != 0:
        raise ConversationServiceSecurityError(
            "Antigravity daemon directory is group- or world-writable."
        )

    meta_path = daemon_dir / "cli-server.json"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    try:
        fd = os.open(meta_path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConversationServiceSecurityError(
            f"Refusing unsafe cli-server.json open (errno={exc.errno})."
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConversationServiceSecurityError("cli-server.json is not a regular file.")
        if st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"cli-server.json owned by uid={st.st_uid}, expected {uid}."
            )
        if (st.st_mode & 0o077) != 0:
            raise ConversationServiceSecurityError(
                "cli-server.json must not grant group or world permissions."
            )
        if st.st_size <= 0 or st.st_size > _MAX_CLI_SERVER_BYTES:
            raise ConversationServiceSecurityError("cli-server.json size is out of bounds.")
        raw_bytes = os.read(fd, _MAX_CLI_SERVER_BYTES + 1)
    finally:
        os.close(fd)

    if len(raw_bytes) > _MAX_CLI_SERVER_BYTES:
        raise ConversationServiceSecurityError("cli-server.json exceeded maximum size.")

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConversationServiceSecurityError("cli-server.json contains malformed JSON.") from exc

    if not isinstance(parsed, dict):
        raise ConversationServiceSecurityError("cli-server.json root must be a JSON object.")

    port = parsed.get("port")
    csrf_token = parsed.get("csrfToken")
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not (1024 <= port <= 65535)
        or port in forbidden_ports
    ):
        raise ConversationServiceSecurityError("cli-server.json port is out of valid range.")
    if not isinstance(csrf_token, str) or not _is_printable_header_token(csrf_token):
        raise ConversationServiceSecurityError("cli-server.json csrfToken is missing or invalid.")

    return CliServerEndpoint(port=port, csrf_token=csrf_token)


def is_valid_named_project_id(project_id: str | None) -> bool:
    """Return True when *project_id* is a safe non-default Antigravity project identifier."""
    if not project_id or project_id in {"default-cli-project", "outside-of-project", ".", ".."}:
        return False
    return bool(_SAFE_PROJECT_ID_RE.fullmatch(project_id))


async def precreate_project_conversation(
    project_id: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
) -> str | None:
    """Pre-create an empty idle conversation bound to *project_id* via ConversationService.

    Returns the validated lowercase UUID string on HTTP 200, or ``None`` if the local
    ``agy remote-control`` daemon is offline/unreachable so callers can transparently
    fall back to ``agy acp`` ``session/new``. Raises :class:`ConversationServiceSecurityError`
    if ``cli-server.json`` exists on disk with tampered ownership/permissions.
    """
    if not is_valid_named_project_id(project_id):
        return None

    endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    if endpoint is None:
        return None

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.5, read=4.0, write=2.0, pool=1.5)
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            resp = await client.post(
                f"{endpoint.base_url}/CreateConversation",
                headers=headers,
                content=json.dumps({"projectId": project_id}).encode("utf-8"),
            )
    except httpx.HTTPError:
        return None

    if resp.status_code != 200 or len(resp.content) > _MAX_CONV_RESP_BYTES:
        return None

    try:
        body = resp.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    conv = body.get("conversation")
    if not isinstance(conv, dict):
        return None
    raw_id = conv.get("id")
    if not isinstance(raw_id, str) or not _UUID_RE.fullmatch(raw_id):
        return None
    return raw_id.lower()


async def delete_conversation_best_effort(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
) -> bool:
    """Best-effort async ``DeleteConversation`` cleanup for aborted pre-created stubs."""
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False
    try:
        endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    except ConversationServiceSecurityError:
        return False
    if endpoint is None:
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.5, write=1.5, pool=1.0)
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            resp = await client.post(
                f"{endpoint.base_url}/DeleteConversation",
                headers=headers,
                content=json.dumps({"conversationId": conversation_uuid}).encode("utf-8"),
            )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


def delete_conversation_sync_best_effort(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
) -> bool:
    """Best-effort synchronous ``DeleteConversation`` cleanup for ``doctor`` probe turns."""
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False
    try:
        endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    except ConversationServiceSecurityError:
        return False
    if endpoint is None:
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.0, write=1.5, pool=1.0)
    try:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            resp = client.post(
                f"{endpoint.base_url}/DeleteConversation",
                headers=headers,
                content=json.dumps({"conversationId": conversation_uuid}).encode("utf-8"),
            )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False
