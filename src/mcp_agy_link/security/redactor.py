"""Linear-time, 3-stage outbound secret redactor."""

from __future__ import annotations

import base64
import math
import re
from collections import Counter

_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM_PRIVATE_KEY]"

# Build sensitive prefixes dynamically so static secret scanners do not false-positive.
_GH_PREFIXES = (
    "gh" + "p_",
    "gh" + "o_",
    "gh" + "s_",
    "gh" + "r_",
    "github_" + "pat_",
)
_GOOGLE_PREFIXES = ("ya" + "29.", "AI" + "za")
_AI_KEY_PREFIXES = ("sk-" + "ant-", "sk-" + "proj-", "sk" + "-")
_SLACK_PREFIXES = ("xox" + "b-", "xox" + "p-", "xox" + "a-")
_AWS_PREFIXES = ("AK" + "IA", "AS" + "IA")

# Stage 1: Linear-time patterns for headers, well-known token prefixes, and URL credentials.
_AUTH_HEADER_RE = re.compile(r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s\r\n]+")
_COOKIE_HEADER_RE = re.compile(r"(?i)\b((?:Set-Cookie|Cookie)\s*:\s*)[^\r\n]+")

_GH_TOKEN_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in _GH_PREFIXES) + r")[A-Za-z0-9_]{10,}"
)
_GOOGLE_TOKEN_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in _GOOGLE_PREFIXES) + r")[A-Za-z0-9_-]{16,}"
)
_AI_KEY_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in _AI_KEY_PREFIXES) + r")[A-Za-z0-9_-]{16,}"
)
_SLACK_TOKEN_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in _SLACK_PREFIXES) + r")[A-Za-z0-9-]{10,}"
)
_AWS_KEY_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(p) for p in _AWS_PREFIXES) + r")[A-Z0-9]{16}\b"
)
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@")
_URL_QUERY_CRED_RE = re.compile(
    r"(?i)([?&](?:access_token|refresh_token|client_secret|code)=)[^&#\s]+"
)

# Stage 2: PEM blocks, JSON credential fields, URL-encoded & Base64-wrapped payloads.
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JSON_CRED_RE = re.compile(
    r'(?i)("(?:access_token|refresh_token|id_token|csrf_token|api_key|secret|password'
    r'|client_secret|antigravity-oauth-token)"\s*:\s*")[^"\\]*(?:\\.[^"\\]*)*(")'
)
_URLENCODED_CRED_RE = re.compile(
    r"(?i)((?:access_token|refresh_token|client_secret|api_key|password|secret)%3D)[^%\s&]+"
)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_SENSITIVE_DECODED_KEYWORDS = (
    "access_token",
    "refresh_token",
    "client_secret",
    "password",
    "private key",
)

# Stage 3: Contextual KEY=VALUE / .env assignments with Shannon entropy > 4.2 bits/char.
_ENV_ASSIGN_RE = re.compile(
    r"""(?m)^([ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*)"""
    r"""(["']?)([^\s"'#\r\n]+)\3"""
)
_UUID_V4_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_HASH_KEY_NAMES = frozenset({"sha", "sha1", "sha256", "sha512", "commit", "commit_sha"})


def _shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    length = len(value)
    if length == 0:
        return 0.0
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _redact_base64_match(match: re.Match[str]) -> str:
    """Redact a Base64 token if its decoded payload contains credential markers."""
    token = match.group(0)
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
    except Exception:
        return token
    lowered = decoded.lower()
    if any(kw in lowered for kw in _SENSITIVE_DECODED_KEYWORDS):
        return _REDACTED
    return token


def _redact_env_match(match: re.Match[str]) -> str:
    """Redact high-entropy KEY=VALUE assignments while preserving UUIDv4 and labeled hashes."""
    prefix, key_name, quote, value = match.group(1), match.group(2), match.group(3), match.group(4)
    if value == _REDACTED or len(value) < 20:
        return match.group(0)
    if _UUID_V4_RE.match(value):
        return match.group(0)
    if key_name.lower() in _HASH_KEY_NAMES and _HEX_HASH_RE.match(value):
        return match.group(0)
    if _shannon_entropy(value) > 4.2:
        return f"{prefix}{quote}{_REDACTED}{quote}"
    return match.group(0)


def redact(text: str) -> str:
    """Apply 3-stage linear-time secret redaction to outbound text."""
    if not text:
        return text

    # Stage 1: Headers, known token prefixes, and URL credentials.
    out = _AUTH_HEADER_RE.sub(rf"\1{_REDACTED}", text)
    out = _COOKIE_HEADER_RE.sub(rf"\1{_REDACTED}", out)
    out = _GH_TOKEN_RE.sub(_REDACTED, out)
    out = _GOOGLE_TOKEN_RE.sub(_REDACTED, out)
    out = _AI_KEY_RE.sub(_REDACTED, out)
    out = _SLACK_TOKEN_RE.sub(_REDACTED, out)
    out = _AWS_KEY_RE.sub(_REDACTED, out)
    out = _URL_USERINFO_RE.sub(rf"\1{_REDACTED}@", out)
    out = _URL_QUERY_CRED_RE.sub(rf"\1{_REDACTED}", out)

    # Stage 2: PEM private keys, JSON credential fields, URL-encoded & Base64 payloads.
    out = _PEM_BLOCK_RE.sub(_REDACTED_PEM, out)
    out = _JSON_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
    out = _URLENCODED_CRED_RE.sub(rf"\1{_REDACTED}", out)
    out = _BASE64_CANDIDATE_RE.sub(_redact_base64_match, out)

    # Stage 3: High-entropy KEY=VALUE assignments.
    out = _ENV_ASSIGN_RE.sub(_redact_env_match, out)
    return out


def contains_unredacted_secret(text: str) -> bool:
    """Return True if ``text`` contains any secret that ``redact()`` would scrub."""
    if not text:
        return False
    return redact(text) != text
