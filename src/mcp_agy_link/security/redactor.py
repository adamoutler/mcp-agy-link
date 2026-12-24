"""Linear-time, 3-stage outbound secret redactor."""

from __future__ import annotations

import binascii
import math
import re
from collections import Counter

_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM_PRIVATE_KEY]"

# Build sensitive prefixes dynamically so static secret scanners do not false-positive.
_GH_PREFIXES = (
    "gh" + "p_",
    "gh" + "o_",
    "gh" + "u_",
    "gh" + "s_",
    "gh" + "r_",
    "github_" + "pat_",
)
_GOOGLE_PREFIXES = ("ya" + "29.", "AI" + "za", "GOC" + "SPX-", "1/" + "/")
_AI_KEY_PREFIXES = ("sk-" + "ant-", "sk-" + "proj-", "sk" + "-")
_SLACK_PREFIXES = ("xox" + "b-", "xox" + "p-", "xox" + "a-")
_AWS_PREFIXES = ("AK" + "IA", "AS" + "IA")
_ALL_KNOWN_PREFIXES = (*_GH_PREFIXES, *_GOOGLE_PREFIXES, *_AI_KEY_PREFIXES, *_SLACK_PREFIXES)

# Stage 1: Linear-time patterns for headers (plain, JSON/JSONL, single-quoted, and escaped JSON).
_AUTH_HEADER_RE = re.compile(
    r"""(?i)((?:\\"|["'])?(?:(?<=\\[nrt])|\b)Authorization\b(?:\\"|["'])?\s*:\s*"""
    r"""(?:\\"|["'])?(?:Bearer|Basic|Token)\s+)[^\s"'\r\n\\]+"""
)
_CSRF_HEADER_RE = re.compile(
    r"""(?i)((?:\\"|["'])?(?:(?<=\\[nrt])|\b)x-(?:antigravity-|codeium-)?csrf-token\b"""
    r"""(?:\\"|["'])?\s*:\s*(?:\\"|["'])?)(?!\[REDACTED\])[^\s"'\r\n\\]+"""
)
_QUOTED_COOKIE_RE = re.compile(
    r"""(?i)((?:\\"|["'])(?:Set-Cookie|Cookie)(?:\\"|["'])\s*:\s*(?:\\"|["']))"""
    r"""(?!\[REDACTED\](?:\\"|["']))(?:(?!\\[nrt"'])[^"'\r\n\\])+"""
)
_COOKIE_HEADER_RE = re.compile(
    r"""(?i)((?:(?<=\\[nrt])|\b)(?:Set-Cookie|Cookie)\s*:\s*)(?!\s|["'\\]|\[REDACTED\](?:[\r\n]|$))"""
    r"""(?:(?!\\[nrt"'])[^"'\r\n])+"""
)

_KNOWN_TOKEN_RE = re.compile(
    r"(?:"
    + "|".join(re.escape(p) for p in (*_GH_PREFIXES, *_SLACK_PREFIXES))
    + r")[A-Za-z0-9_-]{10,}"
    + r"|(?:"
    + "|".join(re.escape(p) for p in _GOOGLE_PREFIXES)
    + r")[A-Za-z0-9_.-]{16,}"
    + r"|(?:"
    + "|".join(re.escape(p) for p in _AI_KEY_PREFIXES)
    + r")[A-Za-z0-9_-]{16,}"
)
_AWS_KEY_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(p) for p in _AWS_PREFIXES) + r")[A-Z0-9]{16}\b"
)
_URL_USERINFO_RE = re.compile(
    r"((?:https?|postgres(?:ql)?|redis|git|ssh|ftp)://)[^/\s:@]+:[^/\s@]+@"
)
_URL_QUERY_CRED_RE = re.compile(
    r"""(?i)([?&#](?:access_token|refresh_token|client_secret|code|id_token|csrf[-_]?token)=)"""
    r"""(?!\[REDACTED\])[^&#\s"'\r\n\\)>\]]+"""
)

# Stage 2: PEM blocks, JSON/dict credential fields, URL-encoded & Base64-wrapped payloads.
_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_SUFFIX = "PRIVATE KEY-----"
_JSON_CRED_RE = re.compile(
    r'(?i)("(?:access_token|refresh_token|id_token|csrf[-_]?token|x-(?:antigravity-|codeium-)?csrf-token'
    r'|api_key|secret|password|client_secret|antigravity-oauth-token)"\s*:\s*")'
    r'(?!\[REDACTED\]")(?:\\[^\r\n]|[^"\\\r\n])*(")'
)
_SINGLE_QUOTED_CRED_RE = re.compile(
    r"(?i)('(?:access_token|refresh_token|id_token|csrf[-_]?token|x-(?:antigravity-|codeium-)?csrf-token"
    r"|api_key|secret|password|client_secret|antigravity-oauth-token)'\s*:\s*')"
    r"(?!\[REDACTED\]')(?:\\[^\r\n]|[^'\\\r\n])*(')"
)
_ESCAPED_JSON_CRED_RE = re.compile(
    r'(?i)(\\"(?:access_token|refresh_token|id_token|csrf[-_]?token|x-(?:antigravity-|codeium-)?csrf-token'
    r'|api_key|secret|password|client_secret|antigravity-oauth-token)\\"\s*:\s*\\")'
    r'(?!\[REDACTED\]\\")(?:(?!\\")[^\r\n])*(\\")'
)
_URLENCODED_CRED_RE = re.compile(
    r"""(?i)((?:access_token|refresh_token|id_token|csrf[-_]?token|client_secret|api_key"""
    r"""|password|secret|antigravity-oauth-token)%3D)(?!\[REDACTED\]|%5BREDACTED%5D)[^\s&#"'\r\n\\)>\]]+"""
)
_URLENCODED_JSON_CRED_RE = re.compile(
    r"(?i)(%22(?:access_token|refresh_token|id_token|csrf[-_]?token|api_key|secret|password"
    r"|client_secret|antigravity-oauth-token)%22(?:%20|%09|%0[aAdD]|\+|\s)*%3A"
    r"(?:%20|%09|%0[aAdD]|\+|\s)*%22)(?:(?!%22)[^\s&#])*(%22)"
)
# Separate standard (+/) and URL-safe (_-) Base64 alphabets and reject leading '/' (0xFC..0xFF
# non-UTF8 byte) so Unix filesystem paths (/home/...) never trigger per-token Base64 callbacks.
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])"
    r"(?:[A-Za-z0-9+][A-Za-z0-9+/]{23,}|[A-Za-z0-9_][A-Za-z0-9_-]{23,})={0,2}"
    r"(?![A-Za-z0-9+/_=-])"
)
_SENSITIVE_DECODED_KEYWORDS = (
    "access_token",
    "refresh_token",
    "id_token",
    "csrf_token",
    "csrftoken",
    "csrf-token",
    "client_secret",
    "api_key",
    "secret",
    "password",
    "private key",
    "authorization",
    "bearer",
    "cookie",
    "antigravity-oauth-token",
)
_DECODED_CRED_RE = re.compile(
    r"(?i:"
    + "|".join(re.escape(kw) for kw in _SENSITIVE_DECODED_KEYWORDS)
    + r")|"
    + _KNOWN_TOKEN_RE.pattern
    + r"|"
    + _AWS_KEY_RE.pattern
)
_LOWER_IDENT_RE = re.compile(r"^[a-z][a-z_-]+$")

# Stage 3: Contextual KEY=VALUE / .env assignments with length >= 20 and entropy > 4.2 bits/char.
# Character-disjoint escape (\\[^\r\n]) vs literal ((?!\3)[^\\\r\n]) guarantees O(N) runtime,
# and JSON/JSONL boundaries ((?<=[ \t;"'])|(?<=\\[nrt])) scrub secrets inside transcript.jsonl.
_ENV_ASSIGN_RE = re.compile(
    r"""(?m)(?:^|(?<=[ \t;"'])|(?<=\\[nrt]))"""
    r"""((?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*)"""
    r"""(?:(["'])((?:\\[^\r\n]|(?!\3)[^\\\r\n]){20,})\3"""
    r"""|(\\")((?:(?!\\")[^\r\n]){20,})\\\""""
    r"""|()([^\s"'#\r\n\\]{20,}))"""
)
_UUID_V4_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{40,64}|[0-9a-fA-F]{128})$")
_HASH_KEY_TOKENS = frozenset({"sha", "sha1", "sha256", "sha512", "commit", "ref", "etag"})
_SECRET_KEY_TOKENS = frozenset(
    {"secret", "key", "token", "password", "passwd", "pwd", "auth", "cred", "credential"}
)


def _is_hash_key_name(key_name: str) -> bool:
    parts = [p for p in key_name.lower().split("_") if p]
    if any(p in _SECRET_KEY_TOKENS for p in parts):
        return False
    return any(p in _HASH_KEY_TOKENS for p in parts)


def _shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    length = len(value)
    if length == 0:
        return 0.0
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _redact_pem_blocks(text: str) -> str:
    """Single-pass linear-time scanner for complete and truncated PEM private key blocks."""
    if _PEM_BEGIN_PREFIX not in text:
        return text

    parts: list[str] = []
    pos = 0
    length = len(text)

    while pos < length:
        start = text.find(_PEM_BEGIN_PREFIX, pos)
        if start == -1:
            parts.append(text[pos:])
            break

        header_end = text.find("-----", start + len(_PEM_BEGIN_PREFIX))
        if header_end == -1:
            parts.append(text[pos:])
            break

        header_close = header_end + 5
        header = text[start:header_close]
        if "\n" in header or "\r" in header or not header.endswith(_PEM_SUFFIX):
            parts.append(text[pos : start + len(_PEM_BEGIN_PREFIX)])
            pos = start + len(_PEM_BEGIN_PREFIX)
            continue

        parts.append(text[pos:start])
        end_pos = text.find(_PEM_END_PREFIX, header_close)
        while end_pos != -1:
            end_marker_end = text.find("-----", end_pos + len(_PEM_END_PREFIX))
            if end_marker_end == -1:
                end_pos = -1
                break
            footer = text[end_pos : end_marker_end + 5]
            if "\n" not in footer and "\r" not in footer and footer.endswith(_PEM_SUFFIX):
                parts.append(_REDACTED_PEM)
                pos = end_marker_end + 5
                break
            end_pos = text.find(_PEM_END_PREFIX, end_pos + len(_PEM_END_PREFIX))
        else:
            end_pos = -1

        if end_pos == -1:
            parts.append(_REDACTED_PEM)
            break

    return "".join(parts)


def _redact_base64_match(match: re.Match[str]) -> str:
    """Redact a standard or URL-safe Base64 token if decoded payload holds credential markers."""
    token = match.group(0)
    tok_len = len(token)
    if (tok_len == 36 and token[8] == "-" and _UUID_V4_RE.match(token)) or (
        40 <= tok_len <= 128 and _HEX_HASH_RE.match(token)
    ):
        return token
    if ("_" in token or "-" in token) and _LOWER_IDENT_RE.match(token):
        return token
    stripped_len = len(token.rstrip("="))
    if stripped_len % 4 == 1:
        return token
    normalized = token.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        raw_bytes = binascii.a2b_base64(padded, strict_mode=True)
    except (binascii.Error, ValueError):
        return token
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    if decoded and _DECODED_CRED_RE.search(decoded):
        return _REDACTED
    return token


def _redact_env_match(match: re.Match[str]) -> str:
    """Redact high-entropy KEY=VALUE assignments while preserving UUIDv4 and labeled hashes."""
    prefix, key_name = match.group(1), match.group(2)
    if match.group(3) is not None:
        quote, value = match.group(3), match.group(4)
    elif match.group(5) is not None:
        quote, value = match.group(5), match.group(6)
    else:
        quote, value = match.group(7), match.group(8)
    if value == _REDACTED:
        return match.group(0)
    if "csrf" in key_name.lower():
        return f"{prefix}{quote}{_REDACTED}{quote}"
    if _UUID_V4_RE.match(value):
        return match.group(0)
    if _is_hash_key_name(key_name) and _HEX_HASH_RE.match(value):
        return match.group(0)
    if _shannon_entropy(value) > 4.2:
        return f"{prefix}{quote}{_REDACTED}{quote}"
    return match.group(0)


def redact(text: str) -> str:
    """Apply 3-stage linear-time secret redaction to outbound text."""
    if not text:
        return text

    out = text
    # Stage 1: Headers, known token prefixes, and URL credentials.
    if ":" in out:
        low_headers = out.lower()
        if "authorization" in low_headers:
            out = _AUTH_HEADER_RE.sub(rf"\1{_REDACTED}", out)
        if "csrf-token" in low_headers:
            out = _CSRF_HEADER_RE.sub(rf"\1{_REDACTED}", out)
        if "cookie" in low_headers:
            if '"' in out or "'" in out:
                out = _QUOTED_COOKIE_RE.sub(rf"\1{_REDACTED}", out)
            out = _COOKIE_HEADER_RE.sub(rf"\1{_REDACTED}", out)
    if any(p in out for p in _ALL_KNOWN_PREFIXES):
        out = _KNOWN_TOKEN_RE.sub(_REDACTED, out)
    if any(p in out for p in _AWS_PREFIXES):
        out = _AWS_KEY_RE.sub(_REDACTED, out)
    if "://" in out and "@" in out:
        out = _URL_USERINFO_RE.sub(rf"\1{_REDACTED}@", out)
    if "=" in out and ("?" in out or "&" in out or "#" in out):
        out = _URL_QUERY_CRED_RE.sub(rf"\1{_REDACTED}", out)

    # Stage 2: PEM private keys, JSON/dict credential fields, URL-encoded & Base64 payloads.
    out = _redact_pem_blocks(out)
    if ":" in out and ('"' in out or "'" in out):
        if '"' in out:
            out = _JSON_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
            if '\\"' in out:
                out = _ESCAPED_JSON_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
        if "'" in out:
            out = _SINGLE_QUOTED_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
    if "%3" in out or "%2" in out:
        out = _URLENCODED_CRED_RE.sub(rf"\1{_REDACTED}", out)
        if "%22" in out:
            out = _URLENCODED_JSON_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
    out = _BASE64_CANDIDATE_RE.sub(_redact_base64_match, out)

    # Stage 3: High-entropy KEY=VALUE assignments.
    if "=" in out:
        out = _ENV_ASSIGN_RE.sub(_redact_env_match, out)
    return out


def contains_unredacted_secret(text: str) -> bool:
    """Return True if ``text`` contains any secret that ``redact()`` would scrub."""
    if not text:
        return False
    return redact(text) != text
