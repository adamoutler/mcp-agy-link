"""Linear-time, 3-stage outbound secret redactor."""

from __future__ import annotations

import asyncio
import binascii
import functools
import math
import re
import unicodedata
from collections import Counter
from typing import Literal

_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM_PRIVATE_KEY]"
_REDACTED_ORPHAN_PEM = "[REDACTED_ORPHAN_PEM]"
_LINE_END = "\r\n"
_EXTRA_CONTROL_LINE_BREAKS = "\x0b\x0c\x1c\x1d\x1e\x85"
_EXTRA_CONTROL_LINE_BREAKS_SET = frozenset(_EXTRA_CONTROL_LINE_BREAKS)
_EXTRA_CONTROL_LINE_BREAKS_RE = re.compile(r"[\x0b\x0c\x1c\x1d\x1e\x85]")
_EXTRA_LB_TO_NL_TABLE = str.maketrans({c: "\n" for c in _EXTRA_CONTROL_LINE_BREAKS})
_ASCII_LOWER_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASYNC_REDACT_OFFLOAD_CHARS = 4096
_ALL_LINE_BREAKS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_ALL_LINE_BREAKS_SET = frozenset(_ALL_LINE_BREAKS)
_LINE_BREAK_CLASS = r"\r\n\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_LINE_BREAK_RE = re.compile(rf"[{_LINE_BREAK_CLASS}]")
_LINE_START_ANCHOR = rf"(?:^|(?<=[{_LINE_BREAK_CLASS}]))"
_LINE_END_ANCHOR = rf"(?=$|[{_LINE_BREAK_CLASS}])"


def _ascii_lower(text: str) -> str:
    """Strictly 1:1 length-preserving ASCII lowercasing (immune to Unicode expansion)."""
    return text.translate(_ASCII_LOWER_TABLE)


BlockOpenType = Literal["none", "pem", "putty"]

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
_AI_KEY_PREFIXES = (
    "sk-" + "ant-",
    "sk-" + "proj-",
    "sk_" + "live_",
    "sk_" + "test_",
    "rk_" + "live_",
    "rk_" + "test_",
    "wh" + "sec_",
    "sk" + "-",
)
_SLACK_PREFIXES = (
    "xox" + "b-",
    "xox" + "p-",
    "xox" + "a-",
    "xox" + "r-",
    "xox" + "s-",
    "xapp" + "-",
)
_OTHER_TOKEN_PREFIXES = (
    "gl" + "pat-",
    "hf" + "_",
    "npm" + "_",
    "pypi" + "-",
    "hv" + "s.",
    "hv" + "b.",
    "hv" + "r.",
)
_JWT_PREFIX = "ey" + "J"
_AWS_PREFIXES = ("AK" + "IA", "AS" + "IA")
_ALL_KNOWN_PREFIXES = (
    *_GH_PREFIXES,
    *_GOOGLE_PREFIXES,
    *_AI_KEY_PREFIXES,
    *_SLACK_PREFIXES,
    *_OTHER_TOKEN_PREFIXES,
    _JWT_PREFIX,
)

# Stage 1: Linear-time patterns for headers (plain, JSON/JSONL, single-quoted, and escaped JSON).
_AUTH_HEADER_RE = re.compile(
    r"""(?i)((?:\\"|["'])?(?:(?<=\\[nrt])|\b)Authorization\b(?:\\"|["'])?\s*:\s*"""
    r"""(?:\\"|["'])?(?:(?:Bearer|Basic|Token|DPoP|Bot|ApiKey)\s+(?:\\"|["'])?"""
    r"""|(?:Digest|AWS4-HMAC-SHA256)\s+))"""
    r"""(?!\[REDACTED\](?:$|[\s"'\r\n\\,;]))[^\s"'\r\n\\]+"""
)
_AUTH_QUOTED_RE = re.compile(
    r"""(?i)((?:\\"|["'])?(?:(?<=\\[nrt])|\b)Authorization\b(?:\\"|["'])?\s*:\s*"""
    r"""(\\"|["'])(?:Bearer|Basic|Token|DPoP|Bot|ApiKey|Digest|AWS4-HMAC-SHA256)\s+)"""
)
_AUTH_MULTIWORD_RE = re.compile(
    r"""(?i)((?:\\"|["'])?(?:(?<=\\[nrt])|\b)Authorization\b(?:\\"|["'])?\s*:\s*"""
    r"""(?:\\"|["'])?(?:Digest|AWS4-HMAC-SHA256)\s+)"""
    rf"""(?!\[REDACTED\](?:$|[{_LINE_BREAK_CLASS}"\\]))(?:(?!\\[nrt])[^{_LINE_BREAK_CLASS}])+"""
)
_CSRF_HEADER_RE = re.compile(
    r"""(?i)((?:\\"|["'])?(?:(?<=\\[nrt])|\b)x-(?:antigravity-|codeium-)?csrf-token\b"""
    r"""(?:\\"|["'])?\s*:\s*(?:\\"|["'])?)"""
    r"""(?!\[REDACTED\](?:$|[\s"'\r\n\\,;]))[^\s"'\r\n\\]+"""
)
_QUOTED_COOKIE_RE = re.compile(
    r"""(?i)((?:\\"|["'])(?:Set-Cookie|Cookie)(?:\\"|["'])\s*:\s*(\\"|["']))"""
)
_COOKIE_HEADER_RE = re.compile(
    r"""(?i)((?:(?<=\\[nrt])|\b)(?:Set-Cookie|Cookie)\s*:\s*)"""
    rf"""(?!\s|\[REDACTED\](?:[{_LINE_BREAK_CLASS}]|$))"""
    rf"""(?:(?!\\[nrt])[^{_LINE_BREAK_CLASS}])+"""
)

_KNOWN_TOKEN_RE = re.compile(
    r"(?:"
    + "|".join(re.escape(p) for p in (*_GH_PREFIXES, *_SLACK_PREFIXES, *_OTHER_TOKEN_PREFIXES))
    + r")[A-Za-z0-9_-]{10,}"
    + r"|(?:"
    + "|".join(re.escape(p) for p in _GOOGLE_PREFIXES)
    + r")[A-Za-z0-9_.-]{16,}"
    + r"|(?<![A-Za-z0-9])(?:"
    + "|".join(re.escape(p) for p in _AI_KEY_PREFIXES)
    + r")[A-Za-z0-9_-]{16,}"
    + r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*)?"
)
_AWS_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(re.escape(p) for p in _AWS_PREFIXES)
    + r")[A-Z0-9]{16}(?![A-Za-z0-9])"
)
_URL_USERINFO_RE = re.compile(
    r"(?i)((?:https?|postgres(?:ql)?|mongodb(?:\+srv)?|mysql|amqps?|rediss?|git|ssh|ftps?|sftp|wss?)://)"
    r"[^/\s:@]*(?::[^/\s]+)?@"
)
_URL_QUERY_CRED_RE = re.compile(
    r"""(?i)([?&#]["']?(?:access_token|accessToken|refresh_token|refreshToken"""
    r"""|client_secret|clientSecret|code|id_token|idToken|csrf[-_]?token|csrfToken"""
    r"""|session[-_]?token|sessionToken|auth[-_]?token|authToken|bearer[-_]?token|bearerToken"""
    r"""|api[-_]?key|apiKey|token|password|secret|x-amz-signature|x-amz-credential"""
    r"""|x-amz-security-token|x-amz-token)["']?=["']?)"""
    r"""(?!\[REDACTED\](?:$|[&#\s"'\r\n\\)>\]]))[^&#\s"'\r\n\\)>\]]+"""
)

# Stage 2: PEM blocks, JSON/dict credential fields, URL-encoded & Base64-wrapped payloads.
_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_SUFFIXES = ("PRIVATE KEY-----", "PRIVATE KEY BLOCK-----", "SECRET KEY BLOCK-----")
_PUTTY_PREFIX = "PuTTY-User-Key-File-"
_CRED_KEY_NAMES = (
    r"(?:access_token|accessToken|access-token"
    r"|refresh_token|refreshToken|refresh-token"
    r"|id_token|idToken|id-token"
    r"|csrf[-_]?token|csrfToken|x-(?:antigravity-|codeium-)?csrf-token"
    r"|api_key|apiKey|api-key|apikey|x-api-key"
    r"|aws_secret_access_key|code_verifier|codeVerifier"
    r"|client_secret|clientSecret|client-secret"
    r"|private_key|privateKey|private-key"
    r"|session_token|sessionToken|auth_token|authToken|bearer_token|bearerToken"
    r"|signing_key|signingKey|webhook_secret|webhookSecret|hmac_key|hmacKey"
    r"|secret_key|secretKey|secret-key"
    r"|secret|password|passwd|pwd|passphrase|token|signature|antigravity-oauth-token)"
)
_YAML_CRED_RE = re.compile(
    rf"(?i){_LINE_START_ANCHOR}([ \t-]*(?:['\"])?{_CRED_KEY_NAMES}(?:['\"])?[ \t]*:[ \t]*)"
    rf"(?!\[REDACTED\](?:[ \t]*(?:#[^{_LINE_BREAK_CLASS}]*)?{_LINE_END_ANCHOR})"
    rf"|['\"\s{{\[{_LINE_BREAK_CLASS}|>]"
    rf"|(?:true|false|null|~)(?:[ \t]*(?:#[^{_LINE_BREAK_CLASS}]*)?{_LINE_END_ANCHOR}))"
    rf"([^{_LINE_BREAK_CLASS}]+)"
)
_YAML_QUOTED_CRED_RE = re.compile(
    rf"(?i){_LINE_START_ANCHOR}([ \t-]*(?:['\"])?{_CRED_KEY_NAMES}(?:['\"])?[ \t]*:[ \t]*)(['\"])"
)
_YAML_BLOCK_CRED_RE = re.compile(
    rf"(?i){_LINE_START_ANCHOR}([ \t-]*)(?:['\"])?{_CRED_KEY_NAMES}(?:['\"])?[ \t]*:[ \t]*"
    rf"[|>](?:[+-][0-9]?|[0-9][+-]?)?[ \t]*(?:#[^{_LINE_BREAK_CLASS}]*)?{_LINE_END_ANCHOR}"
)
_JSON_CRED_RE = re.compile(
    rf'(?i)("{_CRED_KEY_NAMES}"\s*:\s*")'
    rf'(?!\[REDACTED\]")(?:\\[^{_LINE_BREAK_CLASS}]|[^"\\{_LINE_BREAK_CLASS}])*(")'
)
_SINGLE_QUOTED_CRED_RE = re.compile(
    rf"(?i)('{_CRED_KEY_NAMES}'\s*:\s*')"
    rf"(?!\[REDACTED\]')(?:\\[^{_LINE_BREAK_CLASS}]|[^'\\{_LINE_BREAK_CLASS}])*(')"
)
_ESCAPED_JSON_CRED_RE = re.compile(rf'(?i)(\\"{_CRED_KEY_NAMES}\\"\s*:\s*\\")')
_URLENCODED_CRED_KEYS = (
    rf"(?:{_CRED_KEY_NAMES}|code|x-amz-signature|x-amz-credential|x-amz-security-token|x-amz-token)"
)
_URLENCODED_CRED_RE = re.compile(
    rf"""(?i)({_URLENCODED_CRED_KEYS}(?:%3D|%253D))"""
    r"""(?!\[REDACTED\](?:$|[\s&#"'\r\n\\)>]))"""
    r"""(?!(?i:%5BREDACTED%5D|%255BREDACTED%255D)(?:$|[\s&#"'\r\n\\)>]))[^\s&#"'\r\n\\)>]+"""
)
_URLENCODED_JSON_CRED_OPEN_RE = re.compile(
    rf"(?i)(((?:%5c|%255c)*+(?:%22|%2522)){_CRED_KEY_NAMES}(?:%5c|%255c)*+(?:%22|%2522)"
    r"(?:%20|%2520|%09|%0[aAdD]|\+|\s)*+(?:%3a|%253a)"
    r"(?:%20|%2520|%09|%0[aAdD]|\+|\s)*+((?:%5c|%255c)*+(?:%22|%2522)))"
)
_URLENCODED_QUOTED_HEADER_OPEN_RE = re.compile(
    r"(?i)((?:(?:%5c|%255c)*+(?:%22|%2522))?"
    r"(?:Authorization|x-(?:antigravity-|codeium-)?csrf-token|Set-Cookie|Cookie)"
    r"(?:(?:%5c|%255c)*+(?:%22|%2522))?"
    r"(?:%3a|%253a)(?:%20|%2520|\+|[ \t])*+"
    r"((?:%5c|%255c)*+(?:%22|%2522))"
    r"(?:(?:Bearer|Basic|Token|DPoP|Bot|ApiKey|Digest|AWS4-HMAC-SHA256)"
    r"(?:%20|%2520|\+|[ \t])++)?)"
)
_URLENCODED_MULTIWORD_HEADER_OPEN_RE = re.compile(
    r"(?i)((?:Authorization(?:(?:%5c|%255c)*+(?:%22|%2522))?(?:%3a|%253a)"
    r"(?:%20|%2520|\+|[ \t])*+(?:(?:%5c|%255c)*+(?:%22|%2522))?"
    r"(?:Digest|AWS4-HMAC-SHA256)(?:%20|%2520|\+|[ \t])++)"
    r"|(?:(?:Set-Cookie|Cookie)(?:(?:%5c|%255c)*+(?:%22|%2522))?(?:%3a|%253a)"
    r"(?:%20|%2520|\+|[ \t])*+))"
)
_URLENC_MW_JSON_CLOSE_QUOTE_RE = re.compile(r'"[ \t]*(?:[}\]]|,[ \t]*")')
_URLENCODED_HEADER_RE = re.compile(
    r"(?i)((?:Authorization|x-(?:antigravity-|codeium-)?csrf-token|Set-Cookie|Cookie)"
    r"(?:(?:%5c|%255c)*+(?:%22|%2522))?"
    r"(?:%3a|%253a)(?:%20|%2520|\+|[ \t])*+"
    r"(?:(?:%5c|%255c)*+(?:%22|%2522))?"
    r"(?:(?:Bearer|Basic|Token|DPoP|Bot|ApiKey|Digest|AWS4-HMAC-SHA256)"
    r"(?:%20|%2520|\+|[ \t])++)?)"
    r"(?!\[REDACTED\](?:$|[\s&#\"'\r\n\\)>]|%22|%2522))"
    r"(?:(?!%22|%2522)[^\s&#\"'\r\n\\)>])++"
)

# Possessive maximal-run scanner guarantees strict O(N) runtime regardless of delimiter runs.
_BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{22,}+(?:={1,2}|(?:%3[Dd]){1,2})?")
_B64_DELIM_SPLIT_RE = re.compile(r"([/_+-]+)")
_SENSITIVE_DECODED_KEYWORDS = (
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
    "csrf_token",
    "csrftoken",
    "csrf-token",
    "client_secret",
    "client-secret",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "password",
    "private key",
    "private_key",
    "private-key",
    "privatekey",
    "session_token",
    "sessiontoken",
    "auth_token",
    "authtoken",
    "bearer_token",
    "bearertoken",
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

# Canonical ECMA-48 / VT100-500 7-bit + 8-bit C1 escape/string stripper (O(N), zero backtracking).
# Excludes multi-byte introducers ([ P X ] ^ _) from the 2-byte Fe class [@-OQ-WYZ\\] so unclosed
# introducers never strip only 2 bytes while leaving string payloads inline.
_ANSI_INTRODUCER_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d-\x9f]")
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b(?:\[[0-?]*+[ -/]*+[@-~]"
    r"|\][^\x07\x1b\x90\x98\x9b-\x9f]*+(?:\x07|\x1b\\|\x9c)"
    r"|[PX^_][^\x1b\x90\x98\x9b-\x9f]*+(?:\x1b\\|\x9c)"
    r"|[ -/]++[@-~]"
    r"|[@-OQ-WYZ\\])"
    r"|\x9b[0-?]*+[ -/]*+[@-~]"
    r"|\x9d[^\x07\x1b\x90\x98\x9b-\x9f]*+(?:\x07|\x1b\\|\x9c)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x90\x98\x9b-\x9f]*+(?:\x1b\\|\x9c))"
)
# Covers non-line C0/C1 controls (0x00-0x08, 0x0B-0x0C, 0x0E-0x1F, 0x7F-0x9F) and ALL non-ASCII
# Unicode Default_Ignorable_Code_Point ranges: U+00AD, U+034F, U+061C, Hangul/Khmer fillers
# (U+115F-U+1160, U+17B4-U+17B5, U+3164, U+FFA0), Mongolian FVS/VS (U+180B-U+180F), BiDi/zero-width
# Cf (U+200B-U+200F, U+202A-U+202E, U+2060-U+206F, U+FEFF), BMP Variation Selectors (U+FE00-U+FE0F),
# Specials/interlinear annotations (U+FFF0-U+FFFB), Shorthand format controls (U+1BCA0-U+1BCA3),
# Musical symbol format controls (U+1D173-U+1D17A), and Plane 14 Tags/VS/Cn (U+E0000-U+E0FFF).
_OBFUSCATION_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0000-\U000e0fff]"
)
_OBFUSCATION_RUN_RE = re.compile(
    rf"(?:{_ANSI_ESCAPE_RE.pattern}|{_OBFUSCATION_CHARS_RE.pattern})++"
)
_KEEP_LINE_CONTROLS = frozenset("\n\r\t")
_REDACTED_MARKER_SCAN_RE = re.compile(r"(?:\n[ \t]*)?\[REDACTED(?:_PEM_PRIVATE_KEY|_ORPHAN_PEM)?\]")
_REDACTED_VTAB_GUARD_RE = re.compile(
    r"""(\[REDACTED(?:_PEM_PRIVATE_KEY|_ORPHAN_PEM)?\](?:\\*["']|%22|%2522)?)"""
    r"""[\x0b\x0c\x1c\x1d\x1e\x85]+"""
)

# Stage 3: Contextual KEY=VALUE / .env assignments with length >= 8 (for secret/CSRF keys) or
# >= 20 (for general high-entropy detection).
_ENV_ASSIGN_RE = re.compile(
    rf"""(?:^|(?<=[{_LINE_BREAK_CLASS} \t;"'?&({{\[,])|(?<=\\[nrt]))"""
    r"""((?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=[ \t]*)"""
    rf"""(?=[^\s"'&{_LINE_BREAK_CLASS}]{{4}}|["'\\])"""
)
_ENV_MIN_VALUE_LEN = 8
_ENV_MIN_SECRET_VALUE_LEN = 4
_UUID_V4_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{40,64}|[0-9a-fA-F]{128})$")
_KEY_BOUNDARY_RE = re.compile(
    r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])"
    r"|(?<=[A-Z])(?=[A-Z][a-z])"
)
_HASH_KEY_TOKENS = frozenset({"sha", "sha1", "sha256", "sha512", "commit", "ref", "etag"})
_SECRET_KEY_TOKENS = frozenset(
    {
        "secret",
        "key",
        "keys",
        "token",
        "tokens",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "auth",
        "cred",
        "creds",
        "credential",
        "credentials",
        "hmac",
        "apikey",
        "jwt",
        "bearer",
        "signing",
        "sig",
        "signature",
        "session",
        "secretkey",
        "privatekey",
        "accesskey",
        "pat",
        "oauth",
        "pin",
        "salt",
        "webhook",
        "csrf",
        "csrftoken",
    }
)
_PLACEHOLDER_VALUES = frozenset(
    {
        "changeme",
        "placeholder",
        "example",
        "replace_me",
        "your_token_here",
        "your_api_key",
        "none",
        "null",
        "true",
        "false",
        "undefined",
    }
)

# Unclosed/truncated scanners consolidated into canonical redact_unclosed_secrets().
_UNCLOSED_QUOTED_CRED_OPEN_RE = re.compile(rf"""(?i)(["']{_CRED_KEY_NAMES}["']\s*:\s*)(["'])""")
_UNCLOSED_MULTI_ESCAPED_CRED_RE = re.compile(
    rf"""(?i)((?<!\\)\\++["']{_CRED_KEY_NAMES}\\++["']\s*+:\s*+(\\++["']))"""
)
_PARTIAL_PEM_TAIL_RE = re.compile(
    rf"-----BEGIN (?:(?:(?!PRIVATE|SECRET|-----BEGIN )[^{_LINE_BREAK_CLASS}])*+"
    rf"(?:PRIVATE|SECRET)[^{_LINE_BREAK_CLASS}]*)"
)
_ORPHAN_PEM_BODY_HINT_RE = re.compile(
    rf"{_LINE_START_ANCHOR}(?:Proc-Type:[ \t]*4,ENCRYPTED|DEK-Info:[ \t]*[A-Z0-9-]+,"
    rf"|-----END [^{_LINE_BREAK_CLASS}]{{0,80}}(?:PRIVATE|SECRET)[^{_LINE_BREAK_CLASS}]*"
    rf"|[A-Za-z0-9+/]{{32,76}}={{0,2}}[ \t]*){_LINE_END_ANCHOR}"
)
_DANGLING_SECRET_PREFIX_RE = re.compile(
    rf"""(?i)(?:Authorization\b(?:\\"|["'])?\s*:\s*(?:\\"|["'])?"""
    r"""(?:(?:Bearer|Basic|Token|DPoP|Bot|ApiKey|Digest|AWS4-HMAC-SHA256)\s*)?"""
    r"""|(?:Set-Cookie|Cookie|x-(?:antigravity-|codeium-)?csrf-token)\b(?:\\"|["'])?\s*:\s*(?:\\"|["'])?"""
    rf"""|(?:\\["']|["']|%22|%2522)?{_CRED_KEY_NAMES}(?:\\["']|["']|%22|%2522)?"""
    r"""(?:\s|%20|%2520|\+)*(?:[:=]|%3[aAdD]|%253[aAdD])(?:\s|%20|%2520|\+)*"""
    r"""(?:(?<!\\)\\++["']|["']|%22|%2522)?)$"""
)


def has_ansi_escape(text: str) -> bool:
    """Fast-path check for 7-bit ESC and 8-bit C1 introducers (0x90, 0x98, 0x9B, 0x9D-0x9F)."""
    if text.isascii():
        return "\x1b" in text
    return bool(_ANSI_INTRODUCER_RE.search(text))


def strip_ansi_and_invisibles(
    text: str,
    *,
    space_ansi: bool = False,
    preserve_newlines: bool = True,
    preserve_line_breaks: bool = False,
) -> str:
    """Canonical ANSI/C1/Cf/Cc/Variation-Selector/filler stripper shared across modules.

    Strips 7-bit and 8-bit ANSI/C1 sequences (including 0x90/0x98/0x9B/0x9D-0x9F and 0x9C ST),
    U+E0100-U+E01EF, U+FE00-U+FE0F, U+034F, U+00AD, Hangul/Khmer fillers, and all Unicode ``Cf``
    and ``Cc`` code points (preserving ``\\n``, ``\\r``, ``\\t`` when *preserve_newlines* is True).
    When *preserve_line_breaks* and *preserve_newlines* are both True, control line breaks
    ``\\x0b\\x0c\\x1c\\x1d\\x1e\\x85`` are normalized to ``\\n`` instead of deleted.
    """
    if not text:
        return text
    src = (
        text.translate(_EXTRA_LB_TO_NL_TABLE)
        if preserve_line_breaks and preserve_newlines and _EXTRA_CONTROL_LINE_BREAKS_RE.search(text)
        else text
    )
    repl = " " if space_ansi else ""
    out = _ANSI_ESCAPE_RE.sub(repl, src) if has_ansi_escape(src) else src
    if _OBFUSCATION_CHARS_RE.search(out):
        out = _OBFUSCATION_CHARS_RE.sub(repl, out)
    if not out.isascii():
        kept: list[str] = []
        for ch in out:
            if ch in _KEEP_LINE_CONTROLS:
                kept.append(ch if preserve_newlines else " ")
                continue
            if unicodedata.category(ch) in ("Cf", "Cc"):
                if space_ansi:
                    kept.append(" ")
                continue
            kept.append(ch)
        out = "".join(kept)
    elif not preserve_newlines and any(c in out for c in "\n\r\t"):
        out = out.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return out


def _line_end(text: str, pos: int) -> int:
    """Return the index of the next line break at or after *pos* (or ``len(text)``)."""
    m = _LINE_BREAK_RE.search(text, pos)
    return m.start() if m is not None else len(text)


def _next_line_start(text: str, break_idx: int, limit: int | None = None) -> int:
    """Return index immediately after the line break at *break_idx* (CRLF is one break)."""
    end = len(text) if limit is None else limit
    if break_idx >= end:
        return end
    if text[break_idx] == "\r" and break_idx + 1 < end and text[break_idx + 1] == "\n":
        return break_idx + 2
    return break_idx + 1


def _find_plain_close(text: str, pos: int, quote: str) -> int:
    """Index of the closing *quote* for a quoted value starting at *pos*, or -1.

    Single linear pass: a backslash escapes the next character; any line break aborts.
    """
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "\\":
            if pos + 1 < n and text[pos + 1] in _ALL_LINE_BREAKS_SET:
                return -1
            pos += 2
            continue
        if ch == quote:
            return pos
        if ch in _ALL_LINE_BREAKS_SET:
            return -1
        pos += 1
    return -1


def _find_escaped_close(text: str, pos: int) -> int:
    """Index of the closing ``\\"`` (its backslash) of a double-escaped JSON string, or -1.

    A run of *k* backslashes before a quote closes the string only when ``k % 4 == 1``
    (``\\\\`` pairs are literal backslashes, ``\\\\\\"`` is a literal quote). Even or
    ``k % 4 == 3`` runs never close, so ambiguity always resolves toward over-redaction.
    """
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "\\":
            j = pos
            while j < n and text[j] == "\\":
                j += 1
            if j < n and text[j] == '"':
                if (j - pos) % 4 == 1:
                    return j - 1
                pos = j + 1
            else:
                pos = j
            continue
        if ch in _ALL_LINE_BREAKS_SET:
            return -1
        pos += 1
    return -1


def _find_value_close(text: str, pos: int, delim: str) -> int:
    """Closing-delimiter start index for *delim* (``\\"``, ``"`` or ``'``) or -1."""
    if delim == '\\"':
        return _find_escaped_close(text, pos)
    return _find_plain_close(text, pos, delim)


def _sub_scanned_values(
    pattern: re.Pattern[str], text: str, *, delim_group: int | None = None, delim: str | None = None
) -> str:
    """Replace delimiter-terminated values following *pattern* matches in O(N).

    An unterminated value fails closed: it is redacted through the end of its line.
    Values that are already exactly ``[REDACTED]`` are left untouched (idempotent).
    """
    parts: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = pattern.search(text, search_from)
        if m is None:
            break
        d = m.group(delim_group) if delim_group is not None else (delim or "")
        body = m.end()
        close = _find_value_close(text, body, d)
        if close == -1:
            end = _line_end(text, body)
            if text[body:end] == _REDACTED:
                search_from = max(end, body + 1)
                continue
            parts.append(text[pos:body])
            parts.append(_REDACTED)
            pos = search_from = end
            continue
        if text[body:close] == _REDACTED:
            search_from = close
            continue
        parts.append(text[pos:body])
        parts.append(_REDACTED)
        pos = search_from = close
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


_URLENC_TOKEN_STOP = frozenset("&#\"')>" + _ALL_LINE_BREAKS)


def _count_preceding_urlenc_backslashes(
    text_low: str, pos: int, floor: int = 0
) -> tuple[int, int, int]:
    """Return ``(count, total_bytes, nearest_unit_len)`` of backslashes in ``[floor, pos)``."""
    count = 0
    total_bytes = 0
    nearest_unit_len = 0
    cur = pos
    while cur > floor:
        if cur - 5 >= floor and text_low[cur - 5 : cur] == "%255c":
            step = 5
        elif cur - 3 >= floor and text_low[cur - 3 : cur] == "%5c":
            step = 3
        elif cur - 1 >= floor and text_low[cur - 1] == "\\":
            step = 1
        else:
            break
        if count == 0:
            nearest_unit_len = step
        count += 1
        total_bytes += step
        cur -= step
    return count, total_bytes, nearest_unit_len


def _scan_urlencoded_quote_close(
    text: str,
    text_low: str,
    body_start: int,
    val_open: str,
    *,
    stop_on_token_delim: bool = True,
) -> tuple[int, int, bool]:
    """Linear escape-parity scanner for URL-encoded JSON/header quoted values.

    Returns ``(value_end, next_cursor, found_close)``. Fails closed to token/line end.
    """
    open_low = _ascii_lower(val_open)
    quote_unit = "%2522" if open_low.endswith("%2522") else "%22"
    q_len = len(quote_unit)
    prefix_bs = open_low[: len(open_low) - q_len]
    open_bs_count = 0
    p_cur = 0
    while p_cur < len(prefix_bs):
        if prefix_bs.startswith("%255c", p_cur):
            open_bs_count += 1
            p_cur += 5
        elif prefix_bs.startswith("%5c", p_cur):
            open_bs_count += 1
            p_cur += 3
        else:
            break

    n = len(text)
    stop = body_start
    stop_set = _URLENC_TOKEN_STOP if stop_on_token_delim else _ALL_LINE_BREAKS_SET
    while stop < n and text[stop] not in stop_set:
        stop += 1

    cursor = body_start
    while cursor < stop:
        q_idx = text_low.find(quote_unit, cursor, stop)
        if q_idx == -1:
            break
        bs_count, total_bytes, nearest_unit_len = _count_preceding_urlenc_backslashes(
            text_low, q_idx, body_start
        )
        if open_bs_count == 0:
            if bs_count % 2 == 0:
                return q_idx, q_idx + q_len, True
        elif open_bs_count == 1:
            if bs_count % 4 == 1:
                close_start = q_idx - nearest_unit_len
                return close_start, q_idx + q_len, True
        elif bs_count == open_bs_count:
            close_start = q_idx - total_bytes
            return close_start, q_idx + q_len, True
        cursor = q_idx + q_len
    return stop, stop, False


def _sub_urlencoded_multiword_headers(text: str) -> str:
    """Linear O(N) scanner for URL-encoded Digest, AWS4, and Cookie/Set-Cookie headers."""
    parts: list[str] = []
    pos = 0
    search_from = 0
    n = len(text)
    quote_scan_pos = 0
    quote_open_state = False
    last_non_ws = ""
    while True:
        m = _URLENCODED_MULTIWORD_HEADER_OPEN_RE.search(text, search_from)
        if m is None:
            break
        m_start = m.start()
        while quote_scan_pos < m_start:
            qc = text[quote_scan_pos]
            if qc in _ALL_LINE_BREAKS_SET:
                quote_open_state = False
                last_non_ws = ""
                quote_scan_pos += 1
            elif qc == "\\":
                if quote_scan_pos + 1 < n and text[quote_scan_pos + 1] in _ALL_LINE_BREAKS_SET:
                    quote_open_state = False
                    last_non_ws = ""
                else:
                    last_non_ws = qc
                quote_scan_pos = min(n, quote_scan_pos + 2)
            else:
                if qc == '"':
                    if quote_open_state:
                        quote_open_state = False
                    elif last_non_ws in ("", ":", ",", "[", "{"):
                        quote_open_state = True
                    last_non_ws = '"'
                elif qc not in " \t":
                    last_non_ws = qc
                quote_scan_pos += 1
        in_open_quote = quote_open_state
        body = m.end()
        cur = body
        while cur < n:
            ch = text[cur]
            if ch in "&#)>" or ch in _ALL_LINE_BREAKS_SET:
                break
            if ch == "\\" and cur + 1 < n:
                if text[cur + 1] in "nrt":
                    break
                cur += 2
                continue
            if (
                ch == '"'
                and in_open_quote
                and _URLENC_MW_JSON_CLOSE_QUOTE_RE.match(text, cur) is not None
            ):
                break
            cur += 1
        if cur == body or text[body:cur] in (
            _REDACTED,
            f"{_REDACTED}%22",
            f"{_REDACTED}%2522",
        ):
            quote_scan_pos = cur
            last_non_ws = "]"
            search_from = max(cur, body + 1)
            continue
        parts.append(text[pos:body])
        parts.append(_REDACTED)
        pos = cur
        quote_scan_pos = cur
        last_non_ws = "]"
        search_from = max(cur, body + 1)
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _sub_urlencoded_scanned(
    pattern: re.Pattern[str],
    text: str,
    *,
    val_open_group: int,
    stop_on_token_delim: bool = True,
) -> str:
    """Redact URL-encoded quoted credentials/headers in strict O(N) time with escape parity."""
    text_low = _ascii_lower(text)
    if "%22" not in text_low and "%2522" not in text_low:
        return text
    parts: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = pattern.search(text, search_from)
        if m is None:
            break
        body = m.end()
        val_open = m.group(val_open_group)
        val_end, next_cur, _closed = _scan_urlencoded_quote_close(
            text,
            text_low,
            body,
            val_open,
            stop_on_token_delim=stop_on_token_delim,
        )
        if val_end == body or text[body:val_end] == _REDACTED:
            search_from = max(next_cur, body + 1)
            continue
        parts.append(text[pos:body])
        parts.append(_REDACTED)
        pos = val_end
        search_from = max(next_cur, body + 1)
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _sub_yaml_blocks(text: str) -> str:
    """Redact the indented body of ``key: |`` / ``key: >`` YAML block scalars in O(N)."""
    out: list[str] = []
    pos = 0
    search_from = 0
    n = len(text)
    while True:
        m = _YAML_BLOCK_CRED_RE.search(text, search_from)
        if m is None:
            break
        lead = m.group(1)
        key_indent = len(lead) - len(lead.lstrip(" \t"))
        header_end = m.end()
        cursor = header_end
        last_body_end = header_end
        header_break_sep = "\n"
        if cursor < n and text[cursor] in _ALL_LINE_BREAKS_SET:
            next_start = _next_line_start(text, cursor, n)
            header_break_sep = text[cursor:next_start]
        while cursor < n and text[cursor] in _ALL_LINE_BREAKS_SET:
            line_start = _next_line_start(text, cursor, n)
            line_end = _line_bound(text, line_start, n)
            line = text[line_start:line_end]
            if line.strip():
                if len(line) - len(line.lstrip(" \t")) <= key_indent:
                    break
                last_body_end = line_end
            cursor = line_end
        if last_body_end > header_end:
            out.append(text[pos:header_end])
            out.append(header_break_sep + " " * (key_indent + 2) + _REDACTED)
            pos = last_body_end
        search_from = max(last_body_end, header_end + 1)
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _sub_yaml_quoted(text: str) -> str:
    """Redact quoted YAML scalar values (``key: "a b c"``) with a linear scanner."""
    parts: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = _YAML_QUOTED_CRED_RE.search(text, search_from)
        if m is None:
            break
        body = m.end()
        close = _find_plain_close(text, body, m.group(2))
        end = close if close != -1 else _line_end(text, body)
        if text[body:end] == _REDACTED:
            search_from = max(end, body + 1)
            continue
        parts.append(text[pos:body])
        parts.append(_REDACTED)
        pos = search_from = end
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _scan_env_value(text: str, pos: int) -> tuple[str, str, int] | None:
    """Parse an assignment value at *pos*: ``(quote, value, end)`` or None.

    Unclosed quoted or multi-backslash escaped-quote values fail closed to ``_line_end``
    so credentials never fail open and cursor progress remains strictly O(N).
    """
    n = len(text)
    if pos >= n:
        return None
    ch = text[pos]
    if ch in "\"'":
        value_start = pos + 1
        close = _find_plain_close(text, value_start, ch)
        if close == -1:
            end = _line_end(text, value_start)
            return ch, text[value_start:end], end
        return ch, text[value_start:close], close + 1
    if ch == "\\":
        j = pos
        while j < n and text[j] == "\\":
            j += 1
        if j < n and text[j] in ('"', "'"):
            quote = text[pos : j + 1]
            value_start = j + 1
            line_end = _line_end(text, value_start)
            close = _find_multi_escaped_close(text, value_start, quote, line_end)
            if close == -1:
                return quote, text[value_start:line_end], line_end
            return quote, text[value_start:close], close + len(quote)
    end = pos
    while end < n:
        c = text[end]
        if c.isspace() or c in "\"'&" or c in _ALL_LINE_BREAKS_SET:
            break
        if c == "\\" and end + 1 < n and text[end + 1] in "nrt\"'":
            break
        end += 1
    if end == pos:
        return None
    return "", text[pos:end], end


def _sub_env_assignments(text: str) -> str:
    """Single-pass O(N) KEY=VALUE scanner."""
    parts: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = _ENV_ASSIGN_RE.search(text, search_from)
        if m is None:
            break
        vstart = m.end()
        parsed = _scan_env_value(text, vstart)
        if parsed is None:
            search_from = vstart
            continue
        quote, value, end = parsed
        key_name = m.group(2)
        min_len = (
            _ENV_MIN_SECRET_VALUE_LEN if _has_secret_key_token(key_name) else _ENV_MIN_VALUE_LEN
        )
        if len(value) < min_len:
            search_from = max(end, vstart)
            continue
        has_closing_quote = bool(quote) and (end - vstart > len(quote) + len(value))
        replacement = _redact_env_value(
            m.group(1),
            key_name,
            quote,
            value,
            closing_quote=(quote if has_closing_quote else ""),
        )
        if replacement is None:
            search_from = max(end, vstart)
            continue
        parts.append(text[pos : m.start()])
        parts.append(replacement)
        pos = search_from = end
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _split_key_tokens(key_name: str) -> list[str]:
    split_name = _KEY_BOUNDARY_RE.sub("_", key_name)
    return [p for p in split_name.lower().replace("-", "_").split("_") if p]


@functools.lru_cache(maxsize=4096)
def _is_hash_key_name(key_name: str) -> bool:
    parts = _split_key_tokens(key_name)
    if any(p in _SECRET_KEY_TOKENS for p in parts):
        return False
    return any(p in _HASH_KEY_TOKENS for p in parts)


@functools.lru_cache(maxsize=4096)
def _has_secret_key_token(key_name: str) -> bool:
    parts = _split_key_tokens(key_name)
    return any(p in _SECRET_KEY_TOKENS for p in parts)


def _shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    length = len(value)
    if length == 0:
        return 0.0
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_putty_marker_boundary(
    text: str,
    idx: int,
    *,
    allow_pem_abutment: bool,
    pem_floor: int = 0,
    mac_floor: int = 0,
) -> bool:
    """True when *idx* follows BOL, any line break, ``[ \\t>]*`` indentation/quote, or PEM end."""
    j = idx - 1
    while j >= 0 and text[j] in " \t>":
        j -= 1
    if j < 0 or text[j] in _ALL_LINE_BREAKS_SET:
        return True
    if allow_pem_abutment:
        end_pos = j + 1
        if text.endswith(_REDACTED_PEM, 0, end_pos) or text.endswith(
            _REDACTED_ORPHAN_PEM, 0, end_pos
        ):
            return True
        if text.endswith(_PEM_SUFFIXES, 0, end_pos):
            k = end_pos - 6
            while k >= pem_floor:
                if text[k] in _ALL_LINE_BREAKS_SET:
                    break
                if text.startswith(_PEM_END_PREFIX, k):
                    return True
                if text.startswith("-----", k):
                    break
                k -= 1
        mac_back = text.rfind("Private-MAC:", mac_floor, end_pos)
        if (
            mac_back != -1
            and _LINE_BREAK_RE.search(text, mac_back, end_pos) is None
            and _is_putty_marker_boundary(text, mac_back, allow_pem_abutment=False)
        ):
            return True
    return False


_PUTTY_MARKER_PREFIXES = (_PUTTY_PREFIX, "Private-Lines:", "Private-MAC:")
_PUTTY_MAC_ABUT_MARKERS = (
    "-----BEGIN",
    _PUTTY_PREFIX,
    "PuTTY-User-",
    "Private-Lines:",
    _REDACTED_PEM,
    _REDACTED_ORPHAN_PEM,
)


def _putty_mac_end(text: str, mac_pos: int, stop: int | None = None) -> int:
    """Return end of a ``Private-MAC:`` line stopping before any inline abutting key marker."""
    end = len(text) if stop is None else stop
    search_start = min(mac_pos + len("Private-MAC:"), end)
    line_end = _line_bound(text, search_start, end)
    best = line_end
    for marker in _PUTTY_MAC_ABUT_MARKERS:
        found = text.find(marker, search_start, best)
        if found != -1:
            best = found
    valid_end, _, _, _ = _find_next_valid_pem_marker_cached(
        text, _PEM_END_PREFIX, search_start, best, line_end
    )
    if valid_end != -1:
        best = valid_end
    return best


def _find_line_prefix(
    text: str,
    prefix: str,
    start: int = 0,
    stop: int | None = None,
    *,
    allow_pem_abutment: bool | None = None,
) -> int:
    """Index of first line-anchored *prefix* in ``text[start:stop]``, or -1. Linear O(N)."""
    end = len(text) if stop is None else stop
    is_putty = prefix in _PUTTY_MARKER_PREFIXES or allow_pem_abutment is not None
    allow_abut = (
        prefix in (_PUTTY_PREFIX, "Private-Lines:")
        if allow_pem_abutment is None
        else allow_pem_abutment
    )
    cur = start
    plen = len(prefix)
    pem_floor = 0
    mac_floor = 0
    while cur < end:
        idx = text.find(prefix, cur, end)
        if idx == -1:
            return -1
        if is_putty:
            if _is_putty_marker_boundary(
                text,
                idx,
                allow_pem_abutment=allow_abut,
                pem_floor=pem_floor,
                mac_floor=mac_floor,
            ):
                return idx
            if allow_abut:
                j = idx - 1
                while j >= 0 and text[j] in " \t>":
                    j -= 1
                end_pos = j + 1
                if text.endswith(_PEM_SUFFIXES, 0, end_pos):
                    pem_floor = max(pem_floor, end_pos)
            mac_floor = max(mac_floor, idx - len("Private-MAC:"))
        elif idx == 0 or text[idx - 1] in _ALL_LINE_BREAKS_SET:
            return idx
        cur = idx + plen
    return -1


def _rfind_line_prefix(
    text: str,
    prefix: str,
    start: int = 0,
    stop: int | None = None,
    *,
    allow_pem_abutment: bool | None = None,
) -> int:
    """Index of last line-anchored *prefix* in ``text[start:stop]``, or -1. Linear O(N)."""
    idx = len(text) if stop is None else stop
    is_putty = prefix in _PUTTY_MARKER_PREFIXES or allow_pem_abutment is not None
    allow_abut = (
        prefix in (_PUTTY_PREFIX, "Private-Lines:")
        if allow_pem_abutment is None
        else allow_pem_abutment
    )
    while idx > start:
        found = text.rfind(prefix, start, idx)
        if found == -1:
            return -1
        if is_putty:
            if _is_putty_marker_boundary(text, found, allow_pem_abutment=allow_abut):
                return found
        elif found == 0 or text[found - 1] in _ALL_LINE_BREAKS_SET:
            return found
        idx = found
    return -1


def _line_bound(text: str, start: int, stop: int) -> int:
    """Return index of first line break in ``text[start:stop]`` or *stop* if none."""
    m = _LINE_BREAK_RE.search(text, start, stop)
    return m.start() if m is not None else stop


def _find_next_valid_pem_marker_cached(
    text: str,
    prefix: str,
    start: int,
    stop: int | None = None,
    cached_line_stop: int = -1,
) -> tuple[int, int, int, int]:
    """Scan ``text[start:stop]`` in strict O(N) using caller-threaded *cached_line_stop*.

    Returns ``(marker_start, marker_close, next_cursor, cached_line_stop)``.
    """
    end = len(text) if stop is None else stop
    cur = start
    plen = len(prefix)
    while cur < end:
        idx = text.find(prefix, cur, end)
        if idx == -1:
            return -1, -1, end, cached_line_stop
        if idx + plen > cached_line_stop:
            cached_line_stop = _line_bound(text, idx + plen, end)
        dashes = text.find("-----", idx + plen, cached_line_stop)
        if dashes == -1:
            cur = cached_line_stop + 1 if cached_line_stop < end else end
            continue
        close = dashes + 5
        if text.endswith(_PEM_SUFFIXES, idx, close):
            return idx, close, close, cached_line_stop
        cur = idx + plen
    return -1, -1, end, cached_line_stop


def _find_next_valid_pem_marker(
    text: str, prefix: str, start: int, stop: int | None = None
) -> tuple[int, int, int]:
    """Scan ``text[start:stop]`` in O(stop - start) for a valid single-line PEM marker.

    Returns ``(marker_start, marker_close, next_cursor)``, or ``(-1, -1, stop)`` if absent.
    """
    idx, close, nxt, _ = _find_next_valid_pem_marker_cached(text, prefix, start, stop, -1)
    return idx, close, nxt


def _redact_pem_blocks(text: str) -> str:
    """Single-pass linear-time scanner for PEM, PGP, and line-anchored PuTTY private key blocks."""
    out = text
    if _PEM_BEGIN_PREFIX in out:
        parts: list[str] = []
        pos = 0
        length = len(out)
        bplen = len(_PEM_BEGIN_PREFIX)
        cached_line_stop = -1

        while pos < length:
            start = out.find(_PEM_BEGIN_PREFIX, pos)
            if start == -1:
                parts.append(out[pos:])
                break

            if start + bplen > cached_line_stop:
                cached_line_stop = _line_bound(out, start + bplen, length)
            header_end = out.find("-----", start + bplen, cached_line_stop)
            if header_end == -1:
                parts.append(out[pos:cached_line_stop])
                pos = cached_line_stop
                continue

            header_close = header_end + 5
            if not out.endswith(_PEM_SUFFIXES, start, header_close):
                parts.append(out[pos : start + bplen])
                pos = start + bplen
                continue

            parts.append(out[pos:start])
            end_start, end_close, _, cached_line_stop = _find_next_valid_pem_marker_cached(
                out, _PEM_END_PREFIX, header_close, length, cached_line_stop
            )
            if end_start != -1:
                parts.append(_REDACTED_PEM)
                pos = end_close
            else:
                parts.append(_REDACTED_PEM)
                break

        out = "".join(parts)

    if _PUTTY_PREFIX in out:
        putty_parts: list[str] = []
        pos = 0
        length = len(out)
        while pos < length:
            start = _find_line_prefix(out, _PUTTY_PREFIX, pos, length)
            if start == -1:
                putty_parts.append(out[pos:])
                break
            putty_parts.append(out[pos:start])
            mac_pos = _find_line_prefix(out, "Private-MAC:", start + len(_PUTTY_PREFIX), length)
            if mac_pos == -1:
                putty_parts.append(_REDACTED_PEM)
                break
            mac_end = _putty_mac_end(out, mac_pos, length)
            putty_parts.append(_REDACTED_PEM)
            pos = mac_end
        out = "".join(putty_parts)

    return out


def _is_base64_secret(segment: str) -> bool:
    """Return True if *segment* is a valid standard/URL-safe Base64 token holding secrets."""
    norm_pct = segment.replace("%3D", "=").replace("%3d", "=") if "%" in segment else segment
    stripped_len = len(norm_pct.rstrip("="))
    if stripped_len < 22 or stripped_len % 4 == 1:
        return False
    if (len(norm_pct) == 36 and norm_pct[8] == "-" and _UUID_V4_RE.match(norm_pct)) or (
        40 <= len(norm_pct) <= 128 and _HEX_HASH_RE.match(norm_pct)
    ):
        return False
    if ("_" in norm_pct or "-" in norm_pct) and _LOWER_IDENT_RE.match(norm_pct):
        return False
    normalized = norm_pct.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        raw_bytes = binascii.a2b_base64(padded, strict_mode=True)
    except (binascii.Error, ValueError):
        return False
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    return bool(decoded and _DECODED_CRED_RE.search(decoded))


def _redact_base64_match(match: re.Match[str]) -> str:
    """Linear-time Base64 run scanner isolating prefix/middle boundaries and %3D padding."""
    run = match.group(0)
    run_len = len(run)
    if (
        ("/" in run and run.islower())
        or (run_len == 36 and run[8] == "-" and _UUID_V4_RE.match(run))
        or (40 <= run_len <= 128 and _HEX_HASH_RE.match(run))
        or (("_" in run or "-" in run) and _LOWER_IDENT_RE.match(run))
    ):
        return run
    if _is_base64_secret(run):
        return _REDACTED

    # Check every prefix-delimiter boundary (tokens/<b64>, ab_<b64>, auth-<b64>, +<b64>).
    # Work is bounded to 64 full-length tail decodes; exhausting the budget fails closed.
    budget = 64 * run_len
    for idx, ch in enumerate(run):
        if ch not in "/_-+" or run_len - idx - 1 < 22 or run[idx + 1] in "/_-+":
            continue
        budget -= run_len - idx
        if budget < 0:
            return _REDACTED
        if _is_base64_secret(run[idx + 1 :]):
            return run[: idx + 1] + _REDACTED

    # Check disjoint delimiter-bounded components on '/', '_', '-', '+', and mixed delimiters.
    for delim in ("/", "_", "-", "+"):
        if delim in run and run_len >= 24:
            parts = run.split(delim)
            changed = False
            for i, part in enumerate(parts):
                if len(part) >= 22 and _is_base64_secret(part):
                    parts[i] = _REDACTED
                    changed = True
            if changed:
                return delim.join(parts)

    if run_len >= 24 and any(d in run for d in "/_-+"):
        mixed_parts = _B64_DELIM_SPLIT_RE.split(run)
        changed = False
        for i in range(0, len(mixed_parts), 2):
            part = mixed_parts[i]
            if len(part) >= 22 and _is_base64_secret(part):
                mixed_parts[i] = _REDACTED
                changed = True
        if changed:
            return "".join(mixed_parts)

    return run


_PLACEHOLDER_ENV_REF_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_PLACEHOLDER_ANGLE_RE = re.compile(r"<[^<>\s]+>")


def _redact_env_value(
    prefix: str,
    key_name: str,
    quote: str,
    value: str,
    *,
    closing_quote: str | None = None,
) -> str | None:
    """Return the redacted assignment text, or None to leave the assignment unchanged."""
    if value == _REDACTED:
        return None
    end_q = quote if closing_quote is None else closing_quote
    if quote and end_q == "" and value.startswith(_REDACTED):
        return f"{prefix}{quote}{_REDACTED}"
    if "csrf" in key_name.lower():
        return f"{prefix}{quote}{_REDACTED}{end_q}"
    if _UUID_V4_RE.match(value):
        return None
    if _is_hash_key_name(key_name) and _HEX_HASH_RE.match(value):
        return None
    if _has_secret_key_token(key_name):
        low_val = value.strip().lower()
        if (
            len(set(low_val)) <= 1
            or low_val in _PLACEHOLDER_VALUES
            or _PLACEHOLDER_ANGLE_RE.fullmatch(low_val)
            or _PLACEHOLDER_ENV_REF_RE.fullmatch(value.strip())
        ):
            return None
        return f"{prefix}{quote}{_REDACTED}{end_q}"
    if len(value) >= 20 and _shannon_entropy(value) > 4.2:
        return f"{prefix}{quote}{_REDACTED}{end_q}"
    return None


def _strip_obfuscation(text: str, *, space_ansi: bool) -> str:
    """Remove ANSI/C1 escapes and Unicode Cf / Cc / Variation-Selector / filler characters."""
    return strip_ansi_and_invisibles(text, space_ansi=space_ansi, preserve_newlines=True)


def _redact_core(out: str) -> str:
    """Apply 3-stage redaction patterns (with orphan PEM/PuTTY scrubbing) to normalized text."""
    # Stage 1: Headers, known token prefixes, and URL credentials.
    if ":" in out:
        low_headers = _ascii_lower(out)
        if "authorization" in low_headers:
            out = _sub_scanned_values(_AUTH_QUOTED_RE, out, delim_group=2)
            if "digest" in low_headers or "aws4-hmac-sha256" in low_headers:
                out = _AUTH_MULTIWORD_RE.sub(rf"\1{_REDACTED}", out)
            out = _AUTH_HEADER_RE.sub(rf"\1{_REDACTED}", out)
        if "csrf-token" in low_headers:
            out = _CSRF_HEADER_RE.sub(rf"\1{_REDACTED}", out)
        if "cookie" in low_headers:
            if '"' in out or "'" in out:
                out = _sub_scanned_values(_QUOTED_COOKIE_RE, out, delim_group=2)
            out = _COOKIE_HEADER_RE.sub(rf"\1{_REDACTED}", out)
    if any(p in out for p in _ALL_KNOWN_PREFIXES):
        out = _KNOWN_TOKEN_RE.sub(_REDACTED, out)
    if any(p in out for p in _AWS_PREFIXES):
        out = _AWS_KEY_RE.sub(_REDACTED, out)
    if "://" in out and "@" in out:
        out = _URL_USERINFO_RE.sub(rf"\1{_REDACTED}@", out)
    if "=" in out and ("?" in out or "&" in out or "#" in out):
        out = _URL_QUERY_CRED_RE.sub(rf"\1{_REDACTED}", out)

    # Stage 2: PEM/PGP/PuTTY private keys (headed first, then orphan tails), JSON/dict/YAML,
    # URL-encoded & Base64.
    out = _redact_pem_blocks(out)
    out = scrub_orphan_pem(out)
    if ":" in out:
        if '"' in out or "'" in out:
            if '"' in out:
                out = _JSON_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
                if '\\"' in out:
                    out = _sub_scanned_values(_ESCAPED_JSON_CRED_RE, out, delim='\\"')
            if "'" in out:
                out = _SINGLE_QUOTED_CRED_RE.sub(rf"\1{_REDACTED}\2", out)
        out = _YAML_CRED_RE.sub(rf"\1{_REDACTED}", out)
        if '"' in out or "'" in out:
            out = _sub_yaml_quoted(out)
        if "|" in out or ">" in out:
            out = _sub_yaml_blocks(out)
    if "%" in out:
        low_pct = _ascii_lower(out)
        if "%3" in low_pct or "%2" in low_pct:
            out = _URLENCODED_CRED_RE.sub(rf"\1{_REDACTED}", out)
            if "%22" in low_pct or "%2522" in low_pct:
                out = _sub_urlencoded_scanned(_URLENCODED_JSON_CRED_OPEN_RE, out, val_open_group=3)
            if "%3a" in low_pct or "%253a" in low_pct:
                if "%22" in low_pct or "%2522" in low_pct:
                    out = _sub_urlencoded_scanned(
                        _URLENCODED_QUOTED_HEADER_OPEN_RE, out, val_open_group=2
                    )
                if "digest" in low_pct or "aws4-hmac-sha256" in low_pct or "cookie" in low_pct:
                    out = _sub_urlencoded_multiword_headers(out)
                out = _URLENCODED_HEADER_RE.sub(rf"\1{_REDACTED}", out)
    out = _BASE64_RUN_RE.sub(_redact_base64_match, out)

    # Stage 3: High-entropy & secret-keyed KEY=VALUE assignments.
    if "=" in out:
        out = _sub_env_assignments(out)
    return out


def _partition_obfuscation_for_views(text: str) -> tuple[list[str], list[bool]]:
    """Partition *text* into ``(clean_parts, sep_has_line_break)`` in a single O(N) pass."""
    if text.isascii():
        parts: list[str] = []
        seps_lb: list[bool] = []
        pos = 0
        for m in _OBFUSCATION_RUN_RE.finditer(text):
            parts.append(text[pos : m.start()])
            run = m.group(0)
            non_ansi = _ANSI_ESCAPE_RE.sub("", run) if "\x1b" in run else run
            seps_lb.append(bool(_EXTRA_CONTROL_LINE_BREAKS_RE.search(non_ansi)))
            pos = m.end()
        parts.append(text[pos:])
        return parts, seps_lb

    parts = []
    seps_lb = []
    buf: list[str] = []
    in_obf = False
    cur_has_lb = False
    n = len(text)
    ansi_iter = iter(_ANSI_ESCAPE_RE.finditer(text)) if has_ansi_escape(text) else iter(())
    next_ansi = next(ansi_iter, None)
    i = 0
    while i < n:
        if next_ansi is not None and i == next_ansi.start():
            if not in_obf:
                parts.append("".join(buf))
                buf = []
                in_obf = True
                cur_has_lb = False
            i = next_ansi.end()
            next_ansi = next(ansi_iter, None)
            continue
        ch = text[i]
        i += 1
        if ch in _KEEP_LINE_CONTROLS:
            if in_obf:
                seps_lb.append(cur_has_lb)
                in_obf = False
                cur_has_lb = False
            buf.append(ch)
            continue
        is_lb = ch in _EXTRA_CONTROL_LINE_BREAKS_SET
        o = ord(ch)
        is_obf = (
            is_lb
            or ((o < 32 or o == 127) if o < 128 else False)
            or (
                o >= 128
                and (
                    bool(_OBFUSCATION_CHARS_RE.match(ch))
                    or unicodedata.category(ch) in ("Cf", "Cc")
                )
            )
        )
        if is_obf:
            if not in_obf:
                parts.append("".join(buf))
                buf = []
                in_obf = True
                cur_has_lb = is_lb
            elif is_lb:
                cur_has_lb = True
        else:
            if in_obf:
                seps_lb.append(cur_has_lb)
                in_obf = False
                cur_has_lb = False
            buf.append(ch)
    if in_obf:
        seps_lb.append(cur_has_lb)
    parts.append("".join(buf))
    return parts, seps_lb


def _split_clean_parts_for_views(text: str) -> list[str]:
    """Partition *text* into clean non-obfuscated segments in a single O(N) pass."""
    clean_parts, _ = _partition_obfuscation_for_views(text)
    return clean_parts


def _join_parts_with_seps(clean_parts: list[str], seps: list[str]) -> str:
    interleaved: list[str] = []
    for idx, part in enumerate(clean_parts):
        interleaved.append(part)
        if idx < len(seps) and seps[idx]:
            interleaved.append(seps[idx])
    return "".join(interleaved)


def _extract_redacted_spans(view: str, red_view: str) -> list[tuple[int, int, str]]:
    """Align *view* against *red_view* in O(N) using verbatim non-marker literal anchors."""
    matches = list(_REDACTED_MARKER_SCAN_RE.finditer(red_view))
    if not matches:
        return []
    u_0 = red_view[: matches[0].start()]
    u_m = red_view[matches[-1].end() :]
    end_limit = max(0, len(view) - len(u_m))
    pos = min(len(u_0), end_limit)
    spans: list[tuple[int, int, str]] = []
    for k in range(len(matches) - 1):
        u_next = red_view[matches[k].end() : matches[k + 1].start()]
        marker = matches[k].group(0)
        if not u_next:
            continue
        found = view.find(u_next, pos, end_limit)
        if found == -1:
            found = end_limit
        if found > pos:
            spans.append((pos, found, marker))
        pos = found + len(u_next)
    last_marker = matches[-1].group(0)
    if end_limit > pos:
        spans.append((pos, end_limit, last_marker))
    return spans


def _marker_priority(marker: str) -> int:
    if _REDACTED_PEM in marker:
        return 3
    if _REDACTED_ORPHAN_PEM in marker:
        return 2
    return 1


def _map_view_spans_to_stripped(
    clean_parts: list[str],
    seps: list[str],
    view: str,
    red_view: str,
) -> list[tuple[int, int, str]]:
    """Map redaction intervals from *view* onto ``stripped`` coordinates in O(N)."""
    spans_v = _extract_redacted_spans(view, red_view)
    if not spans_v:
        return []
    if not any(seps):
        return spans_v
    view_to_strip = [0] * (len(view) + 1)
    s_cur = 0
    v_cur = 0
    for idx, part in enumerate(clean_parts):
        for _ in range(len(part)):
            view_to_strip[v_cur] = s_cur
            v_cur += 1
            s_cur += 1
        view_to_strip[v_cur] = s_cur
        if idx < len(seps) and seps[idx]:
            for _ in range(len(seps[idx])):
                v_cur += 1
                view_to_strip[v_cur] = s_cur
    mapped: list[tuple[int, int, str]] = []
    v_len = len(view)
    for va, vb, marker in spans_v:
        sa = view_to_strip[min(va, v_len)]
        sb = view_to_strip[min(vb, v_len)]
        if sb > sa:
            mapped.append((sa, sb, marker))
    return mapped


def _merge_multi_view_redactions(
    clean_parts: list[str],
    sep_has_line_break: list[bool],
    stripped: str,
    changed_views: list[tuple[str, str, list[str]]],
) -> str:
    """Merge redaction intervals from all changed views onto ``stripped`` coordinates in O(N)."""
    combined: list[tuple[int, int, str]] = []
    for view, red_view, seps in changed_views:
        combined.extend(_map_view_spans_to_stripped(clean_parts, seps, view, red_view))

    if not combined:
        return _redact_core(stripped)

    combined.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int, str]] = []
    for a, b, marker in combined:
        if not merged or a > merged[-1][1]:
            merged.append((a, b, marker))
        else:
            prev_a, prev_b, prev_m = merged[-1]
            best_m = marker if _marker_priority(marker) > _marker_priority(prev_m) else prev_m
            merged[-1] = (prev_a, max(prev_b, b), best_m)

    n_strip = len(stripped)
    boundaries_with_space: set[int] = set()
    line_break_positions: list[int] = []
    line_break_set: set[int] = set()
    acc = 0
    for idx, part in enumerate(clean_parts[:-1]):
        acc += len(part)
        if 0 < acc < n_strip:
            if idx < len(sep_has_line_break) and sep_has_line_break[idx]:
                if acc not in line_break_set:
                    line_break_set.add(acc)
                    line_break_positions.append(acc)
            else:
                boundaries_with_space.add(acc)

    out_parts: list[str] = []
    cur = 0
    span_idx = 0
    lb_idx = 0
    n_spans = len(merged)
    n_lb = len(line_break_positions)
    while cur < n_strip or span_idx < n_spans:
        next_span_a = merged[span_idx][0] if span_idx < n_spans else n_strip
        while lb_idx < n_lb and line_break_positions[lb_idx] <= cur:
            lb_idx += 1
        while lb_idx < n_lb and line_break_positions[lb_idx] < next_span_a:
            b_pos = line_break_positions[lb_idx]
            out_parts.append(stripped[cur:b_pos])
            out_parts.append("\n")
            cur = b_pos
            lb_idx += 1
        if cur < next_span_a:
            out_parts.append(stripped[cur:next_span_a])
            cur = next_span_a
        if span_idx < n_spans and cur == merged[span_idx][0]:
            a, b, marker = merged[span_idx]
            if a in line_break_set:
                if out_parts and not out_parts[-1].endswith(("\n", "\r")):
                    out_parts.append("\n")
            elif (
                a in boundaries_with_space
                and out_parts
                and not out_parts[-1].endswith((" ", "\n", "\r", "\t"))
            ):
                out_parts.append(" ")
            out_parts.append(marker)
            cur = b
            if b < n_strip:
                if b in line_break_set:
                    out_parts.append("\n")
                elif b in boundaries_with_space:
                    out_parts.append(" ")
            span_idx += 1

    return _redact_core("".join(out_parts))


def _merge_dual_view_redactions(
    clean_parts: list[str],
    stripped: str,
    redacted_stripped: str,
    spaced: str,
    redacted_spaced: str,
) -> str:
    """Merge redaction intervals from stripped and spaced views in O(N)."""
    sep_count = max(0, len(clean_parts) - 1)
    return _merge_multi_view_redactions(
        clean_parts,
        [False] * sep_count,
        stripped,
        [
            (stripped, redacted_stripped, [""] * sep_count),
            (spaced, redacted_spaced, [" "] * sep_count),
        ],
    )


def _has_obfuscation(text: str) -> bool:
    if has_ansi_escape(text) or bool(_OBFUSCATION_CHARS_RE.search(text)):
        return True
    if text.isascii():
        return False
    return any(
        c not in _KEEP_LINE_CONTROLS and unicodedata.category(c) in ("Cf", "Cc") for c in text
    )


def redact(text: str) -> str:
    """Apply 3-stage linear-time secret redaction to outbound text."""
    if not text:
        return text

    pre = text
    work = text
    if _EXTRA_CONTROL_LINE_BREAKS_RE.search(text):
        pre = _redact_core(text)
        work = _REDACTED_VTAB_GUARD_RE.sub(r"\1\n", pre) if pre != text else text
    if _has_obfuscation(work):
        clean_parts, sep_has_lb = _partition_obfuscation_for_views(work)
        empty_seps = [""] * len(sep_has_lb)
        spaced_seps = ["\n" if lb else " " for lb in sep_has_lb]

        stripped = "".join(clean_parts)
        red_stripped = _redact_core(stripped)
        spaced = _join_parts_with_seps(clean_parts, spaced_seps)
        red_spaced = _redact_core(spaced)

        changed_views: list[tuple[str, str, list[str]]] = []
        if red_stripped != stripped:
            changed_views.append((stripped, red_stripped, empty_seps))
        if red_spaced != spaced:
            changed_views.append((spaced, red_spaced, spaced_seps))

        if any(sep_has_lb):
            ls_seps = ["\n" if lb else "" for lb in sep_has_lb]
            line_stripped = _join_parts_with_seps(clean_parts, ls_seps)
            if line_stripped != stripped and line_stripped != spaced:
                red_ls = _redact_core(line_stripped)
                if red_ls != line_stripped:
                    changed_views.append((line_stripped, red_ls, ls_seps))

        if len(changed_views) == 1:
            return changed_views[0][1]
        if len(changed_views) >= 2:
            return _merge_multi_view_redactions(clean_parts, sep_has_lb, stripped, changed_views)
        return pre if pre != text else _redact_core(text)

    return pre if pre != text else _redact_core(text)


def _last_pem_marker(text: str, prefix: str) -> int:
    """Index of the last *valid* PEM/PGP BEGIN or END marker line, or -1 (strict O(N))."""
    n = len(text)
    cur = 0
    last_valid = -1
    cached_line_stop = -1
    while cur < n:
        m_start, m_close, nxt, cached_line_stop = _find_next_valid_pem_marker_cached(
            text, prefix, cur, n, cached_line_stop
        )
        if m_start == -1:
            break
        last_valid = m_start
        cur = max(m_close, nxt)
    return last_valid


def _scan_key_block_state(
    text: str, initial: BlockOpenType = "none"
) -> tuple[bool, int, BlockOpenType]:
    """Forward O(N) typed PEM/PuTTY block state scanner using monotonic cached cursors.

    Returns ``(closed_initial, initial_close_end, final_open_type)``. Cross-type closers and
    decoy openers inside an already-open block are ignored until the active block closes.
    """
    if (
        initial == "none"
        and _PEM_BEGIN_PREFIX not in text
        and _PEM_END_PREFIX not in text
        and _PUTTY_PREFIX not in text
        and "Private-Lines:" not in text
        and "Private-MAC:" not in text
    ):
        return False, -1, "none"

    state: BlockOpenType = initial
    closed_initial = False
    initial_close_end = -1
    pos = 0
    n = len(text)
    eof_sentinel = n + 1

    pem_b_start, pem_b_close, pem_b_cur, pem_b_line_stop = -2, -2, 0, -1
    pem_e_cur, pem_e_line_stop = 0, -1
    putty_idx, putty_cur = -2, 0
    pl_idx, pl_cur = -2, 0

    while pos < n:
        if state == "pem":
            e_start, e_close, pem_e_cur, pem_e_line_stop = _find_next_valid_pem_marker_cached(
                text, _PEM_END_PREFIX, max(pos, pem_e_cur), n, pem_e_line_stop
            )
            if e_start == -1:
                break
            if initial == "pem" and not closed_initial:
                closed_initial = True
                initial_close_end = e_close
            state = "none"
            pos = e_close
        elif state == "putty":
            mac_idx = _find_line_prefix(text, "Private-MAC:", pos, n)
            if mac_idx == -1:
                break
            mac_end = _putty_mac_end(text, mac_idx, n)
            if initial == "putty" and not closed_initial:
                closed_initial = True
                initial_close_end = mac_end
            state = "none"
            pos = mac_end
        else:
            if pem_b_start != eof_sentinel and pem_b_start < pos:
                fb_s, fb_c, pem_b_cur, pem_b_line_stop = _find_next_valid_pem_marker_cached(
                    text, _PEM_BEGIN_PREFIX, max(pos, pem_b_cur), n, pem_b_line_stop
                )
                pem_b_start = fb_s if fb_s != -1 else eof_sentinel
                pem_b_close = fb_c
            if putty_idx != eof_sentinel and putty_idx < pos:
                fp = _find_line_prefix(text, _PUTTY_PREFIX, max(pos, putty_cur), n)
                if fp == -1:
                    putty_idx = eof_sentinel
                    putty_cur = n
                else:
                    putty_idx = fp
                    putty_cur = fp + len(_PUTTY_PREFIX)
            if pl_idx != eof_sentinel and pl_idx < pos:
                fpl = _find_line_prefix(text, "Private-Lines:", max(pos, pl_cur), n)
                if fpl == -1:
                    pl_idx = eof_sentinel
                    pl_cur = n
                else:
                    pl_idx = fpl
                    pl_cur = fpl + len("Private-Lines:")

            earliest = min(pem_b_start, putty_idx, pl_idx)
            if earliest == eof_sentinel:
                break
            if earliest == pem_b_start:
                state = "pem"
                pos = pem_b_close
            elif earliest == putty_idx:
                state = "putty"
                pos = earliest + len(_PUTTY_PREFIX)
            else:
                state = "putty"
                pos = earliest + len("Private-Lines:")

    return closed_initial, initial_close_end, state


def _build_normalized_view_with_maps(
    text: str,
    *,
    space_ansi: bool,
    preserve_line_breaks: bool,
) -> tuple[str, list[int], list[int]]:
    """Build normalized view plus ``(start_map, end_map)`` into raw *text* in O(N)."""
    chars: list[str] = []
    start_map: list[int] = []
    end_map: list[int] = [0]
    n = len(text)
    ansi_iter = iter(_ANSI_ESCAPE_RE.finditer(text)) if has_ansi_escape(text) else iter(())
    next_ansi = next(ansi_iter, None)
    i = 0
    while i < n:
        if next_ansi is not None and i == next_ansi.start():
            s_idx = i
            j = next_ansi.end()
            next_ansi = next(ansi_iter, None)
            if space_ansi:
                chars.append(" ")
                start_map.append(s_idx)
                end_map.append(j)
            i = j
            continue
        s_idx = i
        ch = text[i]
        i += 1
        if ch in _KEEP_LINE_CONTROLS:
            chars.append(ch)
            start_map.append(s_idx)
            end_map.append(i)
            continue
        if ch in _EXTRA_CONTROL_LINE_BREAKS_SET:
            if preserve_line_breaks:
                chars.append("\n")
                start_map.append(s_idx)
                end_map.append(i)
            elif space_ansi:
                chars.append(" ")
                start_map.append(s_idx)
                end_map.append(i)
            continue
        o = ord(ch)
        is_obf = (
            (o < 32 or o == 127)
            if o < 128
            else (bool(_OBFUSCATION_CHARS_RE.match(ch)) or unicodedata.category(ch) in ("Cf", "Cc"))
        )
        if is_obf:
            if space_ansi:
                chars.append(" ")
                start_map.append(s_idx)
                end_map.append(i)
            continue
        chars.append(ch)
        start_map.append(s_idx)
        end_map.append(i)
    return "".join(chars), start_map, end_map


def _find_carried_closer_end_in_raw(
    raw_text: str,
    carried_type: BlockOpenType,
) -> int:
    """Return exact end offset in *raw_text* of *carried_type*'s closer (consensus), or -1."""
    if carried_type == "none" or not raw_text:
        return -1
    if not _has_obfuscation(raw_text):
        raw_closed, raw_end, _ = _scan_key_block_state(raw_text, carried_type)
        return raw_end if raw_closed and raw_end >= 0 else -1
    candidates: list[int] = []
    seen_views: set[str] = set()
    for space_ansi, preserve_lb in ((False, True), (True, True)):
        view, _s_map, end_map = _build_normalized_view_with_maps(
            raw_text,
            space_ansi=space_ansi,
            preserve_line_breaks=preserve_lb,
        )
        if view in seen_views:
            continue
        seen_views.add(view)
        v_closed, v_end, _ = _scan_key_block_state(view, carried_type)
        if not v_closed or not (0 <= v_end < len(end_map)):
            return -1
        candidates.append(end_map[v_end])
    if not candidates:
        return -1
    lo = min(candidates)
    hi = max(candidates)
    if lo < hi:
        gap = raw_text[lo:hi]
        for probe in (gap, "\n" + gap):
            _, _, gap_open = _scan_key_block_state_normalized(probe, "none")
            if gap_open != "none":
                return lo
    return hi


def _scan_key_block_state_normalized(
    text: str, initial: BlockOpenType = "none"
) -> tuple[bool, int, BlockOpenType]:
    """Normalized PEM/PuTTY block-state scanner.

    Openers scan all 4 views; carried closers scan only ANSI-stripped,
    line-break-preserving views (fail-closed against ANSI/control decoy closers).
    """
    if not _has_obfuscation(text):
        return _scan_key_block_state(text, initial)

    stripped = strip_ansi_and_invisibles(
        text, space_ansi=False, preserve_newlines=True, preserve_line_breaks=False
    )
    line_stripped = strip_ansi_and_invisibles(
        text, space_ansi=False, preserve_newlines=True, preserve_line_breaks=True
    )
    spaced = strip_ansi_and_invisibles(
        text, space_ansi=True, preserve_newlines=True, preserve_line_breaks=True
    )

    if initial == "none":
        distinct_views: list[str] = []
        for candidate_view in (stripped, line_stripped, spaced, text):
            if candidate_view not in distinct_views:
                distinct_views.append(candidate_view)
        for v in distinct_views:
            _, _, open_t = _scan_key_block_state(v, "none")
            if open_t != "none":
                return False, -1, open_t
        return False, -1, "none"

    closer_views: list[str] = []
    for candidate_view in (line_stripped, spaced):
        if candidate_view not in closer_views:
            closer_views.append(candidate_view)

    all_closed = True
    closing_open_type: BlockOpenType = "none"
    for v in closer_views:
        closed_v, _end_v, state_v = _scan_key_block_state(v, initial)
        if not closed_v:
            all_closed = False
            break
        if closing_open_type == "none" and state_v != "none":
            closing_open_type = state_v

    if not all_closed:
        return False, -1, initial

    raw_close_end = _find_carried_closer_end_in_raw(text, initial)
    if raw_close_end == -1:
        return False, -1, initial
    if raw_close_end < len(text):
        _, _, tail_open = _scan_key_block_state_normalized(text[raw_close_end:], "none")
        if tail_open != "none":
            return True, raw_close_end, tail_open
    return True, raw_close_end, closing_open_type


def _pem_state(text: str) -> tuple[bool, bool]:
    """Return ``(has_closer, is_open)`` for the final key block state of *text*."""
    last_end = _last_pem_marker(text, _PEM_END_PREFIX)
    last_mac = _rfind_line_prefix(text, "Private-MAC:")
    has_closer = last_end != -1 or last_mac != -1
    _, _, open_type = _scan_key_block_state(text, "none")
    return has_closer, open_type != "none"


def _scrub_orphan_pem_uncarried(text: str) -> str:
    """Linear O(N) orphan PEM and line-anchored PuTTY tail scrubber using monotonic cursors."""
    out = text
    if _PEM_END_PREFIX in out:
        n = len(out)
        # Collect all valid single-line BEGIN and END PEM markers in one linear O(N) pass.
        events: list[tuple[int, int, str]] = []
        b_cur = 0
        e_cur = 0
        b_line_stop = -1
        e_line_stop = -1
        b_s, b_c, b_cur, b_line_stop = _find_next_valid_pem_marker_cached(
            out, _PEM_BEGIN_PREFIX, 0, n, b_line_stop
        )
        e_s, e_c, e_cur, e_line_stop = _find_next_valid_pem_marker_cached(
            out, _PEM_END_PREFIX, 0, n, e_line_stop
        )
        while b_s != -1 or e_s != -1:
            if b_s != -1 and (e_s == -1 or b_s < e_s):
                events.append((b_s, b_c, "BEGIN"))
                b_s, b_c, b_cur, b_line_stop = _find_next_valid_pem_marker_cached(
                    out, _PEM_BEGIN_PREFIX, max(b_c, b_cur), n, b_line_stop
                )
            else:
                events.append((e_s, e_c, "END"))
                e_s, e_c, e_cur, e_line_stop = _find_next_valid_pem_marker_cached(
                    out, _PEM_END_PREFIX, max(e_c, e_cur), n, e_line_stop
                )

        # Pair BEGIN..END on a stack to identify unmatched orphan END markers and valid pairs.
        open_stack: list[tuple[int, int]] = []
        matched_blocks: list[tuple[int, int]] = []
        unmatched_ends: list[tuple[int, int]] = []
        for s_idx, c_idx, kind in events:
            if kind == "BEGIN":
                open_stack.append((s_idx, c_idx))
            elif open_stack:
                b_start, _ = open_stack.pop()
                matched_blocks.append((b_start, c_idx))
            else:
                unmatched_ends.append((s_idx, c_idx))

        matched_blocks.sort()
        parts: list[str] = []
        pos = 0
        mb_idx = 0
        n_mb = len(matched_blocks)

        for _ue_start, ue_close in unmatched_ends:
            # Redact orphan bytes inside [pos, ue_close), preserving any complete inner BEGIN..END
            # blocks so redact() turns those into [REDACTED_PEM_PRIVATE_KEY].
            while mb_idx < n_mb and matched_blocks[mb_idx][1] <= ue_close:
                b_start, b_end = matched_blocks[mb_idx]
                if b_start >= pos:
                    if b_start > pos:
                        sep = out[b_start - 1] if out[b_start - 1] in _ALL_LINE_BREAKS_SET else ""
                        parts.append(_REDACTED_ORPHAN_PEM + sep)
                    parts.append(out[b_start:b_end])
                    pos = b_end
                mb_idx += 1
            if ue_close > pos:
                parts.append(_REDACTED_ORPHAN_PEM)
                pos = ue_close

        # Also check matched BEGIN..END blocks for preceding headless PEM armor/base64 tails.
        scan_pos = pos
        while mb_idx < n_mb:
            b_start, b_end = matched_blocks[mb_idx]
            if b_start > scan_pos:
                gap = out[scan_pos:b_start]
                m_hint = _ORPHAN_PEM_BODY_HINT_RE.search(gap)
                if m_hint is not None and b_start >= pos:
                    hint_start = scan_pos + m_hint.start()
                    safe_lead = out[pos:hint_start]
                    sep = out[b_start - 1] if out[b_start - 1] in _ALL_LINE_BREAKS_SET else ""
                    parts.append(safe_lead)
                    parts.append(_REDACTED_ORPHAN_PEM + sep)
                    parts.append(out[b_start:b_end])
                    pos = b_end
            scan_pos = max(scan_pos, b_end)
            mb_idx += 1

        if parts:
            parts.append(out[pos:])
            out = "".join(parts)

    if _REDACTED_PEM in out:
        rp_parts: list[str] = []
        rp_pos = 0
        rp_scan = 0
        rp_len = len(_REDACTED_PEM)
        while True:
            rp_idx = out.find(_REDACTED_PEM, rp_scan)
            if rp_idx == -1:
                break
            if rp_idx > rp_scan:
                gap = out[rp_scan:rp_idx]
                m_hint = _ORPHAN_PEM_BODY_HINT_RE.search(gap)
                if m_hint is not None:
                    hint_start = rp_scan + m_hint.start()
                    safe_lead = out[rp_pos:hint_start]
                    sep = out[rp_idx - 1] if out[rp_idx - 1] in _ALL_LINE_BREAKS_SET else ""
                    rp_parts.append(safe_lead)
                    rp_parts.append(_REDACTED_ORPHAN_PEM + sep)
                    rp_parts.append(_REDACTED_PEM)
                    rp_pos = rp_idx + rp_len
            rp_scan = rp_idx + rp_len
        if rp_parts:
            rp_parts.append(out[rp_pos:])
            out = "".join(rp_parts)

    if "Private-MAC:" in out or "Private-Lines:" in out:
        n = len(out)
        eof_sentinel = n + 1
        putty_cur = 0
        pl_cur = 0
        mac_cur = 0
        pem_cur = 0
        pem_line_stop = -1

        next_putty = _find_line_prefix(out, _PUTTY_PREFIX, 0, n)
        if next_putty == -1:
            next_putty = eof_sentinel
        else:
            putty_cur = next_putty + len(_PUTTY_PREFIX)

        next_pl = _find_line_prefix(out, "Private-Lines:", 0, n)
        if next_pl == -1:
            next_pl = eof_sentinel
        else:
            pl_cur = next_pl + len("Private-Lines:")

        next_mac = _find_line_prefix(out, "Private-MAC:", 0, n)
        if next_mac == -1:
            next_mac = eof_sentinel
        else:
            mac_cur = next_mac + len("Private-MAC:")

        if "Private-Lines:" in out and _PEM_BEGIN_PREFIX in out:
            pb_s, pb_c, pem_cur, pem_line_stop = _find_next_valid_pem_marker_cached(
                out, _PEM_BEGIN_PREFIX, 0, n, pem_line_stop
            )
            next_pem = pb_s if pb_s != -1 else eof_sentinel
        else:
            pb_c = -1
            next_pem = eof_sentinel

        open_putty_start: int | None = None
        open_putty_has_pl = False
        orphan_pl_start: int | None = None
        floor_pos = 0
        spans: list[tuple[int, int, str]] = []

        while True:
            earliest = min(next_putty, next_pl, next_mac, next_pem)
            if earliest == eof_sentinel:
                break

            if earliest == next_putty:
                idx = next_putty
                nxt = _find_line_prefix(
                    out, _PUTTY_PREFIX, max(putty_cur, idx + len(_PUTTY_PREFIX)), n
                )
                if nxt == -1:
                    next_putty = eof_sentinel
                else:
                    next_putty = nxt
                    putty_cur = nxt + len(_PUTTY_PREFIX)

                if orphan_pl_start is not None and orphan_pl_start < idx:
                    spans.append((orphan_pl_start, idx, _REDACTED_ORPHAN_PEM + "\n"))
                    orphan_pl_start = None
                elif open_putty_start is not None and open_putty_has_pl and open_putty_start < idx:
                    spans.append((open_putty_start, idx, _REDACTED_ORPHAN_PEM + "\n"))
                open_putty_start = idx
                open_putty_has_pl = False

            elif earliest == next_pem:
                idx = next_pem
                cur_pb_c = pb_c
                pb_s2, pb_c2, pem_cur, pem_line_stop = _find_next_valid_pem_marker_cached(
                    out, _PEM_BEGIN_PREFIX, max(pem_cur, cur_pb_c), n, pem_line_stop
                )
                next_pem = pb_s2 if pb_s2 != -1 else eof_sentinel
                pb_c = pb_c2

                if orphan_pl_start is not None and orphan_pl_start < idx:
                    spans.append((orphan_pl_start, idx, _REDACTED_ORPHAN_PEM + "\n"))
                    orphan_pl_start = None
                    floor_pos = cur_pb_c
                elif open_putty_start is not None and open_putty_has_pl and open_putty_start < idx:
                    spans.append((open_putty_start, idx, _REDACTED_ORPHAN_PEM + "\n"))
                    open_putty_start = None
                    open_putty_has_pl = False
                    floor_pos = cur_pb_c

            elif earliest == next_pl:
                idx = next_pl
                nxt = _find_line_prefix(
                    out, "Private-Lines:", max(pl_cur, idx + len("Private-Lines:")), n
                )
                if nxt == -1:
                    next_pl = eof_sentinel
                else:
                    next_pl = nxt
                    pl_cur = nxt + len("Private-Lines:")

                if open_putty_start is not None:
                    open_putty_has_pl = True
                elif orphan_pl_start is None:
                    orphan_pl_start = idx

            else:
                idx = next_mac
                mac_end = _putty_mac_end(out, idx, n)
                nxt = _find_line_prefix(out, "Private-MAC:", max(mac_cur, mac_end), n)
                if nxt == -1:
                    next_mac = eof_sentinel
                else:
                    next_mac = nxt
                    mac_cur = nxt + len("Private-MAC:")

                after_nl = (
                    _next_line_start(out, mac_end, n)
                    if mac_end < n and out[mac_end] in _ALL_LINE_BREAKS_SET
                    else mac_end
                )

                if orphan_pl_start is not None:
                    spans.append((orphan_pl_start, mac_end, _REDACTED_ORPHAN_PEM))
                    orphan_pl_start = None
                    floor_pos = after_nl
                elif open_putty_start is not None:
                    open_putty_start = None
                    open_putty_has_pl = False
                    floor_pos = after_nl
                else:
                    spans.append((floor_pos, mac_end, _REDACTED_ORPHAN_PEM))
                    floor_pos = after_nl

        if orphan_pl_start is not None:
            spans.append((orphan_pl_start, n, _REDACTED_ORPHAN_PEM))
        elif open_putty_start is not None and open_putty_has_pl:
            spans.append((open_putty_start, n, _REDACTED_ORPHAN_PEM))

        if spans:
            putty_parts: list[str] = []
            cur = 0
            for sp_a, sp_b, repl in spans:
                if sp_a >= cur and sp_b > sp_a:
                    putty_parts.append(out[cur:sp_a])
                    putty_parts.append(repl)
                    cur = sp_b
            putty_parts.append(out[cur:])
            out = "".join(putty_parts)

    return out


def scrub_orphan_pem(
    text: str,
    *,
    carried_open_type: BlockOpenType = "none",
) -> str:
    """Scrub orphan PEM/PuTTY private key tails in strict linear O(N) time.

    When *carried_open_type* is ``"pem"`` or ``"putty"``, offset 0 through the first matching
    closer type is unconditionally redacted (ignoring any decoy intervening ``BEGIN`` or
    ``PuTTY-User-Key-File-`` openers), and remaining trailing text is scrubbed with ``"none"``.
    """
    if carried_open_type not in ("none", "pem", "putty"):
        raise ValueError(f"Invalid carried_open_type: {carried_open_type!r}")
    if not text:
        return text
    if carried_open_type == "pem":
        e_start, e_close, _ = _find_next_valid_pem_marker(text, _PEM_END_PREFIX, 0, len(text))
        if e_start == -1:
            return _REDACTED_ORPHAN_PEM
        return _REDACTED_ORPHAN_PEM + _scrub_orphan_pem_uncarried(text[e_close:])
    if carried_open_type == "putty":
        mac_idx = _find_line_prefix(text, "Private-MAC:", 0, len(text))
        if mac_idx == -1:
            return _REDACTED_ORPHAN_PEM
        mac_end = _putty_mac_end(text, mac_idx, len(text))
        return _REDACTED_ORPHAN_PEM + _scrub_orphan_pem_uncarried(text[mac_end:])
    return _scrub_orphan_pem_uncarried(text)


def _scrub_unclosed_quoted_json(text: str) -> str:
    """Redact unclosed JSON and mixed-quote Python dict credential values in O(N)."""
    if '"' not in text and "'" not in text:
        return text
    parts: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = _UNCLOSED_QUOTED_CRED_OPEN_RE.search(text, search_from)
        if m is None:
            break
        val_quote = m.group(2)
        body = m.end()
        close = _find_plain_close(text, body, val_quote)
        if close != -1:
            if text[body:close] == _REDACTED:
                search_from = close + 1
                continue
            parts.append(text[pos:body])
            parts.append(_REDACTED)
            pos = close
            search_from = close + 1
            continue
        end = _line_end(text, body)
        if end == body or text[body:end] == _REDACTED:
            search_from = max(end, body + 1)
            continue
        parts.append(text[pos:body])
        parts.append(_REDACTED)
        pos = search_from = end
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _find_multi_escaped_close(text: str, pos: int, open_delim: str, stop: int) -> int:
    """Find closing ``\\+"``/``\\+'`` matching *open_delim* before *stop*, or -1."""
    quote_ch = open_delim[-1]
    bs_need = len(open_delim) - 1
    cur = pos
    while cur < stop:
        ch = text[cur]
        if ch == "\\":
            j = cur
            while j < stop and text[j] == "\\":
                j += 1
            run = j - cur
            if j < stop and text[j] == quote_ch:
                if bs_need == 1:
                    if run % 4 == 1:
                        return j - 1
                elif run == bs_need:
                    return cur
                cur = j + 1
            else:
                cur = j
            continue
        cur += 1
    return -1


def _scrub_unclosed_multi_escaped_json(text: str) -> str:
    """Redact unclosed or partially redacted multi-backslash-escaped JSON creds in O(N)."""
    if '\\"' not in text and "\\'" not in text:
        return text
    parts: list[str] = []
    pos = 0
    search_from = 0
    while True:
        m = _UNCLOSED_MULTI_ESCAPED_CRED_RE.search(text, search_from)
        if m is None:
            break
        open_delim = m.group(2)
        body = m.end()
        end = _line_end(text, body)
        close = _find_multi_escaped_close(text, body, open_delim, end)
        if close != -1:
            if text[body:close] == _REDACTED:
                search_from = close + len(open_delim)
                continue
            parts.append(text[pos:body])
            parts.append(_REDACTED)
            pos = close
            search_from = close + len(open_delim)
            continue
        if end == body or text[body:end] == _REDACTED:
            search_from = max(end, body + 1)
            continue
        parts.append(text[pos:body])
        parts.append(_REDACTED)
        pos = search_from = end
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _scrub_unclosed_urlencoded_json(text: str) -> str:
    """Redact unclosed or whitespace-split URL-encoded JSON credentials to EOL in O(N)."""
    return _sub_urlencoded_scanned(
        _URLENCODED_JSON_CRED_OPEN_RE,
        text,
        val_open_group=3,
        stop_on_token_delim=False,
    )


def _scrub_unclosed_quoted_env(text: str) -> str:
    """Redact unclosed quoted/multi-escaped KEY=VALUE assignments (collapsing partial tails)."""
    if "=" not in text or ('"' not in text and "'" not in text):
        return text
    parts: list[str] = []
    pos = 0
    search_from = 0
    n = len(text)
    while True:
        m = _ENV_ASSIGN_RE.search(text, search_from)
        if m is None:
            break
        vstart = m.end()
        if vstart >= n:
            break
        quote = ""
        val_pos = vstart
        if text[vstart] == "\\":
            j = vstart
            while j < n and text[j] == "\\":
                j += 1
            if j < n and text[j] in ('"', "'"):
                quote = text[vstart : j + 1]
                val_pos = j + 1
                end_line = _line_end(text, val_pos)
                if _find_multi_escaped_close(text, val_pos, quote, end_line) != -1:
                    search_from = val_pos
                    continue
            else:
                search_from = j
                continue
        elif text[vstart] in ('"', "'"):
            if _find_plain_close(text, vstart + 1, text[vstart]) != -1:
                search_from = vstart + 1
                continue
            quote = text[vstart]
            val_pos = vstart + 1
        else:
            search_from = vstart + 1
            continue

        end = _line_end(text, val_pos)
        raw_val = text[val_pos:end]
        key_name = m.group(2)
        min_len = (
            _ENV_MIN_SECRET_VALUE_LEN if _has_secret_key_token(key_name) else _ENV_MIN_VALUE_LEN
        )
        if len(raw_val) < min_len or raw_val == _REDACTED:
            search_from = max(end, val_pos + 1)
            continue
        if _redact_env_value(m.group(1), key_name, quote, raw_val, closing_quote="") is None:
            search_from = max(end, val_pos + 1)
            continue
        parts.append(text[pos : m.start()])
        parts.append(f"{m.group(1)}{quote}{_REDACTED}")
        pos = search_from = end
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _run_unclosed_scanners(out: str) -> str:
    res = _scrub_unclosed_quoted_json(out)
    res = _scrub_unclosed_multi_escaped_json(res)
    res = _scrub_unclosed_urlencoded_json(res)
    res = _scrub_unclosed_quoted_env(res)
    if _PEM_BEGIN_PREFIX in res:
        res = _PARTIAL_PEM_TAIL_RE.sub(_REDACTED_ORPHAN_PEM, res)
    return res


def redact_unclosed_secrets(text: str) -> str:
    """Canonical linear-time scrubber for both complete and unclosed/truncated secrets."""
    if not text:
        return text

    pre = text
    work = text
    if _EXTRA_CONTROL_LINE_BREAKS_RE.search(text):
        pre = _run_unclosed_scanners(_redact_core(text))
        work = _REDACTED_VTAB_GUARD_RE.sub(r"\1\n", pre) if pre != text else text
    if _has_obfuscation(work):
        clean_parts, sep_has_lb = _partition_obfuscation_for_views(work)
        empty_seps = [""] * len(sep_has_lb)
        spaced_seps = ["\n" if lb else " " for lb in sep_has_lb]

        stripped = "".join(clean_parts)
        red_stripped = _run_unclosed_scanners(_redact_core(stripped))
        spaced = _join_parts_with_seps(clean_parts, spaced_seps)
        red_spaced = _run_unclosed_scanners(_redact_core(spaced))

        changed_views: list[tuple[str, str, list[str]]] = []
        if red_stripped != stripped:
            changed_views.append((stripped, red_stripped, empty_seps))
        if red_spaced != spaced:
            changed_views.append((spaced, red_spaced, spaced_seps))

        if any(sep_has_lb):
            ls_seps = ["\n" if lb else "" for lb in sep_has_lb]
            line_stripped = _join_parts_with_seps(clean_parts, ls_seps)
            if line_stripped != stripped and line_stripped != spaced:
                red_ls = _run_unclosed_scanners(_redact_core(line_stripped))
                if red_ls != line_stripped:
                    changed_views.append((line_stripped, red_ls, ls_seps))

        if len(changed_views) == 1:
            return changed_views[0][1]
        if len(changed_views) >= 2:
            return _run_unclosed_scanners(
                _merge_multi_view_redactions(clean_parts, sep_has_lb, stripped, changed_views)
            )
        return pre if pre != text else _run_unclosed_scanners(_redact_core(text))

    return pre if pre != text else _run_unclosed_scanners(_redact_core(text))


async def redact_unclosed_secrets_async(text: str) -> str:
    """Async wrapper offloading ``redact_unclosed_secrets`` to a worker thread above 4 KiB."""
    if len(text) > _ASYNC_REDACT_OFFLOAD_CHARS:
        return await asyncio.to_thread(redact_unclosed_secrets, text)
    return redact_unclosed_secrets(text)


def contains_unredacted_secret(text: str) -> bool:
    """Return True if *text* contains any secret that ``redact_unclosed_secrets()`` scrubs."""
    if not text:
        return False
    return redact_unclosed_secrets(text) != text


def _rfind_line_break_end(text: str, limit: int) -> int:
    """Return index right after the last line break ending at or before *limit + 1*, or -1."""
    idx = min(limit, len(text) - 1)
    while idx >= 0:
        ch = text[idx]
        if ch in _ALL_LINE_BREAKS_SET:
            if ch == "\r" and idx + 1 < len(text) and text[idx + 1] == "\n":
                if idx + 2 <= limit + 1:
                    return idx + 2
                idx -= 1
                continue
            return idx + 1
        idx -= 1
    return -1


_PARTIAL_YAML_HEADER_PREFIX_RE = re.compile(
    rf"(?i)^[ \t-]*(?:['\"])?{_CRED_KEY_NAMES}(?:['\"])?[ \t]*:$"
)
_YAML_BLOCK_INDICATOR_PREFIX_RE = re.compile(
    rf"(?i){_LINE_START_ANCHOR}([ \t-]*)(?:['\"])?{_CRED_KEY_NAMES}(?:['\"])?[ \t]*:[ \t]*"
    r"([|>](?:[+-][0-9]?|[0-9][+-]?)?)"
)
_YAML_BLOCK_INDICATOR_TAIL_RE = re.compile(
    rf"^[|>](?:[+-][0-9]?|[0-9][+-]?)?[ \t]*(?:#[^{_LINE_BREAK_CLASS}]*)?$"
)
_YAML_BLOCK_INDICATOR_COMMENT_PREFIX_RE = re.compile(r"^[|>](?:[+-][0-9]?|[0-9][+-]?)?[ \t]*#")
_TRAILING_TOKEN_DELIMS = frozenset(" \t,;(&?")


def _extract_partial_yaml_key_indent(raw_line: str) -> int | None:
    """If *raw_line* is ``[ \\t-]*<cred_key>:[ \\t]*``, return its YAML key indent, else None."""
    views = (
        (
            strip_ansi_and_invisibles(
                raw_line, space_ansi=False, preserve_newlines=True, preserve_line_breaks=True
            ),
            strip_ansi_and_invisibles(
                raw_line, space_ansi=True, preserve_newlines=True, preserve_line_breaks=True
            ),
        )
        if _has_obfuscation(raw_line)
        else (raw_line,)
    )
    for cand in views:
        if _LINE_BREAK_RE.search(cand) is None:
            lead_ws = len(cand) - len(cand.lstrip(" \t"))
            rest = cand[lead_ws:].rstrip(" \t")
            if _PARTIAL_YAML_HEADER_PREFIX_RE.fullmatch(rest) is not None:
                return lead_ws
    return None


def _matches_dangling_secret_prefix(text: str) -> bool:
    """Check raw and normalized tails of *text* for a dangling secret key/header prefix."""
    candidates = [text[-512:] if len(text) > 512 else text]
    if _has_obfuscation(text):
        for space_mode in (False, True):
            norm = strip_ansi_and_invisibles(
                text,
                space_ansi=space_mode,
                preserve_newlines=True,
                preserve_line_breaks=True,
            )
            candidates.append(norm[-512:])
    return any(_DANGLING_SECRET_PREFIX_RE.search(c.rstrip(" \t")) is not None for c in candidates)


def _replace_trailing_token_with_redacted(scrubbed: str) -> str:
    """Replace only the trailing raw token in *scrubbed* without touching earlier redactions."""
    trimmed = scrubbed.rstrip(" \t")
    if trimmed.endswith((_REDACTED, _REDACTED_PEM, _REDACTED_ORPHAN_PEM)):
        return scrubbed
    last_marker_end = 0
    for m in _REDACTED_MARKER_SCAN_RE.finditer(trimmed):
        last_marker_end = m.end()
    delim_idx = -1
    for i in range(len(trimmed) - 1, last_marker_end - 1, -1):
        if trimmed[i] in _TRAILING_TOKEN_DELIMS:
            delim_idx = i
            break
    repl_start = max(delim_idx + 1, last_marker_end)
    return f"{trimmed[:repl_start]}{_REDACTED}"


def _find_split_opener_in_buf(buf: str, cut: int) -> tuple[int, int, str, int | None] | None:
    """Scan FULL *buf* to check if *cut* splits any PEM/PuTTY opener or YAML block header.

    Returns ``(raw_start, raw_end, kind, yaml_indent)`` where ``kind`` is ``"pem"``,
    ``"pem_end"``, ``"putty"``, or ``"yaml"`` when ``raw_start < cut < raw_end``, else None.
    """
    views: list[tuple[str, list[int] | None, list[int] | None]] = [(buf, None, None)]
    if _has_obfuscation(buf):
        seen = {buf}
        for space_ansi, preserve_lb in ((False, False), (False, True), (True, True)):
            v_str, s_map, e_map = _build_normalized_view_with_maps(
                buf, space_ansi=space_ansi, preserve_line_breaks=preserve_lb
            )
            if v_str not in seen:
                seen.add(v_str)
                views.append((v_str, s_map, e_map))

    best: tuple[int, int, str, int | None] | None = None

    def _consider(
        cand_start: int,
        cand_end: int,
        kind: str,
        y_indent: int | None = None,
    ) -> None:
        nonlocal best
        if cand_start < cut < cand_end and (best is None or cand_start < best[0]):
            best = (cand_start, cand_end, kind, y_indent)

    for v_text, cur_s_map, cur_e_map in views:
        v_len = len(v_text)
        if v_len == 0:
            continue

        def _raw_bounds(
            vs: int,
            ve: int,
            _sm: list[int] | None = cur_s_map,
            _em: list[int] | None = cur_e_map,
        ) -> tuple[int, int]:
            rs = vs if _sm is None else (_sm[vs] if vs < len(_sm) else len(buf))
            re_end = ve if _em is None else (_em[ve] if ve < len(_em) else len(buf))
            return rs, re_end

        # 1. Valid PEM BEGIN and PEM END markers
        for pfx, kind in ((_PEM_BEGIN_PREFIX, "pem"), (_PEM_END_PREFIX, "pem_end")):
            if pfx in v_text:
                cur = 0
                l_stop = -1
                while cur < v_len:
                    ms, mc, nxt, l_stop = _find_next_valid_pem_marker_cached(
                        v_text, pfx, cur, v_len, l_stop
                    )
                    if ms == -1:
                        break
                    rs, re_end = _raw_bounds(ms, mc)
                    if rs >= cut:
                        break
                    _consider(rs, re_end, kind)
                    cur = max(mc, nxt)

        # 2. Partial PEM BEGIN tail at the end of line 1
        v_line1_end = _line_bound(v_text, 0, v_len)
        v_line1 = v_text[:v_line1_end]
        if "-----" in v_line1:
            m_part = _PARTIAL_PEM_TAIL_RE.search(v_line1)
            if m_part is not None and m_part.end() == len(v_line1):
                rs, re_end = _raw_bounds(m_part.start(), m_part.end())
                _consider(rs, max(re_end, len(buf) if v_line1_end == v_len else re_end), "pem")
            idx_d = v_line1.rfind("-----")
            if idx_d != -1:
                tail_d = v_line1[idx_d:]
                if "-----BEGIN ".startswith(tail_d) or tail_d.startswith("-----BEGIN"):
                    rs, re_end = _raw_bounds(idx_d, len(v_line1))
                    _consider(
                        rs,
                        max(re_end, len(buf) if v_line1_end == v_len else re_end),
                        "pem",
                    )
            idx_b = v_line1.rfind("-----BEGIN")
            if idx_b != -1 and idx_b != idx_d:
                close_d = v_line1.find("-----", idx_b + 5)
                if close_d == -1 or v_line1[idx_b : close_d + 5].endswith(_PEM_SUFFIXES):
                    rs, re_end = _raw_bounds(idx_b, len(v_line1))
                    _consider(
                        rs,
                        max(re_end, len(buf) if v_line1_end == v_len else re_end),
                        "pem",
                    )

        # 3. PuTTY openers
        for pfx in (_PUTTY_PREFIX, "Private-Lines:"):
            if pfx in v_text:
                cur = 0
                while cur < v_len:
                    vs = _find_line_prefix(v_text, pfx, cur, v_len)
                    if vs == -1:
                        break
                    v_le = _line_bound(v_text, vs, v_len)
                    rs, re_marker = _raw_bounds(vs, min(v_len, vs + len(pfx)))
                    _, re_line = _raw_bounds(vs, v_le)
                    if rs >= cut:
                        break
                    _consider(rs, re_line if rs > 0 else re_marker, "putty")
                    cur = vs + len(pfx)

        # 4. YAML block scalar header on line 1 when cut splits before/inside block indicator
        if (
            ":" in v_line1
            and ("|" in v_line1 or ">" in v_line1)
            and _YAML_BLOCK_CRED_RE.fullmatch(v_line1) is not None
        ):
            m_ind = _YAML_BLOCK_INDICATOR_PREFIX_RE.match(v_line1)
            if m_ind is not None:
                lead = m_ind.group(1)
                y_indent = len(lead) - len(lead.lstrip(" \t"))
                rs, re_ind = _raw_bounds(0, m_ind.end())
                _consider(rs, re_ind, "yaml", y_indent)

    return best


class StreamingRedactor:
    """Rolling-window streaming redactor preventing raw secret leakage across chunk boundaries."""

    def __init__(self, *, tail_chars: int = 512, max_buffer_chars: int = 16384) -> None:
        self._tail_chars = max(64, tail_chars)
        self._max_buffer_chars = max(self._tail_chars * 2, max_buffer_chars)
        self._buf = ""
        self._open_block_type: BlockOpenType = "none"
        self._in_unclosed_line = False
        self._putty_mac_line_open = False
        self._unclosed_line_tail_stripped = ""
        self._unclosed_line_tail_spaced = ""
        self._unclosed_yaml_rem = ""
        self._unclosed_yaml_key_indent: int | None = None
        self._yaml_block_indent: int | None = None
        self._yaml_block_emitted_marker = False

    @property
    def _in_pem(self) -> bool:
        return self._open_block_type != "none"

    @_in_pem.setter
    def _in_pem(self, value: bool) -> None:
        if not value:
            self._open_block_type = "none"
        elif self._open_block_type == "none":
            self._open_block_type = "pem"

    def _scan_discarded_unclosed_line(self, skipped: str, *, line_finished: bool) -> None:
        """Scan discarded unclosed-line bytes so inline PEM/PuTTY/YAML openers always latch."""
        if skipped and _has_obfuscation(skipped):
            skipped_stripped = strip_ansi_and_invisibles(
                skipped,
                space_ansi=False,
                preserve_newlines=True,
                preserve_line_breaks=True,
            )
            skipped_spaced = re.sub(
                r" {2,}",
                " ",
                strip_ansi_and_invisibles(
                    skipped,
                    space_ansi=True,
                    preserve_newlines=True,
                    preserve_line_breaks=True,
                ),
            )
        else:
            skipped_stripped = skipped
            skipped_spaced = skipped

        combined_stripped = self._unclosed_line_tail_stripped + skipped_stripped
        combined_spaced = self._unclosed_line_tail_spaced + skipped_spaced
        if combined_stripped or combined_spaced:
            while self._open_block_type != "none" and (combined_stripped or combined_spaced):
                open_t = self._open_block_type
                end_s = _find_carried_closer_end_in_raw(combined_stripped, open_t)
                if end_s == -1:
                    break
                if combined_spaced != combined_stripped:
                    end_p = _find_carried_closer_end_in_raw(combined_spaced, open_t)
                    if end_p == -1:
                        break
                    combined_spaced = combined_spaced[end_p:]
                else:
                    combined_spaced = combined_stripped[end_s:]
                combined_stripped = combined_stripped[end_s:]
                self._open_block_type = "none"
                if open_t in ("putty", "pem"):
                    self._putty_mac_line_open = True
            if self._open_block_type == "none":
                for view_cand in (combined_stripped, combined_spaced):
                    if not view_cand:
                        continue
                    scan_cand = (
                        f"Private-MAC: {view_cand}" if self._putty_mac_line_open else view_cand
                    )
                    _, _, next_open = _scan_key_block_state_normalized(scan_cand, "none")
                    if next_open != "none":
                        self._open_block_type = next_open
                        break
            if combined_stripped:
                self._update_new_yaml_block_state(combined_stripped)
            if self._yaml_block_indent is None and combined_spaced != combined_stripped:
                self._update_new_yaml_block_state(combined_spaced)
            if line_finished:
                self._in_unclosed_line = False

        if self._unclosed_yaml_key_indent is not None:
            yaml_rem = (self._unclosed_yaml_rem + skipped_stripped).strip(" \t")
            rems = (
                (yaml_rem,)
                if yaml_rem or combined_spaced == combined_stripped
                else (
                    yaml_rem,
                    combined_spaced.strip(" \t"),
                )
            )
            if line_finished:
                if any(_YAML_BLOCK_INDICATOR_TAIL_RE.fullmatch(r) is not None for r in rems):
                    self._yaml_block_indent = self._unclosed_yaml_key_indent
                    self._yaml_block_emitted_marker = False
                self._unclosed_yaml_key_indent = None
                self._unclosed_yaml_rem = ""
            elif rems[0]:
                if any(_YAML_BLOCK_INDICATOR_COMMENT_PREFIX_RE.match(r) is not None for r in rems):
                    self._yaml_block_indent = self._unclosed_yaml_key_indent
                    self._yaml_block_emitted_marker = False
                    self._unclosed_yaml_key_indent = None
                    self._unclosed_yaml_rem = ""
                else:
                    rem_stripped = rems[0].rstrip(" \t")
                    if len(rem_stripped) > 32:
                        self._unclosed_yaml_key_indent = None
                        self._unclosed_yaml_rem = ""
                    else:
                        self._unclosed_yaml_rem = yaml_rem[-1024:]

        if line_finished:
            self._unclosed_line_tail_stripped = ""
            self._unclosed_line_tail_spaced = ""
            self._unclosed_yaml_rem = ""
            self._unclosed_yaml_key_indent = None
            self._putty_mac_line_open = False
        else:
            b_idx_s = combined_stripped.rfind("-----BEGIN")
            if b_idx_s != -1:
                if len(combined_stripped) - b_idx_s > self._max_buffer_chars:
                    if self._open_block_type == "none":
                        self._open_block_type = "pem"
                    self._unclosed_line_tail_stripped = ""
                else:
                    self._unclosed_line_tail_stripped = combined_stripped[b_idx_s:]
            else:
                self._unclosed_line_tail_stripped = combined_stripped[-1024:]

            collapsed_spaced = re.sub(r" {2,}", " ", combined_spaced)
            b_idx_p = collapsed_spaced.rfind("-----BEGIN")
            if b_idx_p != -1:
                if len(collapsed_spaced) - b_idx_p > self._max_buffer_chars:
                    if self._open_block_type == "none":
                        self._open_block_type = "pem"
                    self._unclosed_line_tail_spaced = ""
                else:
                    self._unclosed_line_tail_spaced = collapsed_spaced[b_idx_p:]
            else:
                self._unclosed_line_tail_spaced = collapsed_spaced[-1024:]

    def _consume_carried_yaml_block(self, text: str) -> str:
        """Consume leading lines belonging to an active carried YAML credential block scalar."""
        if self._yaml_block_indent is None or not text:
            return text
        key_indent = self._yaml_block_indent
        out_parts: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m_br = _LINE_BREAK_RE.search(text, pos)
            has_nl = m_br is not None
            line_end = m_br.start() if m_br is not None else n
            next_pos = _next_line_start(text, line_end, n) if has_nl else n
            raw_line = text[pos:line_end]
            line = (
                strip_ansi_and_invisibles(
                    raw_line,
                    space_ansi=False,
                    preserve_newlines=True,
                    preserve_line_breaks=True,
                )
                if _has_obfuscation(raw_line)
                else raw_line
            )
            if not line.strip():
                if pos == 0 and not raw_line and has_nl and not self._yaml_block_emitted_marker:
                    out_parts.append(text[line_end:next_pos])
                pos = next_pos
                continue
            indent = len(line) - len(line.lstrip(" \t"))
            if indent > key_indent:
                if not self._yaml_block_emitted_marker:
                    suffix = text[line_end:next_pos] if has_nl else ""
                    out_parts.append(" " * (key_indent + 2) + _REDACTED + suffix)
                    self._yaml_block_emitted_marker = True
                if not has_nl:
                    self._in_unclosed_line = True
                pos = next_pos
                continue
            self._yaml_block_indent = None
            self._yaml_block_emitted_marker = False
            out_parts.append(text[pos:])
            return "".join(out_parts)
        return "".join(out_parts)

    def _update_new_yaml_block_state(self, raw_segment: str) -> None:
        """Track if *raw_segment* ends inside an open credential YAML block scalar."""
        active_indent: int | None = None
        saw_body_line = False
        last_had_break = True
        pos = 0
        n = len(raw_segment)
        while pos < n:
            m_br = _LINE_BREAK_RE.search(raw_segment, pos)
            has_break = m_br is not None
            line_end = m_br.start() if m_br is not None else n
            raw_line = raw_segment[pos:line_end]
            pos = _next_line_start(raw_segment, line_end, n) if has_break else n
            last_had_break = has_break
            has_obf = _has_obfuscation(raw_line)
            clean_line = (
                strip_ansi_and_invisibles(
                    raw_line,
                    space_ansi=False,
                    preserve_newlines=True,
                    preserve_line_breaks=True,
                )
                if has_obf
                else raw_line
            )
            if active_indent is not None:
                if not clean_line.strip():
                    continue
                indent = len(clean_line) - len(clean_line.lstrip(" \t"))
                if indent > active_indent:
                    saw_body_line = True
                    continue
                active_indent = None
                saw_body_line = False
            m = _YAML_BLOCK_CRED_RE.fullmatch(clean_line)
            if m is None and has_obf:
                spaced_line = strip_ansi_and_invisibles(
                    raw_line,
                    space_ansi=True,
                    preserve_newlines=True,
                    preserve_line_breaks=True,
                )
                m = _YAML_BLOCK_CRED_RE.fullmatch(spaced_line)
            if m is not None:
                lead = m.group(1)
                active_indent = len(lead) - len(lead.lstrip(" \t"))
                saw_body_line = False
        if active_indent is not None:
            self._yaml_block_indent = active_indent
            self._yaml_block_emitted_marker = saw_body_line
            if not last_had_break:
                self._in_unclosed_line = True

    def feed(self, chunk: str) -> str:
        """Append *chunk* and return any safely redacted prefix ready for emission."""
        if not chunk:
            return ""
        self._buf += chunk
        resumed_after_unclosed = False

        if self._in_unclosed_line:
            m_br = _LINE_BREAK_RE.search(self._buf)
            if m_br is None:
                self._scan_discarded_unclosed_line(self._buf, line_finished=False)
                self._buf = ""
                return ""
            skipped = self._buf[: m_br.start()]
            self._buf = self._buf[m_br.start() :]
            self._in_unclosed_line = False
            self._scan_discarded_unclosed_line(skipped, line_finished=True)
            resumed_after_unclosed = True

        if self._putty_mac_line_open:
            m_br_pm = _LINE_BREAK_RE.search(self._buf)
            lead_pm = self._buf[: m_br_pm.start()] if m_br_pm is not None else self._buf
            if lead_pm and self._open_block_type == "none":
                _, _, pm_open = _scan_key_block_state_normalized(f"Private-MAC: {lead_pm}", "none")
                if pm_open != "none":
                    self._open_block_type = pm_open
            if m_br_pm is not None:
                self._putty_mac_line_open = False

        if len(self._buf) <= self._tail_chars:
            return ""

        _, _, buf_open_type = _scan_key_block_state_normalized(self._buf, self._open_block_type)
        if buf_open_type != "none" and len(self._buf) < self._max_buffer_chars:
            return ""

        limit = len(self._buf) - self._tail_chars
        cut = _rfind_line_break_end(self._buf, limit)
        forced_non_nl_cut = False
        moved_opener: tuple[int, int, str, int | None] | None = None
        if cut == -1:
            if len(self._buf) < self._max_buffer_chars:
                return ""
            forced_non_nl_cut = True
            cut = self._buf.rfind(" ", 0, limit + 1)
            if cut <= 0:
                cut = limit
            split_info = _find_split_opener_in_buf(self._buf, cut)
            if split_info is not None:
                op_start, op_end, op_kind, op_yaml_indent = split_info
                if op_start > 0:
                    cut = op_start
                    moved_opener = split_info
                else:
                    if len(self._buf) < self._max_buffer_chars * 2:
                        return ""
                    if op_kind in ("pem", "putty"):
                        self._open_block_type = "pem" if op_kind == "pem" else "putty"
                        if op_end < len(self._buf):
                            self._buf = self._buf[op_end:]
                        else:
                            self._buf = ""
                            self._in_unclosed_line = True
                        return _REDACTED_ORPHAN_PEM
                    if op_kind == "pem_end":
                        if op_end < len(self._buf):
                            tail_after_end = self._buf[op_end:]
                            _, _, self._open_block_type = _scan_key_block_state_normalized(
                                "\n" + tail_after_end, "none"
                            )
                            self._buf = tail_after_end
                        else:
                            self._buf = ""
                            self._in_unclosed_line = True
                        return _REDACTED_ORPHAN_PEM
                    if op_kind == "yaml" and op_yaml_indent is not None:
                        self._yaml_block_indent = op_yaml_indent
                        self._yaml_block_emitted_marker = False
                        self._in_unclosed_line = True
                        self._buf = self._buf[min(op_end, len(self._buf)) :]
                        return _REDACTED

        prefix = self._buf[:cut]
        self._buf = self._buf[cut:]

        if self._yaml_block_indent is not None:
            prefix = self._consume_carried_yaml_block(prefix)
            if not prefix:
                return ""

        carried_type = self._open_block_type
        carried_prefix_marker = ""
        raw_for_span = prefix
        if carried_type != "none":
            raw_close_end = _find_carried_closer_end_in_raw(prefix, carried_type)
            if raw_close_end == -1:
                return _REDACTED_ORPHAN_PEM
            raw_tail = prefix[raw_close_end:]
            _, _, self._open_block_type = _scan_key_block_state_normalized(raw_tail, "none")
            self._update_new_yaml_block_state(raw_tail)
            if forced_non_nl_cut and carried_type == "putty":
                if _LINE_BREAK_RE.search(raw_tail) is None:
                    self._putty_mac_line_open = True
                if raw_tail == "":
                    self._in_unclosed_line = True
            scrubbed_tail = redact_unclosed_secrets(
                scrub_orphan_pem(raw_tail, carried_open_type="none")
            )
            scrubbed = _REDACTED_ORPHAN_PEM + scrubbed_tail
            carried_prefix_marker = _REDACTED_ORPHAN_PEM
            raw_for_span = raw_tail
            raw_compare_scrubbed = scrubbed_tail
        else:
            _, _, self._open_block_type = _scan_key_block_state_normalized(prefix, "none")
            self._update_new_yaml_block_state(prefix)
            scrubbed = redact_unclosed_secrets(prefix)
            raw_compare_scrubbed = scrubbed

        if forced_non_nl_cut and self._open_block_type == "none":
            # Check if raw_for_span is a partial YAML block header prefix before |2- in self._buf
            if not resumed_after_unclosed and self._yaml_block_indent is None:
                partial_y_indent = _extract_partial_yaml_key_indent(raw_for_span)
                if partial_y_indent is not None:
                    self._unclosed_yaml_key_indent = partial_y_indent

            # Unconditionally check for straddling key openers across raw_for_span + self._buf
            _, _, span_open = _scan_key_block_state_normalized(raw_for_span + self._buf, "none")
            _, _, buf_only_open = _scan_key_block_state_normalized(self._buf, "none")
            if span_open != "none" and buf_only_open == "none":
                self._open_block_type = span_open

            if not self._in_unclosed_line:
                if raw_compare_scrubbed != raw_for_span and raw_compare_scrubbed.rstrip(
                    " \t"
                ).endswith((_REDACTED, _REDACTED_PEM, _REDACTED_ORPHAN_PEM)):
                    self._in_unclosed_line = True
                elif _matches_dangling_secret_prefix(raw_for_span):
                    self._in_unclosed_line = True
                    if not scrubbed.rstrip(" \t").endswith(
                        (_REDACTED, _REDACTED_PEM, _REDACTED_ORPHAN_PEM)
                    ):
                        sep = "" if scrubbed.endswith((" ", "\t", ":", "=", '"', "'")) else " "
                        scrubbed = f"{scrubbed}{sep}{_REDACTED}"
                elif self._buf and moved_opener is None:
                    joined_red = redact_unclosed_secrets(raw_for_span + self._buf)
                    split_red = raw_compare_scrubbed + redact_unclosed_secrets(self._buf)
                    norm_joined = strip_ansi_and_invisibles(
                        joined_red,
                        space_ansi=False,
                        preserve_newlines=True,
                        preserve_line_breaks=True,
                    )
                    norm_split = strip_ansi_and_invisibles(
                        split_red,
                        space_ansi=False,
                        preserve_newlines=True,
                        preserve_line_breaks=True,
                    )
                    if norm_joined != norm_split:
                        self._in_unclosed_line = True
                        if self._open_block_type == "none":
                            replaced_tail = _replace_trailing_token_with_redacted(
                                raw_compare_scrubbed
                            )
                            scrubbed = f"{carried_prefix_marker}{replaced_tail}"

            # If cut was moved right before a key opener that stays open through self._buf,
            # consume that opener at index 0 now so self._open_block_type latches immediately.
            if (
                moved_opener is not None
                and self._open_block_type == "none"
                and moved_opener[2] in ("pem", "putty")
                and buf_only_open != "none"
            ):
                op_len = moved_opener[1] - moved_opener[0]
                if 0 < op_len <= len(self._buf):
                    self._buf = self._buf[op_len:]
                    self._open_block_type = buf_only_open
                    if not self._in_unclosed_line and not scrubbed.rstrip(" \t").endswith(
                        (_REDACTED, _REDACTED_PEM, _REDACTED_ORPHAN_PEM)
                    ):
                        scrubbed = f"{scrubbed}{_REDACTED_PEM}"

        return scrubbed

    def flush(self) -> str:
        """Redact and return all remaining buffered text."""
        if self._in_unclosed_line:
            m_br = _LINE_BREAK_RE.search(self._buf)
            self._in_unclosed_line = False
            if m_br is None:
                self._scan_discarded_unclosed_line(self._buf, line_finished=True)
                self._buf = ""
                self._open_block_type = "none"
                self._yaml_block_indent = None
                self._yaml_block_emitted_marker = False
                return ""
            skipped = self._buf[: m_br.start()]
            self._buf = self._buf[m_br.start() :]
            self._scan_discarded_unclosed_line(skipped, line_finished=True)

        if self._putty_mac_line_open:
            m_br_pm = _LINE_BREAK_RE.search(self._buf)
            lead_pm = self._buf[: m_br_pm.start()] if m_br_pm is not None else self._buf
            if lead_pm and self._open_block_type == "none":
                _, _, pm_open = _scan_key_block_state_normalized(f"Private-MAC: {lead_pm}", "none")
                if pm_open != "none":
                    self._open_block_type = pm_open
            self._putty_mac_line_open = False

        if not self._buf:
            self._open_block_type = "none"
            self._unclosed_line_tail_stripped = ""
            self._unclosed_line_tail_spaced = ""
            self._unclosed_yaml_rem = ""
            self._unclosed_yaml_key_indent = None
            self._yaml_block_indent = None
            self._yaml_block_emitted_marker = False
            return ""

        buf = self._buf
        self._buf = ""
        if self._yaml_block_indent is not None:
            buf = self._consume_carried_yaml_block(buf)
            self._yaml_block_indent = None
            self._yaml_block_emitted_marker = False
            self._in_unclosed_line = False
            if not buf:
                self._open_block_type = "none"
                return ""

        if self._open_block_type != "none":
            carried_type = self._open_block_type
            self._open_block_type = "none"
            raw_close_end = _find_carried_closer_end_in_raw(buf, carried_type)
            if raw_close_end == -1:
                return _REDACTED_ORPHAN_PEM
            raw_tail = buf[raw_close_end:]
            return _REDACTED_ORPHAN_PEM + redact_unclosed_secrets(
                scrub_orphan_pem(raw_tail, carried_open_type="none")
            )
        return redact_unclosed_secrets(buf)
