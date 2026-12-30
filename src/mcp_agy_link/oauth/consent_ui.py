"""Responsive 375px mobile-first OAuth 2.1 consent page (`GET /oauth/authorize`)."""

from __future__ import annotations

import html
import re
import unicodedata
import urllib.parse

from mcp_agy_link.assets import icon_svg_markup
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE

CONSENT_CSP_HEADER = (
    "default-src 'none'; "
    "img-src 'self' data:; "
    "style-src 'unsafe-inline'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)

_SAFE_CSP_NETLOC_RE = re.compile(r"^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?$")
_GOOGLE_OAUTH_REDIRECT_HOST_RE = re.compile(
    r"^oauth-redirect(?:-[a-z0-9-]+)?\.googleusercontent\.com$"
)
_GOOGLE_CALLBACK_CHAIN_ORIGINS: tuple[str, ...] = (
    "https://myaccount.google.com",
    "https://gemini.google.com",
    "https://accounts.google.com",
    "https://vertexaisearch.cloud.google.com",
)


def build_consent_csp_header(
    redirect_uri: str | None = None,
    *,
    issuer: str | None = None,
) -> str:
    """Build strict consent CSP header including validated ``redirect_uri`` in ``form-action``.

    Under W3C CSP3 and Chromium Blink, ``form-action`` governs not only the initial
    ``<form method="post" action="/oauth/authorize">`` submission target, it also governs
    EVERY ``302 Found`` hop in the post-submission redirect chain! When Google Account
    Linking receives ``302 -> https://oauth-redirect.googleusercontent.com/r/...``,
    Google's endpoint responds with a second ``302`` hop back to
    ``https://myaccount.google.com/...`` / ``https://gemini.google.com/...``. Including
    the client's validated ``redirect_uri`` origin (plus Google's downstream account-linking
    origins when ``redirect_uri`` is a Google ``oauth-redirect*.googleusercontent.com`` URI)
    unblocks the complete multi-hop OAuth 2.1 callback chain cleanly.
    """
    if not redirect_uri:
        return CONSENT_CSP_HEADER
    if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in redirect_uri):
        return CONSENT_CSP_HEADER
    try:
        parsed = urllib.parse.urlsplit(redirect_uri.strip())
    except ValueError:
        return CONSENT_CSP_HEADER
    scheme = parsed.scheme.lower()
    if (
        scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
    ):
        return CONSENT_CSP_HEADER
    try:
        port = parsed.port
    except ValueError:
        return CONSENT_CSP_HEADER
    host = (parsed.hostname or "").lower()
    if not host:
        return CONSENT_CSP_HEADER
    host_tok = f"[{host}]" if ":" in host else host
    netloc = f"{host_tok}:{port}" if port is not None else host_tok
    if not _SAFE_CSP_NETLOC_RE.fullmatch(netloc):
        return CONSENT_CSP_HEADER
    redirect_origin = f"{scheme}://{netloc}"
    clean_issuer = issuer.strip().rstrip("/").lower() if issuer else ""
    extra_origins: list[str] = []
    if redirect_origin != clean_issuer:
        extra_origins.append(redirect_origin)
    if scheme == "https" and (
        _GOOGLE_OAUTH_REDIRECT_HOST_RE.fullmatch(host)
        or host in ("gemini.google.com", "vertexaisearch.cloud.google.com")
    ):
        for g_orig in _GOOGLE_CALLBACK_CHAIN_ORIGINS:
            if g_orig not in extra_origins and g_orig != clean_issuer:
                extra_origins.append(g_orig)
    if not extra_origins:
        return CONSENT_CSP_HEADER
    joined = " ".join(extra_origins)
    return (
        "default-src 'none'; "
        "img-src 'self' data:; "
        "style-src 'unsafe-inline'; "
        f"form-action 'self' {joined}; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    )


_CONSENT_CSS = """
:root {
  color-scheme: light dark;
  --bg-canvas: #F1F5F9;
  --bg-card: #FFFFFF;
  --bg-subtle: #F8FAFC;
  --bg-input: #FFFFFF;
  --text-primary: #0F172A;
  --text-secondary: #334155;
  --text-muted: #475569;
  --border-subtle: #CBD5E1;
  --border-strong: #64748B;
  --accent-primary: #0369A1;
  --accent-primary-hover: #075985;
  --btn-primary-text: #FFFFFF;
  --focus-ring: #0284C7;
  --badge-cool-bg: #E0F2FE;
  --badge-cool-text: #075985;
  --badge-cool-border: #7DD3FC;
  --badge-amber-bg: #FEF3C7;
  --badge-amber-text: #92400E;
  --badge-amber-border: #D97706;
  --card-amber-bg: #FFFBEB;
  --card-amber-border: #D97706;
  --card-amber-text: #451A03;
  --btn-secondary-bg: #FFFFFF;
  --btn-secondary-hover: #F1F5F9;
  --btn-secondary-text: #0F172A;
  --btn-secondary-border: #64748B;
  --shadow-card: 0 8px 24px rgba(15, 23, 42, 0.08);
  --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg-canvas: #020617;
    --bg-card: #0F172A;
    --bg-subtle: #1E293B;
    --bg-input: #020617;
    --text-primary: #F8FAFC;
    --text-secondary: #E2E8F0;
    --text-muted: #CBD5E1;
    --border-subtle: #334155;
    --border-strong: #64748B;
    --accent-primary: #38BDF8;
    --accent-primary-hover: #7DD3FC;
    --btn-primary-text: #0F172A;
    --focus-ring: #38BDF8;
    --badge-cool-bg: #0C4A6E;
    --badge-cool-text: #E0F2FE;
    --badge-cool-border: #0284C7;
    --badge-amber-bg: #451A03;
    --badge-amber-text: #FDE68A;
    --badge-amber-border: #F59E0B;
    --card-amber-bg: #291A06;
    --card-amber-border: #F59E0B;
    --card-amber-text: #FEF3C7;
    --btn-secondary-bg: #1E293B;
    --btn-secondary-hover: #334155;
    --btn-secondary-text: #F8FAFC;
    --btn-secondary-border: #64748B;
    --shadow-card: 0 12px 32px rgba(0, 0, 0, 0.5);
  }
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  width: 100%;
  max-width: 100%;
  overflow-x: hidden;
  background: var(--bg-canvas);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 16px;
  line-height: 1.5;
}
body {
  min-height: 100dvh;
  padding: 12px;
  display: flex;
  flex-direction: column;
  justify-content: flex-start;
}
.consent-card {
  width: 100%;
  max-width: 480px;
  margin: 0 auto;
  padding: 18px 16px;
  background: var(--bg-card);
  border: 1px solid var(--border-subtle);
  border-radius: 16px;
  box-shadow: var(--shadow-card);
  min-width: 0;
}
.brand-header {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
  min-width: 0;
}
.brand-icon {
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  display: inline-flex;
}
.brand-icon svg {
  width: 44px;
  height: 44px;
  display: block;
}
.header-text { min-width: 0; }
.eyebrow {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}
.client-title {
  margin: 2px 0 0;
  font-size: 1.1875rem;
  line-height: 1.25;
  font-weight: 700;
  color: var(--text-primary);
  overflow-wrap: anywhere;
  word-break: break-word;
}
.context-box {
  margin: 0 0 14px;
  padding: 10px 12px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: 12px;
  display: grid;
  gap: 6px;
  min-width: 0;
}
.meta-row { display: grid; gap: 2px; min-width: 0; }
.meta-row dt {
  font-size: 0.75rem;
  font-weight: 700;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.meta-row dd {
  margin: 0;
  font-size: 0.875rem;
  color: var(--text-primary);
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.redirect-uri {
  font-family: var(--font-mono);
  font-size: 0.8125rem;
  color: var(--text-secondary);
  line-height: 1.35;
}
.folder-pill {
  display: inline-block;
  max-width: 100%;
  font-family: var(--font-mono);
  font-size: 0.8125rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--badge-cool-bg);
  color: var(--badge-cool-text);
  border: 1px solid var(--badge-cool-border);
  overflow-wrap: anywhere;
}
.field-group { margin-bottom: 14px; }
.field-label {
  display: block;
  font-size: 0.9375rem;
  font-weight: 600;
  color: var(--text-primary);
  margin-bottom: 6px;
}
.pairing-input {
  width: 100%;
  min-height: 48px;
  padding: 10px 14px;
  font-family: var(--font-mono);
  font-size: 1.125rem;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-align: center;
  text-transform: uppercase;
  color: var(--text-primary);
  background: var(--bg-input);
  border: 2px solid var(--border-strong);
  border-radius: 10px;
}
.pairing-input:focus-visible {
  outline: 3px solid var(--focus-ring);
  outline-offset: 2px;
  border-color: var(--focus-ring);
}
.field-hint {
  margin: 5px 0 0;
  font-size: 0.8125rem;
  color: var(--text-muted);
}
.scope-stack {
  display: grid;
  gap: 10px;
  margin-bottom: 16px;
  min-width: 0;
}
.scope-card {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  width: 100%;
  min-height: 58px;
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-strong);
  cursor: pointer;
  min-width: 0;
}
.scope-card-locked { cursor: default; }
.scope-card-yolo {
  background: var(--card-amber-bg);
  border: 1.5px solid var(--card-amber-border);
}
.scope-card-yolo .scope-text { color: var(--card-amber-text); }
.scope-card:focus-within {
  outline: 3px solid var(--focus-ring);
  outline-offset: 2px;
}
.scope-checkbox {
  width: 22px;
  height: 22px;
  min-width: 22px;
  min-height: 22px;
  margin: 2px 0 0;
  accent-color: var(--accent-primary);
}
.scope-card-yolo .scope-checkbox { accent-color: var(--card-amber-border); }
.scope-body {
  display: grid;
  gap: 4px;
  min-width: 0;
}
.scope-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.scope-badge {
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 700;
  line-height: 1.2;
  padding: 3px 8px;
  border-radius: 999px;
}
.badge-cool {
  background: var(--badge-cool-bg);
  color: var(--badge-cool-text);
  border: 1px solid var(--badge-cool-border);
}
.badge-amber {
  background: var(--badge-amber-bg);
  color: var(--badge-amber-text);
  border: 1.5px solid var(--badge-amber-border);
}
.scope-text {
  font-size: 0.875rem;
  line-height: 1.4;
  color: var(--text-primary);
  overflow-wrap: anywhere;
}
.actions {
  display: flex;
  flex-direction: row-reverse;
  gap: 10px;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 0;
  min-height: 48px;
  padding: 12px 16px;
  font-family: var(--font-sans);
  font-size: 1rem;
  font-weight: 700;
  border-radius: 10px;
  cursor: pointer;
}
.btn-primary {
  flex: 1.25;
  background: var(--accent-primary);
  color: var(--btn-primary-text);
  border: 2px solid var(--accent-primary);
}
.btn-primary:hover {
  background: var(--accent-primary-hover);
  border-color: var(--accent-primary-hover);
}
.btn-secondary {
  flex: 1;
  background: var(--btn-secondary-bg);
  color: var(--btn-secondary-text);
  border: 1.5px solid var(--btn-secondary-border);
}
.btn-secondary:hover { background: var(--btn-secondary-hover); }
.btn:focus-visible {
  outline: 3px solid var(--focus-ring);
  outline-offset: 2px;
}
@media (min-width: 520px) {
  body {
    padding: 24px 16px;
    justify-content: center;
  }
  .consent-card {
    max-width: 520px;
    padding: 26px 28px;
  }
  .actions { gap: 12px; }
}
""".strip()


def _strip_unsafe_unicode(value: str) -> str:
    """Strip Unicode control (Cc) and format/bidi (Cf) characters from UI strings."""
    return "".join(ch for ch in value if unicodedata.category(ch) not in ("Cc", "Cf"))


def render_consent_page(
    *,
    client_name: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str | None,
    resource: str,
    csrf_token: str,
    allow_yolo: bool,
    scope: str = "",
    default_dir_name: str = "default workspace",
) -> str:
    """Render self-contained, CSP-hardened 375px mobile OAuth 2.1 consent HTML."""
    esc_name = html.escape(_strip_unsafe_unicode(client_name), quote=True)
    esc_cid = html.escape(_strip_unsafe_unicode(client_id), quote=True)
    esc_redir = html.escape(_strip_unsafe_unicode(redirect_uri), quote=True)
    esc_cc = html.escape(_strip_unsafe_unicode(code_challenge), quote=True)
    esc_res = html.escape(_strip_unsafe_unicode(resource), quote=True)
    esc_csrf = html.escape(_strip_unsafe_unicode(csrf_token), quote=True)
    esc_folder = html.escape(_strip_unsafe_unicode(default_dir_name), quote=True)

    state_input = (
        '<input type="hidden" name="state" '
        f'value="{html.escape(_strip_unsafe_unicode(state), quote=True)}">'
        if state is not None
        else ""
    )
    scope_input = (
        '<input type="hidden" name="scope" '
        f'value="{html.escape(_strip_unsafe_unicode(scope), quote=True)}">'
        if scope
        else ""
    )

    yolo_card = (
        '<label class="scope-card scope-card-yolo">'
        f'<input class="scope-checkbox" type="checkbox" name="scope_yolo" '
        f'value="{YOLO_SCOPE}">'
        '<span class="scope-body">'
        '<span class="scope-top">'
        '<span class="scope-badge badge-amber">Re-Approved Every Launch</span>'
        "</span>"
        '<span class="scope-text">'
        "<strong>Pathway 2 - YOLO Mode (agy:yolo):</strong> "
        "Full execution, re-approved on every launch"
        "</span>"
        "</span>"
        "</label>"
        if allow_yolo
        else ""
    )

    svg_inline = icon_svg_markup()

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<link rel="icon" href="/favicon.ico" sizes="48x48">'
        '<link rel="icon" href="/icon.svg" type="image/svg+xml">'
        '<link rel="apple-touch-icon" href="/apple-touch-icon.png">'
        f"<title>Link {esc_name} - mcp-agy-link</title>"
        f"<style>{_CONSENT_CSS}</style>"
        "</head><body>"
        '<main class="consent-card">'
        '<header class="brand-header">'
        f'<span class="brand-icon">{svg_inline}</span>'
        '<div class="header-text">'
        '<div class="eyebrow">mcp-agy-link - OAuth 2.1</div>'
        f'<h1 class="client-title">Authorize {esc_name}</h1>'
        "</div>"
        "</header>"
        '<dl class="context-box" aria-label="Authorization request details">'
        '<div class="meta-row"><dt>Client</dt>'
        f"<dd>{esc_name}</dd></div>"
        '<div class="meta-row"><dt>Default Folder</dt>'
        f'<dd><code class="folder-pill">{esc_folder}</code></dd></div>'
        '<div class="meta-row"><dt>Redirect URI</dt>'
        f'<dd class="redirect-uri">{esc_redir}</dd></div>'
        "</dl>"
        '<form method="post" action="/oauth/authorize">'
        f'<input type="hidden" name="csrf_token" value="{esc_csrf}">'
        f'<input type="hidden" name="client_id" value="{esc_cid}">'
        f'<input type="hidden" name="redirect_uri" value="{esc_redir}">'
        f'<input type="hidden" name="code_challenge" value="{esc_cc}">'
        '<input type="hidden" name="code_challenge_method" value="S256">'
        f'<input type="hidden" name="resource" value="{esc_res}">'
        f"{state_input}"
        f"{scope_input}"
        '<div class="field-group">'
        '<label class="field-label" for="pairing-code">One-Time Pairing Code</label>'
        '<input class="pairing-input" id="pairing-code" type="text" name="pairing_code" '
        'required maxlength="16" placeholder="XXXX-XXXX" autocomplete="one-time-code" '
        'autocapitalize="characters" spellcheck="false" inputmode="text" '
        'aria-describedby="pairing-hint">'
        '<p class="field-hint" id="pairing-hint">'
        "Enter the 8-character code printed by <code>mcp-agy-link pair</code>."
        "</p>"
        "</div>"
        '<div class="scope-stack">'
        '<label class="scope-card scope-card-read scope-card-locked">'
        f'<input class="scope-checkbox" type="checkbox" name="scope_read" '
        f'value="{READ_SCOPE}" checked disabled>'
        '<span class="scope-body">'
        '<span class="scope-top">'
        '<span class="scope-badge badge-cool">Low Permissions - Required</span>'
        "</span>"
        '<span class="scope-text">'
        "<strong>Pathway 1 - Low Permissions (agy:read):</strong> "
        "Hands-free planning, brain search, and quota"
        "</span>"
        "</span>"
        "</label>"
        f"{yolo_card}"
        "</div>"
        '<div class="actions">'
        '<button class="btn btn-primary" type="submit" name="decision" value="approve">'
        "Approve"
        "</button>"
        '<button class="btn btn-secondary" type="submit" name="decision" value="deny" '
        "formnovalidate>"
        "Deny"
        "</button>"
        "</div>"
        "</form>"
        "</main>"
        "</body></html>"
    )
