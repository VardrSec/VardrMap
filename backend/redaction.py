"""Centralized secret redaction for evidence, logs, and API responses.

Evidence is the most dangerous data this platform holds: a captured request that
proves a vulnerability usually also contains the credential used to reach it.
That credential belongs to someone else's production system, and a report is
read by more people than the engagement team.

Redaction happens **on write**, not on render. Storing a raw `Authorization`
header and stripping it in the serializer means one forgotten code path — a log
line, an export, a debug endpoint, an error message — leaks it. What is never
stored cannot leak from a path nobody remembered.

Structure is preserved deliberately. `Authorization: Bearer [REDACTED]` still
proves the request was authenticated, which is often the point of the evidence;
replacing the whole line would destroy the finding it supports.
"""
from __future__ import annotations

import re

PLACEHOLDER = "[REDACTED]"

# Header names whose entire value is a secret.
SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-session-token",
        "api-key",
        "auth-token",
        "session",
    }
)

# JSON/form keys whose value is a secret regardless of nesting.
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "client_secret",
        "private_key",
        "session_id",
        "sessionid",
        "authorization",
        "credential",
        "credentials",
        "otp",
        "mfa_code",
    }
)

_HEADER_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9\-_]+)\s*:\s*(?P<value>.+)$", re.MULTILINE
)

# key="value" / key: value / key=value in JSON, forms, and query strings.
#
# Two patterns rather than one. A *quoted* value runs to its closing quote and
# may contain anything — spaces, commas, punctuation. An earlier single pattern
# excluded those characters from the value class, so `{"password": "hunter 2"}`
# and `{"api_key": "sk_live_abcd,efgh"}` were stored verbatim: the match ended
# at the space or comma and the redaction never fired. Passphrases contain
# spaces and keys contain punctuation, so those were ordinary secrets, not
# exotic ones.
_KEYED_QUOTED = re.compile(
    r"(?P<key>\"?[A-Za-z0-9_\-]+\"?)\s*(?P<sep>[:=])\s*(?P<quote>[\"'])(?P<value>(?:[^\"'\\]|\\.)*)(?P=quote)"
)

# Unquoted values run to a structural delimiter or end of line. The value must
# not *start* with a quote — that case belongs to _KEYED_QUOTED, which runs
# first, and matching it here again would chew through the placeholder it just
# inserted and corrupt the surrounding JSON. Spaces are
# deliberately *inside* the value: `password: my long passphrase` is one secret,
# and stopping at the first space would leak all but the first word. Redacting a
# few trailing words of prose is a cost worth paying against that.
_KEYED_BARE = re.compile(
    r"(?P<key>\"?[A-Za-z0-9_\-]+\"?)\s*(?P<sep>[:=])\s*"
    r"(?P<value>[^\"'\s&;,}\]\r\n][^&;,}\]\r\n]*)"
)

# Credentials embedded in a URL: scheme://user:pass@host
_URL_CREDENTIALS = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*://)(?P<userinfo>[^/\s@]+)@")

# High-entropy bearer-ish tokens that appear without a key name.
_BEARER = re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9\-._~+/=]{8,}")

# JWTs are recognisable by shape even when the surrounding key is unknown.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b")


def _normalize_secret_key(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "")


_NORMALIZED_HEADERS = frozenset(map(_normalize_secret_key, SENSITIVE_HEADERS))
_NORMALIZED_KEYS = _NORMALIZED_HEADERS | frozenset(map(_normalize_secret_key, SENSITIVE_KEYS))


def _redact_header_line(match: re.Match) -> str:
    name = match.group("name")
    if _normalize_secret_key(name) in _NORMALIZED_HEADERS:
        return f"{name}: {PLACEHOLDER}"
    return match.group(0)


def _sub_quoted(keys: frozenset[str]):
    def _apply(match: re.Match) -> str:
        if _normalize_secret_key(match.group("key").strip("\"'")) in keys:
            quote = match.group("quote")
            return f"{match.group('key')}{match.group('sep')}{quote}{PLACEHOLDER}{quote}"
        return match.group(0)

    return _apply


def _sub_bare(keys: frozenset[str]):
    def _apply(match: re.Match) -> str:
        if _normalize_secret_key(match.group("key").strip("\"'")) in keys:
            return f"{match.group('key')}{match.group('sep')}{PLACEHOLDER}"
        return match.group(0)

    return _apply


def redact_text(value: str | None, extra_keys: frozenset[str] | None = None) -> str:
    """Strip secrets from free text — an HTTP exchange, terminal output, a note.

    Order matters. Header lines are handled before generic key/value matching,
    because `Cookie: a=1; b=2` must lose the whole value rather than have each
    pair matched individually and mostly survive.
    """
    if not value:
        return ""

    text = _HEADER_LINE.sub(_redact_header_line, value)

    keys = _NORMALIZED_KEYS | frozenset(map(_normalize_secret_key, extra_keys or ()))
    # Quoted first: a quoted value owns everything up to its closing quote, so
    # matching it before the bare pattern keeps spaces and commas inside the
    # secret rather than letting the value end early.
    text = _KEYED_QUOTED.sub(_sub_quoted(keys), text)
    text = _KEYED_BARE.sub(_sub_bare(keys), text)

    text = _URL_CREDENTIALS.sub(rf"\g<scheme>{PLACEHOLDER}@", text)
    text = _JWT.sub(PLACEHOLDER, text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} {PLACEHOLDER}", text)
    return text


def redact_mapping(data: dict, extra_keys: frozenset[str] | None = None) -> dict:
    """Recursively redact a decoded structure — headers dict, JSON body, params."""
    keys = _NORMALIZED_KEYS | frozenset(map(_normalize_secret_key, extra_keys or ()))

    def _walk(node):
        if isinstance(node, dict):
            return {
                k: (
                    PLACEHOLDER
                    if isinstance(k, str) and _normalize_secret_key(k) in keys
                    else _walk(v)
                )
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, str):
            return redact_text(node, extra_keys)
        return node

    return _walk(data)


def contains_obvious_secret(value: str | None) -> bool:
    """True when text still looks like it holds a credential.

    Used as a guard in tests and as a last-resort check before evidence is
    returned. Not a substitute for redaction — a detector that misses is
    expected; a redactor that misses is a bug.
    """
    if not value:
        return False
    return bool(_JWT.search(value) or _BEARER.search(value) or _URL_CREDENTIALS.search(value))


def case_snapshot(case: dict) -> dict:
    """Informational derivative, never credentials, an exact original or replay authority."""
    from urllib.parse import urlsplit, urlunsplit

    removed: list[str] = []
    anonymous: list[tuple[str, ...]] = []

    def walk(value, path=()):
        if len(path) > 10:
            removed.append(".".join(path))
            return PLACEHOLDER
        if isinstance(value, list):
            return [walk(item, (*path, str(i))) for i, item in enumerate(value)]
        if not isinstance(value, dict):
            return value
        result = {}
        for key, item in value.items():
            location = (*path, str(key))
            credential_keys = {"type", "header", "value", "value_env", "value_keychain"}
            if (
                str(key).lower() == "credential"
                and isinstance(item, dict)
                and item.get("type") == "static_header"
                and set(item) <= credential_keys
                and all(item.get(field) in (None, "") for field in credential_keys - {"type"})
            ):
                anonymous.append(location)
                result[key] = {"type": "static_header"}
                continue
            if "credential" in str(key).lower() and item in (None, "", {}, []):
                continue  # Known empty credentials do not need replacement inputs.
            sensitive = any(
                part in str(key).lower()
                for part in ("credential", "header", "body", "query", "params")
            )
            if sensitive and item not in (None, "", {}, []):
                removed.append(".".join(location))
                result[key] = PLACEHOLDER
            elif str(key).lower().endswith("url") and isinstance(item, str):
                try:
                    original = urlsplit(item)
                    clean = urlunsplit(
                        (original.scheme, original.netloc.rsplit("@", 1)[-1], original.path, "", "")
                    )
                    sanitized = redact_text(clean)
                    if (
                        "@" in original.netloc
                        or original.query
                        or original.fragment
                        or sanitized != clean
                    ):
                        removed.append(".".join(location))
                    result[key] = sanitized
                except ValueError:
                    removed.append(".".join(location))
                    result[key] = PLACEHOLDER
            else:
                result[key] = walk(item, location)
        return result

    safe = redact_mapping(walk(case))
    for location in anonymous:
        parent = safe
        for key in location[:-1]:
            if isinstance(parent, dict):
                parent = parent.get(key)
            elif isinstance(parent, list) and key.isdigit() and int(key) < len(parent):
                parent = parent[int(key)]
            else:
                parent = None
                break
        if isinstance(parent, dict):
            parent[location[-1]] = {"type": "static_header"}  # Closed canonical payload only.
    target = (
        (safe.get("request") or {}).get("url") if isinstance(safe.get("request"), dict) else None
    )
    return {
        "case_snapshot": safe,
        "logical_target": target,
        "snapshot_kind": "redacted_unresolved_reviewed",
        "snapshot_redactions": removed,
        "requires_operator_inputs": bool(removed),
        "requires_new_review": True,
        "independent_reproduction": "not_performed",
    }
