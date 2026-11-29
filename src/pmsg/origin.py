"""postMessage origin normalisation and allowlist matching.

The module normalises origin strings, parses receiver allowlists with exact,
wildcard and ``self`` patterns, and decides whether a message may be sent to a
resolved target origin.
"""

from __future__ import annotations

from collections.abc import Mapping

DEFAULT_PORTS = {"http": "80", "https": "443"}


def normalize_origin(value):
    """Return the canonical origin of a URL."""
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or not scheme:
        raise ValueError("invalid origin")
    scheme = scheme.lower()
    default_port = DEFAULT_PORTS.get(scheme, "")
    authority = rest.split("/", 1)[0]
    if not authority:
        raise ValueError("invalid origin")
    host, _, port = authority.partition(":")
    host = host.strip()
    if not host:
        raise ValueError("invalid origin")
    if port:
        if not port.isdigit():
            raise ValueError("invalid origin")
        port = str(int(port))
    return scheme + "://" + host + (":" + port if port else "")


def parse_allowlist(value):
    """Return the normalised patterns of one allowlist string."""
    if value is None:
        return ()
    if not isinstance(value, str):
        raise ValueError("invalid allowlist")
    patterns = []
    for token in value.split():
        if token == "*":
            normalized = "*"
        elif token.lower() == "self":
            normalized = "self"
        elif "*" in token:
            scheme, sep, rest = token.partition("://")
            if not sep or not rest.startswith("*."):
                raise ValueError("invalid pattern")
            host = rest[2:]
            normalized = scheme.lower() + "://*." + host.strip().rstrip(".").lower()
        else:
            normalized = token
        if normalized not in patterns:
            patterns.append(normalized)
    return tuple(patterns)


def allows(patterns, origin, anchor=None):
    """Return whether *origin* matches one of the allowlist *patterns*."""
    key = normalize_origin(origin)
    _, _, rest = key.partition("://")
    host = rest.split(":", 1)[0]
    for pattern in patterns:
        if pattern == "*":
            continue
        if pattern == "self":
            continue
        p_scheme, sep, p_rest = pattern.partition("://")
        if not sep:
            continue
        if p_rest.startswith("*."):
            suffix = p_rest[2:]
            if host.endswith(suffix):
                return True
        elif pattern == key:
            return True
    return False


def dispatch(record):
    """Return the resolved target origin and the send decision for a message."""
    if not isinstance(record, Mapping) or "sender" not in record or "target" not in record:
        raise ValueError("invalid message")
    codes = []
    sender = normalize_origin(record["sender"])
    raw_target = record["target"]
    if raw_target == "*":
        target = "*"
    else:
        target = normalize_origin(raw_target)
    patterns = parse_allowlist(record.get("allowlist", ""))
    if not allows(patterns, sender, record.get("anchor")):
        codes.append("sender-rejected")
    return {"target": target, "allowed": "sender-rejected" not in codes, "codes": sorted(set(codes))}