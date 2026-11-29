"""Public interface for the sec6-postmessage-origin exercise."""

from .origin import DEFAULT_PORTS, allows, dispatch, normalize_origin, parse_allowlist

__all__ = [
    "DEFAULT_PORTS",
    "allows",
    "dispatch",
    "normalize_origin",
    "parse_allowlist",
]