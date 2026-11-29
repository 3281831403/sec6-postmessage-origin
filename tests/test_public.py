"""Public smoke tests for postMessage origin handling."""

from __future__ import annotations

import pytest

from pmsg import allows, dispatch, normalize_origin, parse_allowlist


def test_origins_are_canonicalised() -> None:
    assert normalize_origin("HTTPS://A.Example.COM:443/chat") == "https://a.example.com"
    assert normalize_origin("http://a.example.com:8080/") == "http://a.example.com:8080"


def test_star_pattern_allows_any_origin() -> None:
    assert allows(parse_allowlist("*"), "https://widgets.test") is True


def test_wildcard_matches_subdomains_only() -> None:
    patterns = parse_allowlist("https://*.example.com")
    assert allows(patterns, "https://a.example.com") is True
    assert allows(patterns, "https://example.com") is False


def test_self_pattern_uses_the_anchor() -> None:
    patterns = parse_allowlist("self")
    assert allows(patterns, "https://a.example.com", anchor="https://a.example.com") is True
    assert allows(patterns, "https://a.example.com", anchor="https://b.example.com") is False


def test_wildcard_target_is_flagged() -> None:
    result = dispatch(
        {
            "sender": "https://a.example.com",
            "target": "*",
            "allowlist": "https://a.example.com",
        }
    )
    assert result["target"] == "*"
    assert result["allowed"] is True
    assert result["codes"] == ["wildcard-target"]