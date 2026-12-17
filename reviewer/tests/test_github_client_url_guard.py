"""Tests for HTTPS same-origin URL validation in GitHubAppClient."""

from __future__ import annotations

import io
import json
from typing import Any
import urllib.request

import pytest

from reviewer.github_client import GitHubAppClient


class _FakeHTTPResponse:
    def __init__(self, payload: Any) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.getvalue()

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def test_init_rejects_non_https_or_malformed_api_base() -> None:
    bad_bases = [
        "",
        "http://api.github.com",
        "file:///etc/passwd",
        "https://user:pass\x40api.github.com",
        "https:///missing-host",
        "https://api.github.com?foo=bar",
        "https://api.github.com#frag",
    ]
    for base in bad_bases:
        with pytest.raises(ValueError):
            GitHubAppClient("example/sample-repo", token="tok", api_base=base)


def test_request_allows_relative_and_same_origin_https_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_urls: list[str] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int = 25) -> _FakeHTTPResponse:
        seen_urls.append(req.full_url)
        return _FakeHTTPResponse({"ok": True, "timeout": timeout})

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = GitHubAppClient("example/sample-repo", token="tok")

    assert client.get("/repos/example/sample-repo/pulls/1") == {"ok": True, "timeout": 25}
    assert (
        client.get("https://API.GITHUB.COM/repos/example/sample-repo/pulls/2")
        == {"ok": True, "timeout": 25}
    )
    assert seen_urls == [
        "https://api.github.com/repos/example/sample-repo/pulls/1",
        "https://API.GITHUB.COM/repos/example/sample-repo/pulls/2",
    ]


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "http://api.github.com/repos/example/sample-repo",
        "https://evil.example.com/repos/example/sample-repo",
        "//evil.example.com/repos/example/sample-repo",
        "https://user:pass\x40api.github.com/repos/example/sample-repo",
        "ftp://api.github.com/repos/example/sample-repo",
        "repos/example/sample-repo",
    ],
)
def test_request_blocks_disallowed_urls_before_urlopen(
    monkeypatch: pytest.MonkeyPatch,
    bad_path: str,
) -> None:
    called = False

    def fail_urlopen(*_args: object, **_kwargs: object) -> None:
        nonlocal called
        called = True
        raise AssertionError("urlopen must not be called for disallowed URLs")

    monkeypatch.setattr(urllib.request, "urlopen", fail_urlopen)
    client = GitHubAppClient("example/sample-repo", token="secret-bearer-token")

    with pytest.raises(ValueError):
        client.get(bad_path)
    assert not called
