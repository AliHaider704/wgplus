#!/usr/bin/env python3
"""Developer CLI to inspect anonymous usage counter stats and GitHub release downloads."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

GITHUB_RELEASES_URL = "https://api.github.com/repos/AliHaider704/wgplus/releases"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

_OSC_DCS_APC_RE = re.compile(r"\x1b[\]P_^X][^\x07\x1b]*(?:\x07|\x1b\\)?")
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _reconfigure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def sanitize_terminal_text(text: str, single_line: bool = False) -> str:
    """Strip OSC/DCS/APC/SOS/ANSI escapes and C0/C1 control characters."""
    if not text:
        return ""
    s = str(text).replace("\r\n", "\n").replace("\r", "\n")
    s = _OSC_DCS_APC_RE.sub("", s)
    s = _ANSI_ESC_RE.sub("", s)
    s = _CTRL_CHARS_RE.sub("", s)
    if single_line:
        s = s.replace("\n", " ")
    return s


def _safe_int(val: object, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return int(val)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return default


def validate_token(token: str, env_name: str) -> str:
    """Validate bearer token contains only printable non-whitespace ASCII characters."""
    if not token:
        raise ValueError(f"{env_name} is required")
    for ch in token:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F:
            raise ValueError(f"{env_name} contains invalid characters")
    return token


def validate_worker_url(worker_url: str) -> str:
    """Validate HTTPS worker URL with no credentials, query, fragment, or control chars."""
    raw = worker_url.strip()
    if not raw:
        raise ValueError("worker URL is required")
    for ch in raw:
        if ord(ch) <= 0x20 or ord(ch) == 0x7F:
            raise ValueError("worker URL contains invalid whitespace or control characters")
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValueError("worker URL must use https:// with a valid hostname")
    if parts.username is not None or parts.password is not None:
        raise ValueError("worker URL must not include userinfo credentials")
    if parts.query or parts.fragment:
        raise ValueError("worker URL must not include query string or fragment")
    base = raw.rstrip("/")
    return base if base.endswith("/v1/stats") else f"{base}/v1/stats"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise ValueError(f"redirects are rejected for authenticated endpoint (HTTP {code})")


class _HttpsSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urllib.parse.urlsplit(newurl)
        orig = urllib.parse.urlsplit(req.full_url)
        if target.scheme.lower() != "https" or not target.hostname:
            raise ValueError("redirect to non-https URL rejected")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if (target.hostname or "").lower() != (orig.hostname or "").lower() or target.port != orig.port:
            new_req.remove_header("Authorization")
        return new_req


def _read_bounded_json(resp: object) -> object:
    raw = resp.read(MAX_RESPONSE_BYTES + 1)  # type: ignore[attr-defined]
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError(f"response exceeded {MAX_RESPONSE_BYTES} bytes limit")
    return json.loads(raw.decode("utf-8"))


def fetch_json(
    url: str,
    headers: dict[str, str],
    *,
    auth_token: str = "",
    allow_redirects: bool = False,
    timeout: int = 12,
) -> object:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValueError("URL must start with https://")
    req = urllib.request.Request(url, headers=headers, method="GET")
    if auth_token:
        req.add_unredirected_header("Authorization", f"Bearer {auth_token}")
    handler = _HttpsSafeRedirectHandler() if allow_redirects else _NoRedirectHandler()
    opener = urllib.request.build_opener(handler)
    with opener.open(req, timeout=timeout) as resp:
        return _read_bounded_json(resp)


def summarize_github_releases(releases: list, limit: int = 10) -> dict:
    """Aggregate download counts per release and asset without printing sensitive data."""
    total_downloads = 0
    items = []
    for rel in releases[: max(1, limit)]:
        if not isinstance(rel, dict):
            continue
        tag = sanitize_terminal_text(str(rel.get("tag_name") or ""), single_line=True)
        rel_total = 0
        assets_out = []
        raw_assets = rel.get("assets")
        if isinstance(raw_assets, list):
            for asset in raw_assets:
                if not isinstance(asset, dict):
                    continue
                name = sanitize_terminal_text(str(asset.get("name") or ""), single_line=True)
                cnt = _safe_int(asset.get("download_count"), 0)
                rel_total += cnt
                assets_out.append({"name": name, "downloads": cnt})
        total_downloads += rel_total
        items.append({"tag": tag, "downloads": rel_total, "assets": assets_out})
    return {"totalDownloads": total_downloads, "releases": items}


def format_worker_stats(stats: dict) -> list[str]:
    lines = [
        "=== Worker Active Installs ===",
        f"active24h={_safe_int(stats.get('active24h'))}  active7d={_safe_int(stats.get('active7d'))}  "
        f"active30d={_safe_int(stats.get('active30d'))}  storedRows={_safe_int(stats.get('storedRows'))}",
    ]
    by_plat = stats.get("byPlatform")
    if isinstance(by_plat, list) and by_plat:
        plat_parts = [
            f"{sanitize_terminal_text(str(p.get('platform') or ''), single_line=True)}={_safe_int(p.get('count'))}"
            for p in by_plat
            if isinstance(p, dict)
        ]
        if plat_parts:
            lines.append("byPlatform: " + ", ".join(plat_parts))
    by_ver = stats.get("byVersion")
    if isinstance(by_ver, list) and by_ver:
        lines.append("byVersion:")
        for v in by_ver:
            if not isinstance(v, dict):
                continue
            plat = sanitize_terminal_text(str(v.get("platform") or ""), single_line=True)
            ver = sanitize_terminal_text(str(v.get("version") or ""), single_line=True)
            cnt = _safe_int(v.get("count"))
            lines.append(f"  - {plat} {ver}: {cnt}")
    return lines


def fetch_worker_stats(worker_url: str, token: str) -> dict:
    target = validate_worker_url(worker_url)
    clean_token = validate_token(token, "WGPLUS_USAGE_STATS_TOKEN")
    data = fetch_json(
        target,
        {
            "Accept": "application/json",
            "User-Agent": "wgplus-stats-cli/1.0",
        },
        auth_token=clean_token,
        allow_redirects=False,
    )
    if not isinstance(data, dict):
        raise ValueError("unexpected worker stats response shape")
    return data


def fetch_github_stats(limit: int, gh_token: str) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "wgplus-stats-cli/1.0",
    }
    clean_token = validate_token(gh_token, "GITHUB_TOKEN") if gh_token else ""
    per_page = max(1, min(100, limit))
    data = fetch_json(
        f"{GITHUB_RELEASES_URL}?per_page={per_page}",
        headers,
        auth_token=clean_token,
        allow_redirects=True,
    )
    if not isinstance(data, list):
        raise ValueError("unexpected GitHub releases response shape")
    return summarize_github_releases(data, limit=limit)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _expect_raises(fn, label: str) -> None:
    try:
        fn()
    except ValueError:
        return
    raise RuntimeError(f"expected ValueError for {label}")


class _FakeResp:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self, n: int = -1) -> bytes:
        return self._data if n < 0 else self._data[:n]


def run_self_test() -> int:
    dirty = "ok\x1b[31mRED\x1b[0m\x1b]0;title\x07\x1bXsos\x1b\\\x00\nline2"
    cleaned = sanitize_terminal_text(dirty, single_line=True)
    _require(cleaned == "okRED line2", f"unexpected sanitized output: {cleaned!r}")

    _require(
        validate_worker_url("https://usage.example.com/") == "https://usage.example.com/v1/stats",
        "valid worker URL normalization failed",
    )
    _expect_raises(lambda: validate_worker_url("http://usage.example.com"), "http scheme")
    _expect_raises(lambda: validate_worker_url("https://user:pass@usage.example.com"), "userinfo URL")
    _expect_raises(lambda: validate_worker_url("https://usage.example.com?a=1"), "query URL")
    _expect_raises(lambda: validate_worker_url("https://usage.example.com#frag"), "fragment URL")
    _expect_raises(lambda: validate_worker_url("https://usage.example.com\r\nbad"), "CRLF URL")

    _require(validate_token("abc_123-XYZ", "TEST_TOK") == "abc_123-XYZ", "valid token rejected")
    _expect_raises(lambda: validate_token("bad\ntoken", "TEST_TOK"), "CR/LF token")
    _expect_raises(lambda: validate_token("bad token", "TEST_TOK"), "space token")
    _expect_raises(lambda: validate_token("bad\u00e9", "TEST_TOK"), "non-ASCII token")

    # Redirect rejection handler for authenticated Worker requests
    nr = _NoRedirectHandler()
    auth_req = urllib.request.Request("https://usage.example.com/v1/stats")
    _expect_raises(
        lambda: nr.redirect_request(auth_req, None, 302, "Found", {}, "https://evil.example/steal"),
        "authenticated redirect",
    )

    # Cross-origin redirect strips Authorization header on GitHub handler
    hr = _HttpsSafeRedirectHandler()
    gh_req = urllib.request.Request("https://api.github.com/repos/x/y/releases")
    gh_req.add_header("Authorization", "Bearer ghp_test")
    redirected = hr.redirect_request(gh_req, None, 302, "Found", {}, "https://objects.githubusercontent.com/a")
    _require(redirected is not None and not redirected.has_header("Authorization"), "cross-origin auth header not stripped")
    _expect_raises(
        lambda: hr.redirect_request(gh_req, None, 302, "Found", {}, "http://api.github.com/downgrade"),
        "non-https redirect",
    )

    # Bounded JSON read rejects oversized payloads
    _expect_raises(
        lambda: _read_bounded_json(_FakeResp(b"x" * (MAX_RESPONSE_BYTES + 1))),
        "oversized response body",
    )

    # Malformed payloads handled safely without crashing
    gh = summarize_github_releases(
        [
            "not-a-dict",
            {
                "tag_name": "v2.1.3\x1b[32m",
                "assets": [
                    "bad-asset",
                    {"name": "WireGuardPlus-2.1.3.apk", "download_count": 120},
                    {"name": "WireGuardPlus-Windows-x64.exe", "download_count": "80"},
                    {"name": "broken.bin", "download_count": "oops"},
                ],
            },
        ],
        limit=5,
    )
    _require(gh["totalDownloads"] == 200, "unexpected totalDownloads")
    _require(gh["releases"][0]["tag"] == "v2.1.3", "unexpected tag")

    lines = format_worker_stats(
        {
            "active24h": 10,
            "active7d": "bad",
            "active30d": 40,
            "storedRows": True,
            "byPlatform": ["bad", {"platform": "android", "count": 25}, {"platform": "windows", "count": 15}],
            "byVersion": [{"platform": "android", "version": "2.1.3", "count": 20}, "bad"],
        }
    )
    _require(any("active24h=10" in line and "active7d=0" in line and "storedRows=0" in line for line in lines), "unexpected worker stats line")
    _require(any("android 2.1.3: 20" in line for line in lines), "missing version line")
    print("self-test ok")
    return 0


def main() -> int:
    _reconfigure_utf8_streams()
    parser = argparse.ArgumentParser(description="Fetch WireGuard Plus anonymous usage and download stats.")
    parser.add_argument("--worker-url", default=os.environ.get("WGPLUS_USAGE_STATS_URL", ""), help="Worker base URL or /v1/stats URL")
    parser.add_argument("--github-only", action="store_true", help="Only fetch GitHub release download counts")
    parser.add_argument("--worker-only", action="store_true", help="Only fetch Cloudflare Worker stats")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print combined JSON output")
    parser.add_argument("--limit", type=int, default=10, help="Max GitHub releases to inspect (default: 10)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test and exit")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.limit < 1:
        print("Error: --limit must be >= 1.", file=sys.stderr)
        return 2

    if args.github_only and args.worker_only:
        print("Error: --github-only and --worker-only are mutually exclusive.", file=sys.stderr)
        return 2

    out: dict[str, object] = {}
    rc = 0

    if not args.github_only:
        token = os.environ.get("WGPLUS_USAGE_STATS_TOKEN", "").strip()
        if not args.worker_url.strip():
            print("Error: --worker-url or WGPLUS_USAGE_STATS_URL is required.", file=sys.stderr)
            return 2
        try:
            out["worker"] = fetch_worker_stats(args.worker_url, token)
        except urllib.error.HTTPError as exc:
            status = getattr(exc, "code", 0)
            try:
                exc.close()
            except OSError:
                pass
            print(f"Worker stats HTTP error: {status}", file=sys.stderr)
            rc = 1
        except (ValueError, urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError, json.JSONDecodeError) as exc:
            if isinstance(exc, ValueError):
                print("Worker stats error: invalid configuration or response.", file=sys.stderr)
            else:
                print(f"Worker stats error: {type(exc).__name__}", file=sys.stderr)
            rc = 1

    if not args.worker_only:
        gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
        try:
            out["github"] = fetch_github_stats(args.limit, gh_token)
        except urllib.error.HTTPError as exc:
            status = getattr(exc, "code", 0)
            try:
                exc.close()
            except OSError:
                pass
            print(f"GitHub stats HTTP error: {status}", file=sys.stderr)
            rc = 1
        except (ValueError, urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError, json.JSONDecodeError) as exc:
            if isinstance(exc, ValueError):
                print("GitHub stats error: invalid configuration or response.", file=sys.stderr)
            else:
                print(f"GitHub stats error: {type(exc).__name__}", file=sys.stderr)
            rc = 1

    if args.as_json:
        print(json.dumps(out, indent=2))
        return rc

    if "worker" in out and isinstance(out["worker"], dict):
        for line in format_worker_stats(out["worker"]):
            print(line)
    if "github" in out and isinstance(out["github"], dict):
        gh = out["github"]
        print("=== GitHub Releases Downloads ===")
        print(f"totalDownloads={_safe_int(gh.get('totalDownloads'))}")
        for rel in gh.get("releases") or []:
            print(f"  - {rel['tag']}: {rel['downloads']}")
            for asset in rel.get("assets") or []:
                print(f"      {asset['name']}: {asset['downloads']}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
