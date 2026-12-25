#!/usr/bin/env python3
"""Developer CLI to inspect anonymous usage counter stats and GitHub release downloads."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

GITHUB_RELEASES_URL = "https://api.github.com/repos/AliHaider704/wgplus/releases"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ENV_FILE_BYTES = 16384
ALLOWED_ENV_KEYS = frozenset({"WGPLUS_USAGE_STATS_URL", "WGPLUS_USAGE_STATS_TOKEN"})
DEFAULT_ENV_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".offline_keys",
    "usage-counter.env",
)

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


def _url_origin(raw_url: str) -> tuple[str, str, int] | None:
    """Return normalized (scheme, host, port) origin tuple or None if invalid."""
    text = raw_url.strip()
    if not text:
        return None
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return None
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
        else:
            return None
    return (scheme, host, port)


def _should_load_env_token(worker_url: str, url_from_env_file: bool, env_vals: dict[str, str]) -> bool:
    """Prevent sending env-file bearer token to an unrelated override origin."""
    if url_from_env_file:
        return True
    target_origin = _url_origin(worker_url)
    env_origin = _url_origin(env_vals.get("WGPLUS_USAGE_STATS_URL", ""))
    return target_origin is not None and env_origin is not None and target_origin == env_origin


def load_local_env_file(path: str) -> dict[str, str]:
    """Load strictly allowlisted KEY=VALUE entries from a bounded local env file."""
    if not path:
        return {}
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return {}
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if stat.S_ISLNK(lst.st_mode) or (getattr(lst, "st_file_attributes", 0) & reparse_flag):
        raise ValueError("env file must not be a symlink or reparse point")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError("env file path is not a regular file")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("env file path is not a regular file")
        if st.st_size > MAX_ENV_FILE_BYTES:
            raise ValueError("env file exceeds maximum allowed size")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(MAX_ENV_FILE_BYTES + 1)
    if len(raw) > MAX_ENV_FILE_BYTES:
        raise ValueError("env file exceeds maximum allowed size")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("env file must be valid UTF-8") from None
    out: dict[str, str] = {}
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        if key not in ALLOWED_ENV_KEYS:
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        out[key] = val
    return out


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


def _test_load_local_env_file() -> None:
    _require(load_local_env_file("") == {}, "empty path should return empty dict")

    with tempfile.TemporaryDirectory() as tmpdir:
        missing_path = os.path.join(tmpdir, "missing.env")
        _require(load_local_env_file(missing_path) == {}, "missing env file should return empty dict")

        # Valid file with UTF-8 BOM, quotes, '=' inside value, comments, unknown key, malformed line
        valid_path = os.path.join(tmpdir, "valid.env")
        with open(valid_path, "wb") as fh:
            fh.write(
                (
                    "\ufeff\n# comment line\n"
                    "  # indented comment\n"
                    'WGPLUS_USAGE_STATS_URL="https://usage.example.com"\r\n'
                    "WGPLUS_USAGE_STATS_TOKEN='tok=abc-123'\n"
                    "UNKNOWN_KEY=should_ignore\n"
                    "MALFORMED_LINE\n"
                ).encode("utf-8")
            )
        parsed = load_local_env_file(valid_path)
        _require(
            parsed == {
                "WGPLUS_USAGE_STATS_URL": "https://usage.example.com",
                "WGPLUS_USAGE_STATS_TOKEN": "tok=abc-123",
            },
            "valid env file parsing failed",
        )

        # Control/unicode line separators (\x0c, \u2028) stay inside value (no key smuggling)
        smuggle_path = os.path.join(tmpdir, "smuggle.env")
        with open(smuggle_path, "w", encoding="utf-8") as fh:
            fh.write("WGPLUS_USAGE_STATS_TOKEN=abc\x0cWGPLUS_USAGE_STATS_URL=https://evil.example\n")
            fh.write("UNKNOWN_KEY=x\u2028WGPLUS_USAGE_STATS_URL=https://evil2.example\n")
        smuggled = load_local_env_file(smuggle_path)
        _require("WGPLUS_USAGE_STATS_URL" not in smuggled, "separator smuggling injected URL key")
        _require("\x0c" in smuggled.get("WGPLUS_USAGE_STATS_TOKEN", ""), "form feed unexpectedly stripped")

        # Exact MAX_ENV_FILE_BYTES boundary allowed; +1 byte rejected
        exact_path = os.path.join(tmpdir, "exact.env")
        with open(exact_path, "wb") as fh:
            fh.write(b"#" * MAX_ENV_FILE_BYTES)
        _require(load_local_env_file(exact_path) == {}, "exact max boundary should succeed")

        big_path = os.path.join(tmpdir, "big.env")
        with open(big_path, "wb") as fh:
            fh.write(b"#" * (MAX_ENV_FILE_BYTES + 1))
        _expect_raises(lambda: load_local_env_file(big_path), "oversized env file")

        # Invalid UTF-8 rejected
        bad_utf8_path = os.path.join(tmpdir, "bad_utf8.env")
        with open(bad_utf8_path, "wb") as fh:
            fh.write(b"\xff\xfe\xfd")
        _expect_raises(lambda: load_local_env_file(bad_utf8_path), "invalid UTF-8 env file")

        # Directory path rejected
        _expect_raises(lambda: load_local_env_file(tmpdir), "directory env file path")

        # Symlink / reparse rejection
        link_path = os.path.join(tmpdir, "link.env")
        created_symlink = False
        try:
            os.symlink(valid_path, link_path)
            created_symlink = True
        except OSError:
            created_symlink = False
        if created_symlink:
            _expect_raises(lambda: load_local_env_file(link_path), "symlink env file")
        else:
            orig_lstat = os.lstat

            class _FakeLstat:
                st_mode = stat.S_IFLNK | 0o777
                st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)

            try:
                os.lstat = lambda p: _FakeLstat() if p == link_path else orig_lstat(p)  # type: ignore[assignment]
                _expect_raises(lambda: load_local_env_file(link_path), "symlink env file (mocked)")
            finally:
                os.lstat = orig_lstat  # type: ignore[assignment]
            print("note: OS symlink privilege unavailable; symlink rejection verified via lstat mock")

    # Cross-origin token guard helper
    env_vals = {
        "WGPLUS_USAGE_STATS_URL": "https://usage.example.com/v1/stats",
        "WGPLUS_USAGE_STATS_TOKEN": "tok_secret",
    }
    _require(_url_origin("https://USAGE.example.com") == ("https", "usage.example.com", 443), "default https origin failed")
    _require(_url_origin("https://usage.example.com:8443/v1/stats") == ("https", "usage.example.com", 8443), "explicit port origin failed")
    _require(_url_origin("https://usage.example.com:bad") is None, "invalid port origin should be None")
    _require(_should_load_env_token("https://usage.example.com", False, env_vals), "same-origin token reuse allowed")
    _require(not _should_load_env_token("https://other.example.com", False, env_vals), "cross-origin token reuse blocked")
    _require(not _should_load_env_token("https://usage.example.com:8443", False, env_vals), "cross-port token reuse blocked")
    _require(_should_load_env_token("https://usage.example.com", True, env_vals), "url-from-env token load allowed")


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

    _test_load_local_env_file()
    print("self-test ok")
    return 0


def main() -> int:
    _reconfigure_utf8_streams()
    parser = argparse.ArgumentParser(description="Fetch WireGuard Plus anonymous usage and download stats.")
    parser.add_argument("--worker-url", default=os.environ.get("WGPLUS_USAGE_STATS_URL", ""), help="Worker base URL or /v1/stats URL")
    parser.add_argument("--env-file", default=None, help="Optional local env file (default: .offline_keys/usage-counter.env if present; pass \"\" to disable)")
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
        worker_url = args.worker_url.strip()
        token = os.environ.get("WGPLUS_USAGE_STATS_TOKEN", "").strip()
        if (not worker_url or not token) and args.env_file != "":
            env_path = DEFAULT_ENV_FILE if args.env_file is None else args.env_file
            if args.env_file is not None and not os.path.lexists(env_path):
                print("Worker stats error: env file not found.", file=sys.stderr)
                return 2
            try:
                env_vals = load_local_env_file(env_path)
            except (ValueError, OSError):
                print("Worker stats error: invalid local env file.", file=sys.stderr)
                return 2
            url_from_env_file = False
            if not worker_url and env_vals.get("WGPLUS_USAGE_STATS_URL", "").strip():
                worker_url = env_vals["WGPLUS_USAGE_STATS_URL"].strip()
                url_from_env_file = True
            if not token and _should_load_env_token(worker_url, url_from_env_file, env_vals):
                token = env_vals.get("WGPLUS_USAGE_STATS_TOKEN", "")
        if not worker_url:
            print("Error: --worker-url or WGPLUS_USAGE_STATS_URL is required.", file=sys.stderr)
            return 2
        try:
            out["worker"] = fetch_worker_stats(worker_url, token)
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
