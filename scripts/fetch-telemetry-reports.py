#!/usr/bin/env python3
"""Developer CLI to view recent anonymous diagnostic reports in Cloud Firestore (wgplus-qa)."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

FIRESTORE_URL = (
    "https://firestore.googleapis.com/v1/projects/wgplus-qa/"
    "databases/(default)/documents/wgplus_diagnostics"
)

_WGPLUS_META_RE = re.compile(r"<!--\s*wgplus-meta\s+([^\r\n>]{0,2048}?)-->")
_WGPLUS_META_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("([^"]*)"|([^\s]+))')
_OSC_DCS_APC_RE = re.compile(r"\x1b[\]P_^][^\x07\x1b]*(?:\x07|\x1b\\)?")
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def sanitize_terminal_text(text: str, single_line: bool = False) -> str:
    """Strip OSC/DCS/APC/ANSI escapes and C0/C1 control characters; normalize newlines."""
    if not text:
        return ""
    s = text.replace("\r\n", "\n").replace("\r", "\n")
    s = _OSC_DCS_APC_RE.sub("", s)
    s = _ANSI_ESC_RE.sub("", s)
    s = _CTRL_CHARS_RE.sub("", s)
    if single_line:
        s = s.replace("\n", " ")
    return s


def parse_wgplus_meta(report_md: str) -> dict[str, str]:
    """Parse the optional single-line <!-- wgplus-meta ... --> HTML comment header."""
    if not report_md:
        return {}
    match = _WGPLUS_META_RE.search(report_md)
    if not match:
        return {}
    raw_attrs = match.group(1).strip()
    out: dict[str, str] = {}
    for m in _WGPLUS_META_KV_RE.finditer(raw_attrs):
        key = m.group(1)
        val = m.group(3) if m.group(3) is not None else (m.group(4) or "")
        out[key] = sanitize_terminal_text(val)
    return out


def str_val(fields: dict, key: str, default: str = "") -> str:
    v = fields.get(key)
    if v is None:
        return default
    if isinstance(v, dict):
        return str(v.get("stringValue", v.get("integerValue", default)))
    return str(v)


def format_report_header(fields: dict) -> str:
    """Format a diagnostic document header accurately for both Windows and Android (v1 & v2)."""
    report_md = str_val(fields, "reportMarkdown")
    meta = parse_wgplus_meta(report_md)

    created_at = sanitize_terminal_text(str_val(fields, "createdAt"), single_line=True)
    trig = sanitize_terminal_text(str_val(fields, "triggerCode"), single_line=True)
    device_model = sanitize_terminal_text(str_val(fields, "deviceModel"), single_line=True)
    host_pkg = sanitize_terminal_text(str_val(fields, "hostPackage"), single_line=True)
    host_ver = sanitize_terminal_text(str_val(fields, "hostVersion"), single_line=True)
    mod_ver = sanitize_terminal_text(str_val(fields, "moduleVersion"), single_line=True)
    tier = sanitize_terminal_text(str_val(fields, "continuityTier"), single_line=True)
    platform = sanitize_terminal_text(str_val(fields, "platform") or meta.get("platform", ""), single_line=True).lower()
    os_name = sanitize_terminal_text(str_val(fields, "osName"), single_line=True)
    os_ver = sanitize_terminal_text(str_val(fields, "osVersion"), single_line=True)
    os_build = sanitize_terminal_text(str_val(fields, "osBuild"), single_line=True)
    android_rel = sanitize_terminal_text(str_val(fields, "androidRelease"), single_line=True)
    sdk_int = sanitize_terminal_text(str_val(fields, "sdkInt"), single_line=True)

    is_windows = (
        platform == "windows"
        or host_pkg.startswith("WireGuardPlus-Windows")
        or tier.startswith("WINDOWS_")
        or "Windows" in os_name
        or "Windows" in android_rel
    )

    if is_windows:
        os_label = (meta.get("os") or (" ".join(p for p in (os_name, os_ver) if p)) or android_rel or "Windows").strip()
        build = (meta.get("build") or os_build or sdk_int or "").strip()
        if build and f"Build {build}" in os_label:
            os_part = f"Windows | {os_label}"
        elif build:
            os_part = f"Windows | {os_label} (Build {build})"
        else:
            os_part = f"Windows | {os_label}"
        extra = []
        if meta.get("epoch"):
            extra.append(f"ep={meta['epoch']}")
        if meta.get("stateAtTrigger"):
            extra.append(f"state={meta['stateAtTrigger']}")
        extra_str = (" | " + " ".join(extra)) if extra else ""
        return (
            f"[{created_at}] {trig} | {device_model} {os_part} | "
            f"{host_pkg} {host_ver} | mod v{mod_ver} | tier={tier}{extra_str}"
        )

    rel_label = os_ver or android_rel
    build_label = os_build or sdk_int
    return (
        f"[{created_at}] {trig} | {device_model} Android {rel_label} "
        f"(SDK {build_label}) | {host_pkg} {host_ver} | mod v{mod_ver} | tier={tier}"
    )


def resolve_gcloud_token() -> str:
    gcloud = shutil.which("gcloud")
    if not gcloud:
        raise RuntimeError("gcloud CLI not found on PATH. Authenticate via gcloud auth application-default login.")
    out = subprocess.check_output([gcloud, "auth", "print-access-token"], text=True, timeout=15)
    tok = out.strip()
    if not tok:
        raise RuntimeError("Empty access token from gcloud auth print-access-token")
    return tok


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch WireGuard Plus automatic diagnostic reports.")
    parser.add_argument("--limit", type=int, default=20, help="Maximum reports to fetch")
    parser.add_argument("--trigger", default="", help="Filter by triggerCode (e.g. VERIFY_ROUTE_FAILED)")
    args = parser.parse_args()

    try:
        token = resolve_gcloud_token()
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    url = f"{FIRESTORE_URL}?pageSize={max(1, min(100, args.limit))}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        print(f"[ERROR] HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')}", file=sys.stderr)
        return 1

    docs = payload.get("documents", [])
    shown = 0
    for doc in docs:
        fields = doc.get("fields", {})
        trig = str_val(fields, "triggerCode")
        if args.trigger and trig != args.trigger:
            continue
        shown += 1
        print("=" * 72)
        print(format_report_header(fields))
        print(sanitize_terminal_text(str_val(fields, "reportMarkdown")))
    print(f"\nDisplayed {shown} diagnostic report(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
