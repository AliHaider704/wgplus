"""Render 16 faithful 3x HiDPI v2.2.1 Android locale screenshots (ru, fa, zh-CN, zh-TW).

Extracts all UI strings verbatim from WgLocale{Ru,Fa,ZhCn,ZhTw}.java, native names from
WgLocale.java, and Dark/Light color tokens from WgTheme.java.
Emits a JSON manifest + HTML wrappers in --prepare mode for top-level PowerShell Chrome
capture, then converts raw PNGs to WebP (quality=93, method=6) in --finalize mode.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Tuple

from PIL import Image

REPO = Path(__file__).resolve().parent.parent
I18N_DIR = REPO / "app" / "src" / "main" / "java" / "org" / "telegram" / "wgplus" / "module" / "i18n"
THEME_JAVA = REPO / "app" / "src" / "main" / "java" / "org" / "telegram" / "wgplus" / "module" / "WgTheme.java"
LOCALE_JAVA = I18N_DIR / "WgLocale.java"
SCREENS_OUT = REPO / "docs" / "assets" / "screens"

LOCALES: List[Tuple[str, str, str, bool]] = [
    ("en", "en", "WgLocaleEn.java", False),
    ("ar", "ar", "WgLocaleAr.java", True),
    ("ru", "ru", "WgLocaleRu.java", False),
    ("fa", "fa", "WgLocaleFa.java", True),
    ("zh-CN", "zh-cn", "WgLocaleZhCn.java", False),
    ("zh-TW", "zh-tw", "WgLocaleZhTw.java", False),
]

VERSION_LABEL = "2.2.1"
DL_MB = "148.20"
UL_MB = "27.40"
HANDSHAKE_SEC = 14
LOCAL_PROXY = "127.0.0.1:10808"
EXIT_IP = "198.51.100.14"
COUNTRY_ISO = "DE"
DC_MS = "41 ms"
VOIP_MS = "46 ms"
CF_NAME = "Smart Cloudflare"
CF_MS = "38 ms"
CF_ENDPOINT = "198.51.100.14:2408"
CF_MTU = "MTU 1180"
DE_NAME = "Frankfurt WireGuard"
DE_MS = "62 ms"
DE_ENDPOINT = "203.0.113.42:51820"
DE_MTU = "MTU 1280"

FONT_STACK = (
    '"Roboto", "Segoe UI", "Tahoma", "Microsoft YaHei", '
    '"Microsoft JhengHei", system-ui, sans-serif'
)
FONT_STACK_TW = (
    '"Roboto", "Segoe UI", "Tahoma", "Microsoft JhengHei", '
    '"Microsoft YaHei", system-ui, sans-serif'
)
MONO_STACK = '"Consolas", "Cascadia Mono", "Courier New", monospace'


def decode_java_string(raw: str) -> str:
    """Decode Java string literal escapes including \\uXXXX, \\\", \\\\, \\n, \\t, \\r."""
    out: List[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "u" and i + 5 < n:
                hex_part = raw[i + 2 : i + 6]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
            if nxt == '"':
                out.append('"')
                i += 2
                continue
            if nxt == "\\":
                out.append("\\")
                i += 2
                continue
            if nxt == "n":
                out.append("\n")
                i += 2
                continue
            if nxt == "r":
                out.append("\r")
                i += 2
                continue
            if nxt == "t":
                out.append("\t")
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_locale_strings(java_path: Path) -> Dict[str, str]:
    text = java_path.read_text(encoding="utf-8")
    strings: Dict[str, str] = {}
    pat = re.compile(r'STRINGS\.put\("([^"]+)",\s*"((?:\\.|[^"\\])*)"\);')
    for m in pat.finditer(text):
        key = m.group(1)
        val = decode_java_string(m.group(2))
        strings[key] = val
    if not strings:
        raise RuntimeError(f"No STRINGS entries parsed from {java_path}")
    return strings


def parse_native_names(locale_java_path: Path) -> Dict[str, str]:
    text = locale_java_path.read_text(encoding="utf-8")
    m = re.search(r"public static String nativeName\(String lang\)\s*\{(.*?)\n    \}", text, re.S)
    if not m:
        raise RuntimeError(f"nativeName() not found in {locale_java_path}")
    body = m.group(1)
    names: Dict[str, str] = {}
    case_map = {
        "LANG_AR": "ar",
        "LANG_RU": "ru",
        "LANG_FA": "fa",
        "LANG_ZH_CN": "zh-CN",
        "LANG_ZH_TW": "zh-TW",
        "LANG_EN": "en",
    }
    for cm in re.finditer(r'case\s+(LANG_[A-Z_]+):\s*(?:default:\s*)?return\s+"((?:\\.|[^"\\])*)";', body):
        names[case_map[cm.group(1)]] = decode_java_string(cm.group(2))
    return names


def parse_theme_tokens(theme_java_path: Path) -> Dict[str, Dict[str, str]]:
    text = theme_java_path.read_text(encoding="utf-8")
    m_dark = re.search(r"if \(dark\) \{(.*?)\}\s*else\s*\{(.*?)\n        \}", text, re.S)
    if not m_dark:
        raise RuntimeError(f"Could not parse Dark/Light blocks in {theme_java_path}")
    def extract(block: str) -> Dict[str, str]:
        return dict(re.findall(r'(\w+)\s*=\s*Color\.parseColor\("(#[0-9A-Fa-f]{6})"\);', block))
    dark = extract(m_dark.group(1))
    light = extract(m_dark.group(2))
    dark["outer"] = "#0B1117"
    light["outer"] = "#E4EBF2"
    return {"dark": dark, "light": light}


def java_format(template: str, *args: object) -> str:
    """Format Java-style %s, %d, %1$s, %2$s, %3$s, %1$d placeholders."""
    str_args = [str(a) for a in args]
    # Positional replacements first (%1$s, %2$d, etc.)
    result = re.sub(
        r"%(\d+)\$(?:s|d)",
        lambda m: str_args[int(m.group(1)) - 1],
        template,
    )
    # Sequential replacements (%s, %d)
    idx = 0
    def repl(_m: re.Match[str]) -> str:
        nonlocal idx
        val = str_args[idx]
        idx += 1
        return val
    result = re.sub(r"%(?:s|d)", repl, result)
    return result


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def ltr_html(token: str) -> str:
    return f'<span dir="ltr" class="ltr-tok">{esc(token)}</span>'


def assert_clean_rendered(label: str, rendered_html: str) -> None:
    if re.search(r"%(?:\d+\$)?[sd]", rendered_html):
        # Ignore CSS percentage values (e.g. 100%, 50%) which never end with s/d
        m = re.search(r"%(?:\d+\$)?[sd]\b", rendered_html)
        if m:
            raise RuntimeError(f"Unresolved format placeholder {m.group(0)!r} in {label}")
    if re.search(r"\\u[0-9a-fA-F]{4}", rendered_html):
        raise RuntimeError(f"Literal \\uXXXX escape leak in {label}")
    if "\u2014" in rendered_html:
        raise RuntimeError(f"Forbidden U+2014 em-dash found in {label}")


def fmt_with_ltr_html(template: str, *html_args: str, is_rtl: bool = False) -> str:
    """Escape template text first, strip LRI/PDI only when replaced by explicit span, then insert HTML args."""
    # Escape the template safely while preserving placeholders
    safe_tpl = esc(template)
    # Convert Unicode bullet spacing cleanly
    result = java_format(safe_tpl, *html_args)
    if is_rtl:
        # Wrap plain Unicode LRI/PDI segments with subtle bidi safety already intact
        return result
    return result


def build_dialog_html(
    lang_tag: str,
    is_rtl: bool,
    dark: bool,
    strings: Dict[str, str],
    native_name: str,
    theme: Dict[str, str],
) -> str:
    direction = "rtl" if is_rtl else "ltr"
    font_stack = FONT_STACK_TW if lang_tag == "zh-TW" else FONT_STACK
    theme_chip = strings["themeToggleLight"] if dark else strings["themeToggleDark"]

    # Localized status & telemetry strings (exact verbatim templates)
    local_proxy_tok = ltr_html(LOCAL_PROXY) if is_rtl else esc(LOCAL_PROXY)
    cf_name_tok = ltr_html(CF_NAME) if is_rtl else esc(CF_NAME)
    headline = fmt_with_ltr_html(strings["statusActiveWithProfile"], cf_name_tok, local_proxy_tok, is_rtl=is_rtl)

    dl_tok = java_format(esc(strings["bytesMB"]), ltr_html(DL_MB) if is_rtl else esc(DL_MB))
    ul_tok = java_format(esc(strings["bytesMB"]), ltr_html(UL_MB) if is_rtl else esc(UL_MB))
    hs_tok = java_format(esc(strings["handshakeSecAgo"]), str(HANDSHAKE_SEC))
    subline = java_format(esc(strings["liveStatsLine"]), dl_tok, ul_tok, hs_tok)

    dc_val = java_format(esc(strings["dcReachable"]), ltr_html(DC_MS) if is_rtl else esc(DC_MS))
    voip_val = java_format(esc(strings["voipReady"]), ltr_html(VOIP_MS) if is_rtl else esc(VOIP_MS))

    profiles_heading = java_format(esc(strings["profilesSectionCountLabel"]), str(2))
    cf_badge = f'{esc(strings["profileConnectedTag"])} &middot; {ltr_html(CF_MS) if is_rtl else esc(CF_MS)}'
    de_badge = ltr_html(DE_MS) if is_rtl else esc(DE_MS)
    awg_tag = esc(strings["profileAwgTag"])

    cf_meta = f'{ltr_html(CF_ENDPOINT)} &middot; {awg_tag} &middot; {ltr_html(CF_MTU)}' if is_rtl else f'{esc(CF_ENDPOINT)} &middot; {awg_tag} &middot; {esc(CF_MTU)}'
    de_meta = f'{ltr_html(DE_ENDPOINT)} &middot; {awg_tag} &middot; {ltr_html(DE_MTU)}' if is_rtl else f'{esc(DE_ENDPOINT)} &middot; {awg_tag} &middot; {esc(DE_MTU)}'

    sw_knob_css = "left: 2px; right: auto;" if is_rtl else "right: 2px; left: auto;"
    # Slightly tighten vertical padding for verbose RU/FA/AR labels while preserving v220 visual rhythm
    compact = lang_tag in ("ru", "fa", "ar")
    body_gap = "9px" if compact else "10px"
    card_pad = "11px 13px" if compact else "12px 14px"
    sw_pad = "6.5px 0" if compact else "8px 0"
    tel_font = "10.5px" if lang_tag == "ru" else ("10px" if lang_tag in ("fa", "ar") else "11px")
    tel_cols = "1.12fr 1fr" if lang_tag == "ru" else ("1.04fr 1fr" if lang_tag in ("fa", "ar") else "1.25fr 1fr")
    tel_wrap = "normal" if compact else "nowrap"
    btn_font = "12px" if compact else "12.5px"
    btn_pad = "8px 9px" if compact else "9px 10px"
    headline_size = "13.5px" if compact else "14px"
    subline_size = "11.5px" if compact else "12px"
    sw_font = "12px" if compact else "12.5px"
    prow_meta_font = f'{MONO_STACK}'
    if is_rtl:
        # Keep monospace tokens LTR while Arabic/Persian tag reads cleanly in UI font
        prow_meta_css_font = font_stack
        meta_dir_css = (
            ".ltr-tok { font-family: " + MONO_STACK
            + "; direction: ltr; unicode-bidi: isolate; white-space: nowrap; }"
        )
    else:
        prow_meta_css_font = MONO_STACK if lang_tag == "ru" else font_stack
        meta_dir_css = ".ltr-tok { direction: ltr; unicode-bidi: isolate; white-space: nowrap; }"

    if not is_rtl and lang_tag in ("zh-CN", "zh-TW"):
        prow_meta_css_font = font_stack

    html_doc = f"""<!doctype html>
<html lang="{esc(lang_tag)}" dir="ltr">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0;
  padding: 0;
  width: 420px;
  height: 820px;
  background: {theme['outer']};
  font-family: {font_stack};
  -webkit-font-smoothing: antialiased;
  overflow: hidden;
}}
{meta_dir_css}
.frame {{
  position: fixed;
  left: 0;
  top: 0;
  width: 420px;
  height: 820px;
  padding: 14px 12px;
  display: flex;
  flex-direction: column;
  direction: {direction};
}}
.dialog {{
  flex: 1;
  background: {theme['surfaceBase']};
  border: 1px solid {theme['borderSubtle']};
  border-radius: 16px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}}
.topbar {{
  display: flex;
  align-items: center;
  padding: 12px 16px 10px;
  border-bottom: 1px solid {theme['borderSubtle']};
  gap: 6px;
}}
.title {{
  flex: 1;
  font-size: 16.5px;
  font-weight: 700;
  color: {theme['textPrimary']};
}}
.chip {{
  border: 1px solid {theme['borderSubtle']};
  background: {theme['surfaceSecondaryBtn']};
  color: {theme['textPrimary']};
  font-size: 12px;
  font-weight: 600;
  border-radius: 8px;
  padding: 5.5px 10px;
  white-space: nowrap;
}}
.body {{
  flex: 1;
  padding: 11px 14px;
  display: flex;
  flex-direction: column;
  gap: {body_gap};
  overflow: hidden;
}}
.card {{
  background: {theme['surfaceCard']};
  border: 1px solid {theme['borderSubtle']};
  border-radius: 12px;
  padding: {card_pad};
}}
.status-row {{
  display: flex;
  align-items: center;
  gap: 9px;
}}
.dot {{
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: {theme['activeDot']};
  flex-shrink: 0;
}}
.headline {{
  font-size: {headline_size};
  font-weight: 700;
  color: {theme['textPrimary']};
  line-height: 1.3;
}}
.subline {{
  margin-top: 4px;
  font-size: {subline_size};
  color: {theme['textSecondary']};
  font-variant-numeric: tabular-nums;
  line-height: 1.35;
}}
.btn-row {{
  display: flex;
  gap: 8px;
  margin-top: 9px;
}}
.btn {{
  flex: 1;
  text-align: center;
  font-size: {btn_font};
  font-weight: 600;
  border-radius: 9px;
  padding: {btn_pad};
  border: 1px solid transparent;
  line-height: 1.25;
}}
.btn-primary {{
  background: {theme['accentPrimary']};
  color: {theme['onAccent']};
}}
.btn-disconnect {{
  background: {theme['stoppedBg']};
  border-color: {theme['stoppedBorder']};
  color: {theme['stoppedText']};
}}
.btn-secondary {{
  background: {theme['surfaceSecondaryBtn']};
  border-color: {theme['borderSubtle']};
  color: {theme['textPrimary']};
  margin-top: 7px;
}}
.telemetry {{
  margin-top: 8px;
  background: {theme['activeBg']};
  border: 1px solid {theme['activeBorder']};
  border-radius: 9px;
  padding: 8px 10px;
}}
.tel-title {{
  font-size: 11.8px;
  font-weight: 700;
  color: {theme['activeText']};
  margin-bottom: 5px;
}}
.tel-grid {{
  display: grid;
  grid-template-columns: {tel_cols};
  gap: 4px 10px;
  font-size: {tel_font};
  color: {theme['activeText']};
  font-variant-numeric: tabular-nums;
  white-space: {tel_wrap};
  line-height: 1.32;
}}
.tel-grid span.lbl {{ opacity: 0.84; }}
.switch-row {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: {sw_pad};
  font-size: {sw_font};
  font-weight: 500;
  color: {theme['textPrimary']};
  line-height: 1.3;
}}
.div {{
  height: 1px;
  background: {theme['borderSubtle']};
}}
.sw {{
  width: 36px;
  height: 20px;
  border-radius: 999px;
  background: {theme['accentPrimary']};
  position: relative;
  flex-shrink: 0;
}}
.sw::after {{
  content: "";
  position: absolute;
  top: 2px;
  {sw_knob_css}
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: #FFFFFF;
}}
.phead {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 4px;
}}
.ptitle {{
  font-size: 13px;
  font-weight: 700;
  color: {theme['textPrimary']};
}}
.phint {{
  font-size: 11.5px;
  color: {theme['textSecondary']};
  margin-bottom: 7px;
  line-height: 1.3;
}}
.prow {{
  border: 1px solid {theme['borderSubtle']};
  background: {theme['surfaceInput']};
  border-radius: 9px;
  padding: 7.5px 10px;
  margin-bottom: 6px;
}}
.prow.active {{
  border-color: {theme['activeBorder']};
  background: {theme['activeBg']};
}}
.prow-top {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12.5px;
  font-weight: 700;
  color: {theme['textPrimary']};
}}
.prow.active .prow-top {{ color: {theme['activeText']}; }}
.prow-meta {{
  margin-top: 3px;
  font-size: 10.6px;
  color: {theme['textSecondary']};
  font-family: {prow_meta_css_font};
  font-variant-numeric: tabular-nums;
}}
.badge {{
  font-size: 10.5px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 5px;
  background: {theme['pendingBg']};
  border: 1px solid {theme['pendingBorder']};
  color: {theme['pendingText']};
  white-space: nowrap;
  flex-shrink: 0;
}}
.prow.active .badge {{
  background: transparent;
  border-color: {theme['activeBorder']};
  color: {theme['activeText']};
}}
.footer {{
  background: {theme['surfaceFooter']};
  border-top: 1px solid {theme['borderSubtle']};
  padding: 8.5px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 10.8px;
  color: {theme['textHint']};
  direction: ltr;
}}
</style>
</head>
<body>
<div class="frame">
  <div class="dialog">
    <div class="topbar">
      <div class="title">{esc(strings['appTitle'])}</div>
      <div class="chip">{esc(theme_chip)}</div>
      <div class="chip">{esc(native_name)}</div>
    </div>

    <div class="body">
      <div class="card">
        <div class="status-row">
          <span class="dot"></span>
          <div class="headline">{headline}</div>
        </div>
        <div class="subline">{subline}</div>

        <div class="btn-row">
          <div class="btn btn-primary">{esc(strings['reconnectPrimaryBtn'])}</div>
          <div class="btn btn-disconnect">{esc(strings['disconnectBtn'])}</div>
        </div>
        <div class="btn btn-secondary">{esc(strings['verifyBtnLabel'])}</div>

        <div class="telemetry">
          <div class="tel-title">{esc(strings['verifySuccessTitle'])}</div>
          <div class="tel-grid">
            <div><span class="lbl">{esc(strings['verifyExitIpLabel'])}:</span> {ltr_html(EXIT_IP)}</div>
            <div><span class="lbl">{esc(strings['verifyCountryLabel'])}:</span> {ltr_html(COUNTRY_ISO)}</div>
            <div><span class="lbl">{esc(strings['verifyTelegramDcLabel'])}:</span> {dc_val}</div>
            <div><span class="lbl">{esc(strings['verifyVoipUdpLabel'])}:</span> {voip_val}</div>
          </div>
        </div>
      </div>

      <div class="card" style="padding-top:5px;padding-bottom:8px;">
        <div class="switch-row"><span>{esc(strings['routeCallsLabel'])}</span><span class="sw"></span></div>
        <div class="div"></div>
        <div class="switch-row"><span>{esc(strings['autoStartLabel'])}</span><span class="sw"></span></div>
        <div class="div"></div>
        <div class="switch-row"><span>{esc(strings['killSwitchLabel'])}</span><span class="sw"></span></div>
        <div class="div"></div>
        <div class="switch-row"><span>{esc(strings['autoFailoverLabel'])}</span><span class="sw"></span></div>
        <div class="btn btn-secondary" style="margin-top:6px;">{esc(strings['networkBatteryToggleCollapsed'])}</div>
      </div>

      <div class="card">
        <div class="phead">
          <div class="ptitle">{profiles_heading}</div>
          <div class="chip">{esc(strings['pingFastestBtn'])}</div>
        </div>
        <div class="phint">{esc(strings['profileTapHint'])}</div>
        <div class="prow active">
          <div class="prow-top">
            <span>{ltr_html(CF_NAME)}</span>
            <span class="badge">{cf_badge}</span>
          </div>
          <div class="prow-meta">{cf_meta}</div>
        </div>
        <div class="prow" style="margin-bottom:0;">
          <div class="prow-top">
            <span>{ltr_html(DE_NAME)}</span>
            <span class="badge">{de_badge}</span>
          </div>
          <div class="prow-meta">{de_meta}</div>
        </div>
      </div>
    </div>

    <div class="footer">
      <span>In-Telegram dialog &middot; v{VERSION_LABEL}</span>
      <span>1:1 UI render (no personal data)</span>
    </div>
  </div>
</div>
</body>
</html>"""
    assert_clean_rendered(f"dialog-{lang_tag}-{'dark' if dark else 'light'}", html_doc)
    return html_doc


def build_companion_html(
    lang_tag: str,
    is_rtl: bool,
    dark: bool,
    strings: Dict[str, str],
    native_name: str,
    theme: Dict[str, str],
) -> str:
    direction = "rtl" if is_rtl else "ltr"
    font_stack = FONT_STACK_TW if lang_tag == "zh-TW" else FONT_STACK
    theme_chip = strings["themeToggleLight"] if dark else strings["themeToggleDark"]

    default_profile = java_format(esc(strings["defaultProfileName"]), "1")
    stopped_headline = java_format(esc(strings["statusStoppedWithProfile"]), default_profile)

    steps_html = "\n".join(
        f'          <div class="step">{esc(strings[f"launcherStep{i}"])}</div>'
        for i in range(1, 5)
    )

    pill_color = "rgba(241, 245, 249, 0.24)" if dark else "rgba(15, 23, 42, 0.22)"
    subtle_chrome = "rgba(255, 255, 255, 0.02)" if dark else "rgba(15, 23, 42, 0.025)"
    # Keep RTL/LTR breathable and ensure footer fits cleanly above gesture bar in all 6 locales
    is_verbose = lang_tag in ("ru", "fa", "ar")
    step_lh = "1.44" if is_rtl else "1.38"
    step_fs = "11.9px" if is_verbose else "12.2px"
    step_gap = "5.5px" if is_verbose else "6.5px"
    card_pad = "13px 15px"
    btn_pad = "10px 12px"

    html_doc = f"""<!doctype html>
<html lang="{esc(lang_tag)}" dir="ltr">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0;
  padding: 0;
  width: 400px;
  height: 890px;
  background: {theme['surfaceBase']};
  font-family: {font_stack};
  -webkit-font-smoothing: antialiased;
  overflow: hidden;
}}
.screen {{
  position: fixed;
  left: 0;
  top: 0;
  width: 400px;
  height: 890px;
  display: flex;
  flex-direction: column;
  background: {theme['surfaceBase']};
  direction: {direction};
}}
.safe-top {{
  height: 24px;
  background: {subtle_chrome};
  flex-shrink: 0;
}}
.topbar {{
  display: flex;
  align-items: center;
  padding: 11px 18px 10px;
  gap: 6px;
  border-bottom: 1px solid {theme['borderSubtle']};
  flex-shrink: 0;
}}
.title {{
  flex: 1;
  font-size: 19px;
  font-weight: 700;
  color: {theme['textPrimary']};
}}
.chip {{
  min-height: 38px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 6px 11px;
  border-radius: 8px;
  border: 1px solid {theme['borderSubtle']};
  background: {theme['surfaceSecondaryBtn']};
  color: {theme['textPrimary']};
  font-size: 12px;
  font-weight: 700;
  white-space: nowrap;
}}
.content {{
  flex: 1;
  padding: 14px 18px 4px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  overflow: hidden;
}}
.card {{
  background: {theme['surfaceCard']};
  border: 1px solid {theme['borderSubtle']};
  border-radius: 12px;
  padding: {card_pad};
}}
.status-heading {{
  font-size: 12.2px;
  font-weight: 700;
  color: {theme['textSecondary']};
  margin-bottom: 7px;
}}
.state-row {{
  display: flex;
  align-items: center;
  gap: 9px;
}}
.dot {{
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}}
.dot-red {{ background: {theme['stoppedDot']}; }}
.dot-blue {{ background: {theme['pendingDot']}; }}
.state-headline {{
  font-size: 14.6px;
  font-weight: 700;
  color: {theme['stoppedText']};
  line-height: 1.3;
}}
.helper {{
  margin-top: 6px;
  font-size: 12.4px;
  color: {theme['textSecondary']};
  line-height: 1.4;
}}
.btn {{
  width: 100%;
  text-align: center;
  font-size: 13px;
  font-weight: 700;
  border-radius: 10px;
  padding: {btn_pad};
  border: 1px solid transparent;
  line-height: 1.26;
}}
.btn-primary {{
  background: {theme['accentPrimary']};
  color: {theme['onAccent']};
  margin-top: 11px;
}}
.btn-secondary {{
  background: {theme['surfaceSecondaryBtn']};
  border-color: {theme['borderSubtle']};
  color: {theme['textPrimary']};
}}
.card-title {{
  font-size: 14.6px;
  font-weight: 700;
  color: {theme['textPrimary']};
  margin-bottom: 9px;
}}
.check-item {{
  display: flex;
  align-items: center;
  gap: 9px;
  margin-bottom: 6.5px;
  font-size: 12.6px;
  color: {theme['textSecondary']};
  line-height: 1.32;
}}
.guide {{
  margin-top: 9px;
  display: flex;
  flex-direction: column;
  gap: {step_gap};
}}
.step {{
  font-size: {step_fs};
  color: {theme['textSecondary']};
  line-height: {step_lh};
}}
.footer {{
  margin-top: auto;
  padding: 6px 0 6px;
  text-align: center;
  font-size: 11px;
  font-family: {MONO_STACK};
  color: {theme['textSecondary']};
  opacity: 0.65;
  direction: ltr;
}}
.safe-bottom {{
  height: 26px;
  background: {subtle_chrome};
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}}
.gesture-pill {{
  width: 112px;
  height: 4px;
  border-radius: 999px;
  background: {pill_color};
}}
</style>
</head>
<body>
<div class="screen">
  <div class="safe-top"></div>

  <div class="topbar">
    <div class="title">{esc(strings['appTitle'])}</div>
    <div class="chip">{esc(theme_chip)}</div>
    <div class="chip">{esc(native_name)}</div>
  </div>

  <div class="content">
    <div class="card">
      <div class="status-heading">{esc(strings['launcherStatusHeading'])}</div>
      <div class="state-row">
        <span class="dot dot-red"></span>
        <div class="state-headline">{stopped_headline}</div>
      </div>
      <div class="helper">{esc(strings['statusEmptyHint'])}</div>
      <div class="btn btn-primary">{esc(strings['quickWarpBtn'])}</div>
      <div class="btn btn-secondary" style="margin-top:10px;">{esc(strings['launcherManageSecondaryBtn'])}</div>
    </div>

    <div class="card">
      <div class="card-title">{esc(strings['readinessHeading'])}</div>
      <div class="check-item">
        <span class="dot dot-red"></span>
        <span>{esc(strings['readinessServerMissing'])}</span>
      </div>
      <div class="check-item">
        <span class="dot dot-blue"></span>
        <span>{esc(strings['readinessHookMissing'])}</span>
      </div>
      <div class="check-item">
        <span class="dot dot-red"></span>
        <span>{esc(strings['readinessHsStopped'])}</span>
      </div>
      <div class="btn btn-secondary" style="margin-top:8px;">{esc(strings['allowUnrestrictedBatteryBtn'])}</div>
      <div class="btn btn-secondary" style="margin-top:7px;">{esc(strings['launcherStepsExpanded'])}</div>
      <div class="guide">
{steps_html}
      </div>
      <div class="btn btn-secondary" style="margin-top:10px;">{esc(strings['cleanAllCacheBtn'])}</div>
    </div>

    <div class="footer">WireGuard Plus &middot; v{VERSION_LABEL}</div>
  </div>

  <div class="safe-bottom">
    <div class="gesture-pill"></div>
  </div>
</div>
</body>
</html>"""
    assert_clean_rendered(f"companion-{lang_tag}-{'dark' if dark else 'light'}", html_doc)
    return html_doc


def prepare(manifest_path: Path, single_test: bool, qa_dir: Path | None, only: set[str] | None) -> None:
    SCREENS_OUT.mkdir(parents=True, exist_ok=True)
    work_dir = manifest_path.parent / (manifest_path.stem + "_html")
    work_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = qa_dir if qa_dir else (work_dir / "raw")
    raw_dir.mkdir(parents=True, exist_ok=True)

    themes = parse_theme_tokens(THEME_JAVA)
    native_names = parse_native_names(LOCALE_JAVA)

    jobs = []
    for lang_tag, slug, filename, is_rtl in LOCALES:
        if only is not None and slug not in only and lang_tag.lower() not in only:
            continue
        strings = parse_locale_strings(I18N_DIR / filename)
        native_name = native_names[lang_tag]
        for dark in (True, False):
            theme = themes["dark" if dark else "light"]
            mode_suffix = "" if dark else "-light"

            dlg_name = f"android-dialog-{slug}{mode_suffix}-v221"
            dlg_html = build_dialog_html(lang_tag, is_rtl, dark, strings, native_name, theme)
            dlg_html_path = work_dir / f"{dlg_name}.html"
            dlg_html_path.write_text(dlg_html, encoding="utf-8")
            jobs.append({
                "name": dlg_name,
                "kind": "dialog",
                "width": 420,
                "height": 820,
                "scale": 3,
                "expected_size": [1260, 2460],
                "url": dlg_html_path.resolve().as_uri(),
                "raw_png": str((raw_dir / f"{dlg_name}.png").resolve()),
                "out_webp": str((SCREENS_OUT / f"{dlg_name}.webp").resolve()),
            })

            cmp_name = f"android-companion-{slug}{mode_suffix}-v221"
            cmp_html = build_companion_html(lang_tag, is_rtl, dark, strings, native_name, theme)
            cmp_html_path = work_dir / f"{cmp_name}.html"
            cmp_html_path.write_text(cmp_html, encoding="utf-8")
            jobs.append({
                "name": cmp_name,
                "kind": "companion",
                "width": 400,
                "height": 890,
                "scale": 3,
                "expected_size": [1200, 2670],
                "url": cmp_html_path.resolve().as_uri(),
                "raw_png": str((raw_dir / f"{cmp_name}.png").resolve()),
                "out_webp": str((SCREENS_OUT / f"{cmp_name}.webp").resolve()),
            })

    if single_test:
        jobs = jobs[:1]

    manifest = {
        "work_dir": str(work_dir.resolve()),
        "keep_raw": bool(qa_dir),
        "jobs": jobs,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[prepare] Emitted {len(jobs)} job(s) to {manifest_path}")


def finalize(manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for job in manifest["jobs"]:
        raw_png = Path(job["raw_png"])
        out_webp = Path(job["out_webp"])
        expected = tuple(job["expected_size"])
        if not raw_png.exists():
            raise RuntimeError(f"Missing raw PNG: {raw_png}")
        with Image.open(raw_png) as im:
            if im.size != expected:
                raise RuntimeError(f"{job['name']}: expected size {expected}, got {im.size}")
            rgb = im.convert("RGB")
            rgb.save(out_webp, format="WEBP", quality=93, method=6)
        print(f"[finalize] SAVED {out_webp.name} size={expected[0]}x{expected[1]} bytes={out_webp.stat().st_size}")

    work_dir = Path(manifest["work_dir"])
    if work_dir.exists():
        shutil.rmtree(work_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Render v2.2.1 Android locale screenshots.")
    parser.add_argument("--prepare", type=Path, help="Emit HTML wrappers and job manifest JSON.")
    parser.add_argument("--finalize", type=Path, help="Convert rendered PNGs to WebP and verify sizes.")
    parser.add_argument("--single-test", action="store_true", help="Emit only the first job for smoke testing.")
    parser.add_argument("--only", type=str, default="", help="Comma-separated locale slugs (e.g. en,ar).")
    parser.add_argument("--qa-dir", type=Path, default=None, help="Optional dir to keep raw PNGs.")
    args = parser.parse_args()

    only_set = {x.strip().lower() for x in args.only.split(",") if x.strip()} if args.only else None
    if args.prepare:
        prepare(args.prepare, args.single_test, args.qa_dir, only_set)
        return 0
    if args.finalize:
        finalize(args.finalize)
        return 0
    parser.error("Specify --prepare or --finalize")
    return 2


if __name__ == "__main__":
    sys.exit(main())
