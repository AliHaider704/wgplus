"""Serve desktop-win/frontend/dist/ with RFC 5737 mock state and convert 2x PNGs to WebP."""
import argparse
import functools
import http.server
import json
import mimetypes
import socketserver
import threading
import time
import urllib.parse
from pathlib import Path
from PIL import Image

REPO = Path(__file__).resolve().parent.parent
DIST_DIR = REPO / "desktop-win" / "frontend" / "dist"
ASSETS_OUT = REPO / "docs" / "assets"
SCREENS_OUT = ASSETS_OUT / "screens"

LANG_ORDER = [
    ("en", "en"),
    ("ar", "ar"),
    ("ru", "ru"),
    ("fa", "fa"),
    ("zh-cn", "zh-CN"),
    ("zh-tw", "zh-TW"),
]

# Static 2800x1880 (1400x940 @ scale=2) dashboard zooms so all 4 cards + v2.2.1 footer fit cleanly.
STATIC_ZOOM = {
    "en": None,
    "ar": 0.93,
    "ru": 0.89,
    "fa": 0.93,
    "zh-CN": None,
    "zh-TW": None,
}

# 4K animated 3840x2580 (1280x860 @ scale=3) dashboard zooms so all 4 cards + v2.2.1 footer fit cleanly.
ANIM_ZOOM = {
    "en": 0.90,
    "ar": 0.85,
    "ru": 0.81,
    "fa": 0.85,
    "zh-CN": 0.90,
    "zh-TW": 0.90,
}

MAX_ANIM_BYTES = int(2.5 * 1024 * 1024)

SHOTS = [
    # Round 1 (already verified, kept for reproducibility)
    {"name": "win-ru-v221", "lang": "ru", "theme": "dark", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-ru-light-v221", "lang": "ru", "theme": "light", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-fa-v221", "lang": "fa", "theme": "dark", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-fa-light-v221", "lang": "fa", "theme": "light", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-zh-cn-v221", "lang": "zh-CN", "theme": "dark", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-zh-cn-light-v221", "lang": "zh-CN", "theme": "light", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-zh-tw-v221", "lang": "zh-TW", "theme": "dark", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    {"name": "win-zh-tw-light-v221", "lang": "zh-TW", "theme": "light", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round1"},
    # Round 2 static (10 new 2800x1880 shots)
    {"name": "win-en-v221", "lang": "en", "theme": "dark", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-en-light-v221", "lang": "en", "theme": "light", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-en-diag-v221", "lang": "en", "theme": "dark", "diag": True, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-ar-v221", "lang": "ar", "theme": "dark", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-ar-light-v221", "lang": "ar", "theme": "light", "diag": False, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-ar-diag-v221", "lang": "ar", "theme": "dark", "diag": True, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-ru-diag-v221", "lang": "ru", "theme": "dark", "diag": True, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-fa-diag-v221", "lang": "fa", "theme": "dark", "diag": True, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-zh-cn-diag-v221", "lang": "zh-CN", "theme": "dark", "diag": True, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
    {"name": "win-zh-tw-diag-v221", "lang": "zh-TW", "theme": "dark", "diag": True, "width": 1400, "height": 940, "scale": 2, "group": "round2-static"},
]

ANIM_FRAMES = []
for _slug, _lang in LANG_ORDER:
    ANIM_FRAMES.extend([
        {"name": f"anim-{_slug}-0-dark", "lang": _lang, "theme": "dark", "diag": False, "width": 1280, "height": 860, "scale": 3, "anim": True, "slug": _slug, "frame": 0, "group": "round2-anim"},
        {"name": f"anim-{_slug}-1-light", "lang": _lang, "theme": "light", "diag": False, "width": 1280, "height": 860, "scale": 3, "anim": True, "slug": _slug, "frame": 1, "group": "round2-anim"},
        {"name": f"anim-{_slug}-2-diag", "lang": _lang, "theme": "dark", "diag": True, "width": 1280, "height": 860, "scale": 3, "anim": True, "slug": _slug, "frame": 2, "group": "round2-anim"},
    ])

ALL_SHOTS = SHOTS + ANIM_FRAMES

MOCK_JS = r"""
(() => {
  const params = new URLSearchParams(location.search);
  const lang = params.get("lang") || "ru";
  const theme = params.get("theme") === "light" ? "light" : "dark";
  const openDiag = params.get("diag") === "1";
  const nowSec = Math.floor(Date.now() / 1000);

  const rxHistory = [
    120, 180, 260, 240, 310, 480, 620, 540, 720, 880,
    960, 840, 790, 910, 1140, 1320, 1280, 1080, 940, 890,
    1120, 1380, 1520, 1460, 1290, 1180, 1040, 1210, 1350, 1410,
    1260, 1190, 1080, 1250, 1480, 1620, 1540, 1380, 1220, 1140,
    1310, 1490, 1580, 1420, 1280, 1160, 1340, 1520, 1660, 1510,
    1390, 1270, 1190, 1360, 1480, 1590, 1470, 1350, 1420, 1480
  ].map((kb) => kb * 1024);

  const txHistory = [
    40, 55, 72, 68, 90, 120, 145, 130, 160, 195,
    210, 185, 170, 200, 240, 275, 260, 220, 195, 185,
    230, 285, 310, 295, 260, 240, 215, 250, 280, 290,
    255, 245, 220, 260, 305, 330, 315, 280, 250, 235,
    270, 305, 325, 290, 260, 240, 275, 310, 340, 310,
    285, 260, 245, 280, 305, 325, 300, 275, 290, 305
  ].map((kb) => kb * 1024);

  const state = {
    settings: {
      language: lang,
      theme: theme,
      activeProfileId: "cf-smart-1",
      autoStart: true,
      autoConnectOnTelegram: true,
      autoDisconnectOnTelegramExit: false,
      autoConnectOnLaunch: true,
      killSwitch: true,
      minimizeToTray: true,
      autoFailover: true,
      blockIpv6InTunnel: true,
      dohEnabled: true,
      cfTransportMode: "auto",
      cfStripingMode: "auto",
      guardMode: "strict",
      socksAuthEnabled: true,
      socksUser: "tg-local",
      socksPort: 10808,
      httpProxyEnabled: false,
      channelInvitedV4: true,
      telemetryOptIn: false,
      usageCounterOptOut: false,
    },
    profiles: [
      {
        id: "cf-smart-1",
        name: "Smart Cloudflare (MASQUE + WARP)",
        endpoint: "engage.cloudflareclient.com:2408",
        mtu: 1180,
        awgParams: "Jc=4 Jmin=40 Jmax=70",
        lastPingMs: 38,
      },
      {
        id: "eu-home-2",
        name: "Frankfurt WireGuard",
        endpoint: "198.51.100.10:51820",
        mtu: 1280,
        awgParams: "Jc=5 Jmin=32 Jmax=64",
        lastPingMs: 62,
      },
      {
        id: "amz-backup-3",
        name: "Amsterdam AWG 1.5",
        endpoint: "203.0.113.42:443",
        mtu: 1280,
        awgParams: "Jc=6 Jmin=50 Jmax=120",
        lastPingMs: 74,
      },
    ],
    clients: [
      {
        id: "tg-desktop",
        displayName: "Telegram Desktop",
        exePath: "C:\\Program Files\\Telegram Desktop\\Telegram.exe",
        running: true,
        enabled: true,
        autoDetected: true,
        isMsix: false,
        isPortable: false,
        activeConns: 6,
        rxBytes: 184 * 1024 * 1024,
        txBytes: 34 * 1024 * 1024,
      },
      {
        id: "ayugram-port",
        displayName: "AyuGram Portable",
        exePath: "D:\\Apps\\AyuGram\\AyuGram.exe",
        running: false,
        enabled: true,
        autoDetected: true,
        isMsix: false,
        isPortable: true,
        activeConns: 0,
        rxBytes: 0,
        txBytes: 0,
      },
    ],
    portableMode: false,
    dataDir: "%LOCALAPPDATA%\\WireGuardPlus",
    connected: true,
    connecting: false,
    phase: "connected",
    opEpoch: 12,
    connectedSinceUnix: nowSec - 4920,
    activeProfileId: "cf-smart-1",
    lastError: "",
    lastErrorEpoch: 0,
    proxyUri: "tg://socks?server=127.0.0.1&port=10808&user=tg-local&pass=REDACTED",
    stats: {
      running: true,
      killSwitch: true,
      socksPort: 10808,
      httpPort: 0,
      rxBytes: 184 * 1024 * 1024,
      txBytes: 34 * 1024 * 1024,
      rxBps: 1480 * 1024,
      txBps: 305 * 1024,
      handshakeAgeSec: 12,
      lastHandshakeUnix: nowSec - 12,
      activeTcpConns: 6,
      activeUdpAssocs: 2,
      blockedLocalAttempts: 0,
      voipTunActive: true,
      isAdmin: true,
      handshakeHealthy: true,
      socksAuthRejectCount: 0,
      resolvedEndpoint: "198.51.100.14:2408",
      activeMtu: 1180,
      activeTransport: "MASQUE_H3",
      activeChannels: 4,
      clients: [],
    },
    guardEvents: [],
    rxHistory,
    txHistory,
  };

  const diagReport = [
    "WireGuard Plus v2.2.1 (Windows x64) - Synthetic Demo Diagnostics",
    "Runtime: Go 1.27.5 | Wails v2.17.1 | Transport: MASQUE_H3 (4 channels)",
    "Active Profile: Smart Cloudflare (MASQUE + WARP) [198.51.100.14:2408]",
    "Live MTU: 1180 (nested-VPN safe clamp) | Handshake: 12s ago (healthy)",
    "Local Guard: Strict (Telegram clients only) | Blocked attempts: 0",
    "Anonymous Usage Counter: Enabled (7 fields, <=512 B, zero IP storage, opt-out 1-tap)",
    "Auto Crash Telemetry: Opt-in (currently OFF)",
    "Update Gate: Ed25519 offline-signed manifest verified (minSupportedVersion = 2.2.1)",
    "Redaction: All keys, tokens, credentials, and real IPs stripped locally.",
  ].join("\n");

  const noop = async () => ({});
  window.runtime = {
    EventsOn: () => {},
    BrowserOpenURL: () => {},
  };
  window.go = {
    main: {
      App: {
        GetBootstrapState: async () => structuredClone(state),
        GetAppVersion: async () => "2.2.1",
        CheckForUpdate: async () => ({ checkedOk: true, available: false }),
        GetWhatsNew: async () => null,
        AckWhatsNew: noop,
        GetDiagnosticReport: async () => diagReport,
        VerifyRouteAndCalls: async () => ({
          exitIp: "198.51.100.14",
          country: "DE",
          latencyMs: 38,
          dcOk: true,
          dcMs: 41,
          udpReady: true,
          udpMs: 46,
        }),
        UpdateSettings: noop,
        SetTelemetryConsent: noop,
        SetUsageCounterOptOut: noop,
        ClearLastError: noop,
        ClearDiagnostics: noop,
        SaveDiagnosticReport: noop,
        SendDiagnosticReportNow: noop,
        OpenGitHubBugReport: noop,
        OpenOfficialChannel: noop,
        AcknowledgeOfficialChannel: noop,
        HideToTray: noop,
        QuitApp: noop,
        Connect: noop,
        Disconnect: noop,
        CancelOrDisconnect: noop,
        QuickConnectWarp: noop,
        EnableAwg15AndReconnect: noop,
        EnableVoipTunAdmin: noop,
        ApplyProxyToClient: async () => ({ clipboardCopied: false }),
        ToggleClientEnabled: noop,
        RemoveCustomClient: noop,
        ScanTelegramClients: noop,
        AddCustomClientDialog: noop,
        CopyProxyLink: noop,
        SelectProfile: noop,
        PingAllProfiles: noop,
        PingProfile: noop,
        DeleteProfile: noop,
        SaveProfile: noop,
        GetAwgPreset: async () => "",
        ImportConfFileDialog: noop,
        ImportConfText: noop,
        ImportQRFileDialog: noop,
        ImportQRBytesBase64: noop,
        ImportQRFromClipboard: noop,
        ExportConfFileDialog: noop,
        ExportProfileQR: noop,
        ExportEncryptedBackupDialog: noop,
        ImportEncryptedBackupDialog: noop,
        DiscoverOptimalMTUForProfile: noop,
        RegenerateSocksCredentials: noop,
        ApproveBlockedClientPath: noop,
        ApplySelfUpdate: noop,
      },
    },
  };

  window.addEventListener("load", () => {
    setTimeout(() => {
      for (const id of [
        "modal-telemetry-consent",
        "modal-channel",
        "upd-overlay",
        "modal-whats-new",
      ]) {
        const node = document.getElementById(id);
        if (node) node.classList.add("hidden");
      }
      if (openDiag) {
        document.getElementById("btn-open-diagnostics")?.click();
      }
      document.documentElement.dataset.shotReady = "1";
    }, 350);
  });
})();
"""


class ShotHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".js": "application/javascript; charset=utf-8",
        ".mjs": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".svg": "image/svg+xml",
    }

    def guess_type(self, path):
        lower = str(path).lower()
        if lower.endswith(".js") or lower.endswith(".mjs"):
            return "application/javascript; charset=utf-8"
        if lower.endswith(".css"):
            return "text/css; charset=utf-8"
        if lower.endswith(".html"):
            return "text/html; charset=utf-8"
        ctype = super().guess_type(path)
        return ctype or mimetypes.guess_type(path)[0] or "application/octet-stream"

    def do_GET(self):
        if self.path.startswith("/__mock.js"):
            data = MOCK_JS.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/":
            qs = urllib.parse.parse_qs(parsed.query)
            shot_lang = (qs.get("lang") or [""])[0]
            is_diag = (qs.get("diag") or ["0"])[0] == "1"
            is_anim = (qs.get("anim") or ["0"])[0] == "1"
            extra_css = ""
            if not is_diag:
                zoom_map = ANIM_ZOOM if is_anim else STATIC_ZOOM
                z = zoom_map.get(shot_lang)
                if z is not None:
                    extra_css = f".app-shell{{zoom:{z};}}"
            html = (DIST_DIR / "index.html").read_text(encoding="utf-8")
            inject = (
                '<script src="/__mock.js"></script>\n'
                f"<style>html,body{{overflow:hidden;}}::-webkit-scrollbar{{display:none;}}{extra_css}</style>\n"
            )
            if "</head>" not in html:
                raise RuntimeError("Missing </head> marker in desktop-win/frontend/dist/index.html")
            html = html.replace("</head>", inject + "</head>", 1)
            data = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        return super().do_GET()

    def log_message(self, fmt, *args):
        return


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve_forever(port_file: Path | None, stop_file: Path | None) -> None:
    if not (DIST_DIR / "index.html").is_file():
        raise FileNotFoundError(f"Missing dist index.html: {DIST_DIR / 'index.html'}")
    handler = functools.partial(ShotHandler, directory=str(DIST_DIR))
    with ReusableTCPServer(("127.0.0.1", 0), handler) as httpd:
        port = httpd.server_address[1]
        if port_file is not None:
            port_file.parent.mkdir(parents=True, exist_ok=True)
            port_file.write_text(str(port), encoding="utf-8")
        print(f"PORT={port}", flush=True)

        if stop_file is not None:
            def watch_stop() -> None:
                while not stop_file.exists():
                    time.sleep(0.1)
                httpd.shutdown()

            t = threading.Thread(target=watch_stop, daemon=True)
            t.start()

        try:
            httpd.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()


def select_shots(only: str | None, group: str | None = None) -> list[dict]:
    pool = ALL_SHOTS
    if group == "round2-all":
        pool = [s for s in ALL_SHOTS if s["group"] in ("round2-static", "round2-anim")]
    elif group:
        pool = [s for s in ALL_SHOTS if s["group"] == group]
        if not pool:
            raise ValueError(f"Unknown shot group: {group}")
    if not only:
        return list(pool)
    wanted = [item.strip() for item in only.split(",") if item.strip()]
    by_name = {s["name"]: s for s in ALL_SHOTS}
    missing = [name for name in wanted if name not in by_name]
    if missing:
        raise ValueError(f"Unknown shot name(s): {', '.join(missing)}")
    return [by_name[name] for name in wanted]


def convert_pngs(raw_dir: Path, only: str | None, group: str | None = None) -> None:
    SCREENS_OUT.mkdir(parents=True, exist_ok=True)
    ASSETS_OUT.mkdir(parents=True, exist_ok=True)
    targets = select_shots(only, group)

    static_targets = [s for s in targets if not s.get("anim")]
    for shot in static_targets:
        raw_png = raw_dir / f"{shot['name']}.png"
        if not raw_png.is_file() or raw_png.stat().st_size == 0:
            raise FileNotFoundError(f"Missing or empty raw PNG: {raw_png}")
        out_webp = SCREENS_OUT / f"{shot['name']}.webp"
        expected = (shot["width"] * shot["scale"], shot["height"] * shot["scale"])
        with Image.open(raw_png) as im:
            rgb = im.convert("RGB")
            if rgb.size != expected:
                raise RuntimeError(f"Unexpected PNG size for {shot['name']}: {rgb.size} (expected {expected})")
            rgb.save(out_webp, format="WEBP", quality=93, method=6)
        with Image.open(out_webp) as check_im:
            w, h = check_im.size
        size_bytes = out_webp.stat().st_size
        print(f"SAVED {out_webp.relative_to(REPO)} {w}x{h} {size_bytes} bytes")

    anim_by_slug: dict[str, list[dict]] = {}
    for shot in targets:
        if shot.get("anim"):
            anim_by_slug.setdefault(shot["slug"], []).append(shot)

    for slug, group_shots in anim_by_slug.items():
        group_shots.sort(key=lambda s: s["frame"])
        frames = []
        for shot in group_shots:
            raw_png = raw_dir / f"{shot['name']}.png"
            if not raw_png.is_file() or raw_png.stat().st_size == 0:
                raise FileNotFoundError(f"Missing or empty anim frame PNG: {raw_png}")
            expected = (shot["width"] * shot["scale"], shot["height"] * shot["scale"])
            with Image.open(raw_png) as im:
                rgb = im.convert("RGB")
                if rgb.size != expected:
                    raise RuntimeError(f"Unexpected frame size for {shot['name']}: {rgb.size} (expected {expected})")
                frames.append(rgb.copy())
        if len(frames) != 3:
            raise RuntimeError(f"Expected 3 frames for {slug}, got {len(frames)}")
        out_webp = ASSETS_OUT / f"windows-demo-{slug}-v221.webp"
        frames[0].save(
            out_webp,
            format="WEBP",
            save_all=True,
            append_images=frames[1:],
            duration=2400,
            loop=0,
            lossless=True,
            quality=80,
            method=4,
        )
        size_bytes = out_webp.stat().st_size
        with Image.open(out_webp) as check_im:
            n_frames = getattr(check_im, "n_frames", 1)
            loop_val = check_im.info.get("loop", -1)
            w, h = check_im.size
            for idx in range(n_frames):
                check_im.seek(idx)
                check_im.load()
        if (w, h) != (3840, 2580) or n_frames != 3 or loop_val != 0:
            raise RuntimeError(f"Animated WebP verification failed for {out_webp.name}: {(w, h)} frames={n_frames} loop={loop_val}")
        status = "OVER_2_5MB" if size_bytes > MAX_ANIM_BYTES else "OK"
        print(f"ANIM {out_webp.relative_to(REPO)} {w}x{h} frames={n_frames} loop={loop_val} {size_bytes} bytes ({size_bytes/1024/1024:.2f} MB) [{status}]")


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture Windows v2.2.1 localized UI screenshots.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--manifest", action="store_true", help="Emit JSON shot manifest.")
    group.add_argument("--serve", action="store_true", help="Serve dist/ with mock state.")
    group.add_argument("--convert", action="store_true", help="Convert raw PNGs to WebP.")
    parser.add_argument("--port-file", type=Path, default=None)
    parser.add_argument("--stop-file", type=Path, default=None)
    parser.add_argument("--raw-dir", type=Path, default=None)
    parser.add_argument("--only", type=str, default=None)
    parser.add_argument("--group", type=str, default=None)
    args = parser.parse_args()

    if args.manifest:
        shots = select_shots(args.only, args.group)
        print(json.dumps({"shots": shots}, indent=2))
    elif args.serve:
        serve_forever(args.port_file, args.stop_file)
    elif args.convert:
        if args.raw_dir is None:
            raise ValueError("--raw-dir is required with --convert")
        convert_pngs(args.raw_dir, args.only, args.group)


if __name__ == "__main__":
    main()
