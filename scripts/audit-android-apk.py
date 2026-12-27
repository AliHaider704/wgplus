#!/usr/bin/env python3
"""
Portable static APK, ELF/ABI, and 16 KB page-alignment auditor for WireGuard Plus.
Uses Python 3 standard library only so it runs identically on Windows and Linux CI.
"""

from __future__ import annotations

import argparse
import glob
import pathlib
import re
import struct
import sys
import zipfile
from typing import Dict, List, Optional, Tuple

EXPECTED_MACHINE_BY_ABI: Dict[str, Tuple[int, int]] = {
    # abi: (e_machine, expected_ei_class)
    "arm64-v8a": (183, 2),    # EM_AARCH64, ELFCLASS64
    "armeabi-v7a": (40, 1),   # EM_ARM, ELFCLASS32
    "armeabi": (40, 1),       # EM_ARM, ELFCLASS32
    "x86_64": (62, 2),        # EM_X86_64, ELFCLASS64
    "x86": (3, 1),            # EM_386, ELFCLASS32
}

REQUIRED_CORE_SO = ("libgojni.so",)
KNOWN_APP_SO = ("libgojni.so", "libconscrypt_jni.so", "libspake2.so")
REQUIRED_DEX_DESCRIPTORS = (
    b"Lorg/bouncycastle/crypto/signers/Ed25519Signer;",
    b"Lorg/bouncycastle/crypto/params/Ed25519PublicKeyParameters;",
    b"Lorg/bouncycastle/math/ec/rfc8032/Ed25519;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocale;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocaleEn;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocaleAr;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocaleRu;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocaleFa;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocaleZhCn;",
    b"Lorg/telegram/wgplus/module/i18n/WgLocaleZhTw;",
)
PAGE_16KB = 0x4000
PAGE_4KB = 0x1000
PT_LOAD = 1


def parse_elf_info(data: bytes) -> Tuple[int, int, List[int]]:
    """Parse ELF header and PT_LOAD p_align values from raw .so bytes."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not a valid ELF binary (bad magic or truncated)")

    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:
        raise ValueError(f"unsupported ELF endianness ei_data={ei_data}")

    if ei_class == 1:
        # ELF32 header: e_machine(H @18), e_phoff(I @28), e_phentsize(H @42), e_phnum(H @44)
        e_machine = struct.unpack_from("<H", data, 18)[0]
        e_phoff = struct.unpack_from("<I", data, 28)[0]
        e_phentsize = struct.unpack_from("<H", data, 42)[0]
        e_phnum = struct.unpack_from("<H", data, 44)[0]
    elif ei_class == 2:
        if len(data) < 64:
            raise ValueError("truncated ELF64 header")
        # ELF64 header: e_machine(H @18), e_phoff(Q @32), e_phentsize(H @54), e_phnum(H @56)
        e_machine = struct.unpack_from("<H", data, 18)[0]
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize = struct.unpack_from("<H", data, 54)[0]
        e_phnum = struct.unpack_from("<H", data, 56)[0]
    else:
        raise ValueError(f"unsupported ELF class ei_class={ei_class}")

    load_aligns: List[int] = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + e_phentsize > len(data):
            raise ValueError(f"program header {idx} out of bounds")
        if ei_class == 1:
            p_type = struct.unpack_from("<I", data, off)[0]
            p_align = struct.unpack_from("<I", data, off + 28)[0]
        else:
            p_type = struct.unpack_from("<I", data, off)[0]
            p_align = struct.unpack_from("<Q", data, off + 48)[0]
        if p_type == PT_LOAD:
            load_aligns.append(p_align)

    if not load_aligns:
        raise ValueError("no PT_LOAD program headers found")

    return ei_class, e_machine, load_aligns


def infer_expected_abis(apk_path: pathlib.Path, explicit: Optional[str]) -> List[str]:
    if explicit:
        return [a.strip() for a in explicit.split(",") if a.strip()]
    name = apk_path.name.lower()
    if "-arm64-v8a" in name:
        return ["arm64-v8a"]
    if "-armeabi-v7a" in name:
        return ["armeabi-v7a"]
    if "-x86_64" in name:
        return ["x86_64"]
    return ["arm64-v8a", "armeabi-v7a"]


def format_align(align_bytes: int) -> str:
    if align_bytes >= 1024 and align_bytes % 1024 == 0:
        return f"{align_bytes // 1024} KB (0x{align_bytes:x})"
    return f"{align_bytes} B (0x{align_bytes:x})"


def audit_apk(
    apk_path: pathlib.Path,
    expected_abis: List[str],
    strict_16kb: bool,
) -> Tuple[bool, int]:
    """Audit one APK. Returns (passed_hard_checks, warning_count)."""
    if not apk_path.is_file():
        print(f"[FAIL] APK not found: {apk_path}")
        return False, 0

    hard_fail = False
    warnings = 0
    size_mb = apk_path.stat().st_size / (1024.0 * 1024.0)
    print(f"\n=== Auditing APK: {apk_path} ({size_mb:.2f} MiB) ===")
    print(f"Expected ABIs: {', '.join(expected_abis)}")

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
        has_manifest = "AndroidManifest.xml" in names

        if not has_manifest:
            print("  [FAIL] Missing AndroidManifest.xml")
            hard_fail = True
        if not dex_files:
            print("  [FAIL] Missing classes*.dex")
            hard_fail = True
        else:
            print(f"  [PASS] DEX & Manifest present ({len(dex_files)} dex file(s))")
            dex_blobs = [zf.read(df) for df in dex_files]
            missing_desc = [
                desc.decode("ascii")
                for desc in REQUIRED_DEX_DESCRIPTORS
                if not any(desc in blob for blob in dex_blobs)
            ]
            if missing_desc:
                print(f"  [FAIL] Missing required DEX descriptor(s): {', '.join(missing_desc)}")
                hard_fail = True
            else:
                print(f"  [PASS] Required DEX descriptors present ({len(REQUIRED_DEX_DESCRIPTORS)}/{len(REQUIRED_DEX_DESCRIPTORS)})")

        so_entries: Dict[str, Dict[str, zipfile.ZipInfo]] = {}
        for info in zf.infolist():
            parts = info.filename.split("/")
            if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
                so_entries.setdefault(parts[1], {})[parts[2]] = info

        # Check expected ABIs exist and contain required core .so
        for abi in expected_abis:
            libs = so_entries.get(abi, {})
            if not libs:
                print(f"  [FAIL] Missing expected ABI directory lib/{abi}/")
                hard_fail = True
                continue
            for core_lib in REQUIRED_CORE_SO:
                if core_lib not in libs:
                    print(f"  [FAIL] Missing {core_lib} in lib/{abi}/")
                    hard_fail = True
            for known in KNOWN_APP_SO:
                if known not in libs:
                    print(f"  [WARN] Optional/third-party {known} absent in lib/{abi}/")
                    warnings += 1

        # Audit all .so entries found across all ABIs in the APK
        print("  Native ELF & Alignment Matrix:")
        for abi in sorted(so_entries.keys()):
            exp_spec = EXPECTED_MACHINE_BY_ABI.get(abi)
            for so_name in sorted(so_entries[abi].keys()):
                info = so_entries[abi][so_name]
                raw = zf.read(info.filename)
                try:
                    ei_class, e_machine, load_aligns = parse_elf_info(raw)
                except ValueError as exc:
                    print(f"    [FAIL] lib/{abi}/{so_name}: corrupt/invalid ELF ({exc})")
                    hard_fail = True
                    continue

                if exp_spec is not None:
                    exp_machine, exp_class = exp_spec
                    if e_machine != exp_machine or ei_class != exp_class:
                        print(
                            f"    [FAIL] lib/{abi}/{so_name}: ABI mismatch "
                            f"(ei_class={ei_class}, e_machine={e_machine}, expected class={exp_class}, machine={exp_machine})"
                        )
                        hard_fail = True
                        continue

                min_align = min(load_aligns)
                is_64bit_abi = abi in ("arm64-v8a", "x86_64")
                aligned_16k = all(a >= PAGE_16KB and a % PAGE_16KB == 0 for a in load_aligns)
                if is_64bit_abi and not aligned_16k:
                    tag = "FAIL" if strict_16kb else "WARN"
                    if strict_16kb:
                        hard_fail = True
                    else:
                        warnings += 1
                    print(
                        f"    [{tag}] lib/{abi}/{so_name}: {info.file_size} B, "
                        f"PT_LOAD min p_align={format_align(min_align)} (< 16 KB Android 15+ target)"
                    )
                else:
                    print(
                        f"    [PASS] lib/{abi}/{so_name}: {info.file_size} B, "
                        f"PT_LOAD min p_align={format_align(min_align)}"
                    )

    return not hard_fail, warnings


ZHTW_MAINLAND_TERMS = (
    "软件", "网络", "设置", "默认", "文件", "数据", "服务器", "内存",
    "缓存", "支持", "性能", "运行", "信息", "哈希", "签名", "通过",
    "本地", "连接", "数据包", "带宽",
)
EXTERNAL_FONT_CDN_TOKENS = (
    "fonts.googleapis.com", "fonts.gstatic.com",
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
)


def _extract_go_map_block(text: str, key: str) -> Optional[str]:
    """Extract balanced brace block for a Go map entry like `"ar": { ... }`."""
    m = re.search(rf'"{re.escape(key)}":\s*\{{', text)
    if not m:
        return None
    depth = 0
    in_str = False
    esc = False
    start = m.end() - 1
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : idx]
    return None


def audit_i18n_sources(repo_root: pathlib.Path) -> Tuple[bool, int]:
    android_i18n = repo_root / "app" / "src" / "main" / "java" / "org" / "telegram" / "wgplus" / "module" / "i18n"
    win_dist = repo_root / "desktop-win" / "frontend" / "dist"
    win_i18n = win_dist / "i18n"
    targets = [
        ("ar", repo_root / "app" / "src" / "main" / "java" / "org" / "telegram" / "wgplus" / "module" / "WgStrings.java"),
        ("en", android_i18n / "WgLocaleEn.java"),
        ("ar", android_i18n / "WgLocaleAr.java"),
        ("ru", android_i18n / "WgLocaleRu.java"),
        ("fa", android_i18n / "WgLocaleFa.java"),
        ("zh-CN", android_i18n / "WgLocaleZhCn.java"),
        ("zh-TW", android_i18n / "WgLocaleZhTw.java"),
        ("common", android_i18n / "WgLocale.java"),
        ("common", win_dist / "i18n.js"),
        ("common", win_i18n / "lri.js"),
        ("en", win_i18n / "en.js"),
        ("ar", win_i18n / "ar.js"),
        ("ru", win_i18n / "ru.js"),
        ("fa", win_i18n / "fa.js"),
        ("zh-CN", win_i18n / "zh-CN.js"),
        ("zh-TW", win_i18n / "zh-TW.js"),
        ("common", win_dist / "index.html"),
        ("common", win_dist / "styles.css"),
        ("tray", repo_root / "desktop-win" / "internal" / "syswin" / "tray_i18n.go"),
    ]
    hard_fail = False
    warnings = 0
    print("\n=== Auditing 6-Language Localization Sources ===")
    for role, path in targets:
        if not path.is_file():
            print(f"  [FAIL] Localization source missing: {path}")
            hard_fail = True
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            print(f"  [FAIL] Unreadable/invalid UTF-8 {path.relative_to(repo_root)}: {exc}")
            hard_fail = True
            continue

        emdash_cnt = text.count("\u2014")
        low = text.lower()
        cdn_hits = [tok for tok in EXTERNAL_FONT_CDN_TOKENS if tok in low]
        bad_tg = 0
        bad_tanween = 0
        fa_no_zwnj = 0
        fa_ar_leak = 0
        zhtw_leaks: List[str] = []

        if role == "ar":
            bad_tg = text.count("تلغرام") + text.count("تليجرام") + text.count("تيليغرام")
            bad_tanween = text.count("\u0627\u064b") + text.count("\u0627\u064B")
        elif role == "tray":
            ar_blk = _extract_go_map_block(text, "ar")
            fa_blk = _extract_go_map_block(text, "fa")
            zhtw_blk = _extract_go_map_block(text, "zh-TW")
            if ar_blk is None or fa_blk is None or zhtw_blk is None:
                print(
                    f"  [FAIL] {path.relative_to(repo_root)}: missing balanced map block "
                    f"(ar={ar_blk is not None}, fa={fa_blk is not None}, zh-TW={zhtw_blk is not None})"
                )
                hard_fail = True
                continue
            bad_tg = ar_blk.count("تلغرام") + ar_blk.count("تليجرام") + ar_blk.count("تيليغرام")
            bad_tanween = ar_blk.count("\u0627\u064b") + ar_blk.count("\u0627\u064B")
            fa_has_zwnj = ("\u200c" in fa_blk) or (r"\u200c" in fa_blk.lower())
            fa_no_zwnj = 0 if fa_has_zwnj else 1
            fa_ar_leak = (
                fa_blk.count("تيليجرام")
                + fa_blk.count("تليجرام")
                + fa_blk.count("تيليغرام")
                + fa_blk.count("تلغرام")
            )
            zhtw_leaks = [term for term in ZHTW_MAINLAND_TERMS if term in zhtw_blk]
        if role == "fa":
            has_zwnj = ("\u200c" in text) or (r"\u200c" in low)
            fa_no_zwnj = 0 if has_zwnj else 1
            fa_ar_leak = (
                text.count("تيليجرام")
                + text.count("تليجرام")
                + text.count("تيليغرام")
                + text.count("تلغرام")
            )
        if role == "zh-TW":
            zhtw_leaks = [term for term in ZHTW_MAINLAND_TERMS if term in text]

        if emdash_cnt > 0 or bad_tanween > 0 or bad_tg > 0 or fa_no_zwnj > 0 or fa_ar_leak > 0 or zhtw_leaks or cdn_hits:
            print(
                f"  [FAIL] {path.relative_to(repo_root)}: emdash={emdash_cnt}, "
                f"bad_tanween={bad_tanween}, bad_tg={bad_tg}, fa_no_zwnj={fa_no_zwnj}, "
                f"fa_ar_leak={fa_ar_leak}, zhtw_leaks={zhtw_leaks}, cdn_hits={cdn_hits}"
            )
            hard_fail = True
        else:
            print(f"  [PASS] {path.relative_to(repo_root)}: clean (role={role})")
    return not hard_fail, warnings


def audit_repo_invariants(repo_root: pathlib.Path) -> bool:
    """Static constitutional and security invariant checks across the repository."""
    hard_fail = False
    print("\n=== Auditing Repository Constitutional Invariants ===")

    def check(cond: bool, msg: str) -> None:
        nonlocal hard_fail
        if cond:
            print(f"  [PASS] {msg}")
        else:
            print(f"  [FAIL] {msg}")
            hard_fail = True

    def read_text_safe(rel: str) -> Optional[str]:
        path = repo_root / rel
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            check(False, f"Readable UTF-8 file {rel} ({exc})")
            return None

    # 1. Local-only AGENTS.md line cap & zero em-dash across AGENTS.md + AI_CONTEXT/*.md (git-excluded on CI)
    agents_path = repo_root / "AGENTS.md"
    if agents_path.is_file():
        agents_text = read_text_safe("AGENTS.md")
        if agents_text is not None:
            agents_lines = len(agents_text.splitlines())
            check(agents_lines < 150, f"AGENTS.md < 150 lines ({agents_lines})")
            check("\u2014" not in agents_text, "AGENTS.md has 0 U+2014 em-dashes")
    else:
        print("  [INFO] AGENTS.md absent (git-excluded on CI); skipping local-only AGENTS.md check")

    ai_ctx_dir = repo_root / "AI_CONTEXT"
    if ai_ctx_dir.is_dir():
        emdash_docs = []
        for p in sorted(ai_ctx_dir.glob("*.md")):
            txt = read_text_safe(str(p.relative_to(repo_root)))
            if txt is not None and "\u2014" in txt:
                emdash_docs.append(p.name)
        check(not emdash_docs, f"AI_CONTEXT/*.md has 0 U+2014 em-dashes (bad={emdash_docs})")
    else:
        print("  [INFO] AI_CONTEXT/ absent (git-excluded on CI); skipping local-only AI_CONTEXT check")

    # 2. Android Java LOC caps & recursive zero XC_MethodReplacement
    module_dir = repo_root / "app/src/main/java/org/telegram/wgplus/module"
    java_root = repo_root / "app/src/main/java"
    check(module_dir.is_dir(), "module_dir exists")
    check(java_root.is_dir(), "java_root exists")
    over_cap = []
    i18n_over_cap = []
    i18n_count = 0
    wg_strings_seen = False
    i18n_dir_exists = False
    health_lines = -1
    if module_dir.is_dir():
        for jp in sorted(module_dir.glob("*.java")):
            txt = read_text_safe(str(jp.relative_to(repo_root)))
            if txt is None:
                continue
            cnt = len(txt.splitlines())
            if cnt >= 2000:
                over_cap.append(f"{jp.name}:{cnt}")
            if jp.name == "WgStrings.java":
                wg_strings_seen = True
                if cnt >= 1500:
                    i18n_over_cap.append(f"{jp.name}:{cnt}")
            if jp.name == "WgHealthAndContinuity.java":
                health_lines = cnt
        i18n_dir = module_dir / "i18n"
        i18n_dir_exists = i18n_dir.is_dir()
        if i18n_dir_exists:
            for jp in sorted(i18n_dir.glob("*.java")):
                txt = read_text_safe(str(jp.relative_to(repo_root)))
                if txt is None:
                    continue
                i18n_count += 1
                cnt = len(txt.splitlines())
                if cnt >= 2000:
                    over_cap.append(f"i18n/{jp.name}:{cnt}")
                if cnt >= 1500:
                    i18n_over_cap.append(f"i18n/{jp.name}:{cnt}")
    xc_repl_hits = []
    if java_root.is_dir():
        for jp in sorted(java_root.rglob("*.java")):
            txt = read_text_safe(str(jp.relative_to(repo_root)))
            if txt is not None and "XC_MethodReplacement" in txt:
                xc_repl_hits.append(str(jp.relative_to(repo_root)))
    check(not over_cap, f"All module/*.java & i18n/*.java < 2000 lines (over={over_cap})")
    check(wg_strings_seen, "WgStrings.java exists in module_dir")
    check(i18n_dir_exists and i18n_count >= 7, f"i18n/ dir exists with >= 7 Java files (count={i18n_count})")
    check(not i18n_over_cap, f"WgStrings.java & i18n/*.java < 1500 lines (over={i18n_over_cap})")
    check(0 < health_lines <= 1910, f"WgHealthAndContinuity.java <= 1910 lines ({health_lines})")
    check(not xc_repl_hits, f"Zero XC_MethodReplacement in app/src/main/java/ (hits={xc_repl_hits})")

    # 3. Manifest, Updater & Gradle security / crypto / zero-AndroidX invariants
    manifest = read_text_safe("app/src/main/AndroidManifest.xml")
    if manifest is not None:
        check("android.permission.CAMERA" not in manifest, "Zero CAMERA permission in AndroidManifest.xml")
        check("FileProvider" not in manifest, "Zero FileProvider in AndroidManifest.xml")

    updater_java = read_text_safe("app/src/main/java/org/telegram/wgplus/module/WgInAppUpdater.java")
    if updater_java is not None:
        check("FileProvider" not in updater_java, "Zero FileProvider in WgInAppUpdater.java")

    gradle = read_text_safe("app/build.gradle")
    if gradle is not None:
        check("androidx.core" not in gradle, "Zero androidx.core in app/build.gradle")
        check("org.bouncycastle:bcprov-jdk15to18:1.87" in gradle, "bcprov-jdk15to18:1.87 present in app/build.gradle")
        check("bcprov-jdk15to18:1.81" not in gradle, "bcprov-jdk15to18:1.81 absent from app/build.gradle")
        check("org.conscrypt:conscrypt-android:2.10.0" in gradle, "conscrypt-android:2.10.0 present in app/build.gradle")

    # 4. S6.5 Telegram media cache exclusions
    preserved = ("acache", "stickers", "emoji", "tcache", "video_cache")
    hygiene = read_text_safe("app/src/main/java/org/telegram/wgplus/module/ModuleHygieneManager.java")
    if hygiene is not None:
        missing_hyg = [c for c in preserved if f"! -path '*{c}*'" not in hygiene]
        check(not missing_hyg, f"ModuleHygieneManager preserves Telegram caches (missing={missing_hyg})")
    provider = read_text_safe("app/src/main/java/org/telegram/wgplus/module/KeepaliveStatusProvider.java")
    if provider is not None:
        missing_prv = [c for c in preserved if f"! -path '*{c}*'" not in provider]
        check(not missing_prv, f"KeepaliveStatusProvider preserves Telegram caches (missing={missing_prv})")

    # 5. Go engine runtime tuning & transport invariants
    tuning = read_text_safe("wgbridge-go/runtime_tuning_android.go")
    if tuning is not None:
        check("SetMemoryLimit(96 << 20)" in tuning and "SetGCPercent(100)" in tuning,
              "runtime_tuning_android.go enforces 96MB limit and GCPercent(100)")

    netstack = read_text_safe("wgbridge-go/fast_netstack.go")
    if netstack is not None:
        keepalive_m = re.search(
            r"(?m)^\s*innerTcpKeepaliveIdle\s*=\s*(\d+)\s*\*\s*time\.Second\s*(?://.*)?$",
            netstack,
        )
        keepalive_sec = int(keepalive_m.group(1)) if keepalive_m else -1
        check('"reno"' in netstack and "TCPRecovery(0)" in netstack and keepalive_sec >= 60,
              f"fast_netstack.go preserves NewReno, TCPRecovery(0), and innerTcpKeepaliveIdle >= 60s ({keepalive_sec}s)")

    masque = read_text_safe("wgbridge-go/masque.go")
    if masque is not None:
        check(re.search(r"(?m)^\s*masqueMaxInnerMTU\s*=\s*1180\s*(?://.*)?$", masque) is not None,
              "masque.go preserves masqueMaxInnerMTU = 1180 ceiling")

    # 6. Worker D1 privacy & offline signing across workflows
    schema = read_text_safe("infra/usage-counter-worker/schema.sql")
    if schema is not None:
        check(re.search(r"(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", schema) is None,
              "infra/usage-counter-worker/schema.sql has zero CREATE [UNIQUE] INDEX")

    wrangler = read_text_safe("infra/usage-counter-worker/wrangler.toml")
    if wrangler is not None:
        obs_ok = (
            re.search(r"(?m)^\[observability\]\s*$[^\[]*?^enabled\s*=\s*false\b", wrangler) is not None
            and re.search(r"(?m)^\[observability\]\s*$[^\[]*?^head_sampling_rate\s*=\s*0\b", wrangler) is not None
        )
        logs_ok = (
            re.search(r"(?m)^\[observability\.logs\]\s*$[^\[]*?^enabled\s*=\s*false\b", wrangler) is not None
            and re.search(r"(?m)^\[observability\.logs\]\s*$[^\[]*?^invocation_logs\s*=\s*false\b", wrangler) is not None
        )
        traces_ok = (
            re.search(r"(?m)^\[observability\.traces\]\s*$[^\[]*?^enabled\s*=\s*false\b", wrangler) is not None
            and re.search(r"(?m)^\[observability\.traces\]\s*$[^\[]*?^head_sampling_rate\s*=\s*0\b", wrangler) is not None
        )
        check(obs_ok and logs_ok and traces_ok,
              f"wrangler.toml disables observability={obs_ok} logs={logs_ok} traces={traces_ok}")

    rel_win = read_text_safe(".github/workflows/release-windows.yml")
    if rel_win is not None:
        check("WGPLUS_UPDATER_ED25519_PRIV_HEX" not in rel_win,
              "release-windows.yml has zero WGPLUS_UPDATER_ED25519_PRIV_HEX")
    ci_wf = read_text_safe(".github/workflows/ci.yml")
    if ci_wf is not None:
        check("WGPLUS_UPDATER_ED25519_PRIV_HEX" not in ci_wf,
              "ci.yml has zero WGPLUS_UPDATER_ED25519_PRIV_HEX")

    return not hard_fail


def main() -> int:
    parser = argparse.ArgumentParser(description="Static APK, ELF ABI, and 16 KB alignment auditor.")
    parser.add_argument("apks", nargs="*", help="APK path(s) or glob pattern(s) to inspect")
    parser.add_argument(
        "--expect-abis",
        default="",
        help="Comma-separated expected ABIs (e.g. arm64-v8a,armeabi-v7a or x86_64)",
    )
    parser.add_argument(
        "--strict-16kb",
        action="store_true",
        help="Fail instead of warning when any 64-bit .so has < 16 KB PT_LOAD alignment",
    )
    parser.add_argument(
        "--skip-i18n",
        action="store_true",
        help="Skip repository 6-language i18n lint check",
    )
    parser.add_argument(
        "--repo-only",
        action="store_true",
        help="Run only repository invariant and i18n checks without requiring APK paths",
    )
    parser.add_argument(
        "--skip-repo-invariants",
        action="store_true",
        help="Skip repository constitutional invariant checks",
    )
    args = parser.parse_args()

    overall_ok = True
    total_warnings = 0
    phases_run = 0
    repo_root = pathlib.Path(__file__).resolve().parent.parent

    if not args.repo_only:
        if not args.apks:
            print("[FAIL] No APK paths provided (use --repo-only to audit repository invariants only).")
            return 2
        resolved_apks: List[pathlib.Path] = []
        for item in args.apks:
            matched = sorted(glob.glob(item))
            if matched:
                resolved_apks.extend(pathlib.Path(m) for m in matched)
            else:
                resolved_apks.append(pathlib.Path(item))

        for apk in resolved_apks:
            abis = infer_expected_abis(apk, args.expect_abis or None)
            ok, warns = audit_apk(apk, abis, args.strict_16kb)
            if not ok:
                overall_ok = False
            total_warnings += warns
        phases_run += 1

    if not args.skip_i18n:
        ok, warns = audit_i18n_sources(repo_root)
        if not ok:
            overall_ok = False
        total_warnings += warns
        phases_run += 1

    if not args.skip_repo_invariants:
        ok = audit_repo_invariants(repo_root)
        if not ok:
            overall_ok = False
        phases_run += 1

    if phases_run == 0:
        print("[FAIL] All audit phases were skipped; nothing was checked.")
        return 2

    print(f"\n=== Audit Summary: {'PASS' if overall_ok else 'FAIL'} (warnings={total_warnings}) ===")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
