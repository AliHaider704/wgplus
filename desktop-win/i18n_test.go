package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"wgplus-win/internal/config"
	"wgplus-win/internal/syswin"
)

func parseExportedJSObject(t *testing.T, src string, exportName string) map[string]string {
	t.Helper()
	marker := "export const " + exportName + " = {"
	start := strings.Index(src, marker)
	if start < 0 {
		t.Fatalf("could not find %q", marker)
	}
	rest := src[start+len(marker):]
	end := strings.Index(rest, "\n};")
	if end < 0 {
		t.Fatalf("could not find end of %s object", exportName)
	}
	block := rest[:end]
	out := make(map[string]string)
	re := regexp.MustCompile(`(?m)^\s+([A-Za-z0-9_]+):\s*(.+?),?\s*$`)
	for _, m := range re.FindAllStringSubmatch(block, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

// extractJSLiterals pulls out quoted/backtick literal bodies from a JS expression
// so arrow parameter lists and ternary operators outside literals don't trip Latin leakage checks.
func extractJSLiterals(expr string) []string {
	var lits []string
	n := len(expr)
	for i := 0; i < n; i++ {
		ch := expr[i]
		if ch != '"' && ch != '\'' && ch != '`' {
			continue
		}
		quote := ch
		start := i + 1
		i++
		for i < n {
			c := expr[i]
			if c == '\\' {
				i += 2
				continue
			}
			if quote == '`' && c == '$' && i+1 < n && expr[i+1] == '{' {
				i += 2
				depth := 1
				for i < n && depth > 0 {
					ic := expr[i]
					if ic == '\\' {
						i += 2
						continue
					}
					if ic == '{' {
						depth++
					} else if ic == '}' {
						depth--
					}
					i++
				}
				continue
			}
			if c == quote {
				lits = append(lits, expr[start:i])
				break
			}
			i++
		}
	}
	return lits
}

func TestDesktopI18nZeroLeakageAndParity(t *testing.T) {
	langFiles := []struct {
		code   string
		file   string
		export string
	}{
		{"en", "en.js", "en"},
		{"ar", "ar.js", "ar"},
		{"ru", "ru.js", "ru"},
		{"fa", "fa.js", "fa"},
		{"zh-CN", "zh-CN.js", "zhCN"},
		{"zh-TW", "zh-TW.js", "zhTW"},
	}

	dicts := make(map[string]map[string]string, len(langFiles))
	rawByLang := make(map[string]string, len(langFiles))
	for _, lf := range langFiles {
		b, err := os.ReadFile(filepath.Join("frontend", "dist", "i18n", lf.file))
		if err != nil {
			t.Fatalf("read i18n/%s: %v", lf.file, err)
		}
		src := string(b)
		rawByLang[lf.code] = src
		dicts[lf.code] = parseExportedJSObject(t, src, lf.export)
		if len(dicts[lf.code]) < 200 {
			t.Fatalf("expected >=200 i18n keys in %s, got %d", lf.file, len(dicts[lf.code]))
		}
	}

	en := dicts["en"]
	for _, lf := range langFiles {
		d := dicts[lf.code]
		for k := range en {
			if _, ok := d[k]; !ok {
				t.Errorf("missing %s translation for key %q", lf.code, k)
			}
		}
		for k := range d {
			if _, ok := en[k]; !ok {
				t.Errorf("extra %s translation for unknown key %q", lf.code, k)
			}
		}
	}

	// Verify router i18n.js has zero em-dash and zero remote fetch/CDN URLs.
	routerBytes, err := os.ReadFile(filepath.Join("frontend", "dist", "i18n.js"))
	if err != nil {
		t.Fatalf("read i18n.js: %v", err)
	}
	routerSrc := string(routerBytes)
	if strings.Contains(routerSrc, "\u2014") {
		t.Errorf("em-dash U+2014 forbidden in i18n.js")
	}
	if strings.Contains(strings.ToLower(routerSrc), "fetch(") || strings.Contains(strings.ToLower(routerSrc), "https://") {
		t.Errorf("i18n.js must stay 100%% offline without fetch/CDN URLs")
	}

	reLriSpan := regexp.MustCompile(`\$\{lri\([^}]*\)\}`)
	reStringTemplateParam := regexp.MustCompile(`\$\{[A-Za-z0-9_]+\}`)
	reLatin := regexp.MustCompile(`[A-Za-z]`)
	reArabic := regexp.MustCompile(`[\x{0600}-\x{06FF}]`)

	bannedBuzz := []string{
		"ai powered", "next generation", "revolutionary", "seamless",
		"cutting edge", "intelligent", "ultimate", "effortless",
	}
	zhTwLeaks := []string{
		"软件", "网络", "设置", "默认", "文件", "数据", "服务器", "内存",
		"缓存", "支持", "性能", "运行", "信息", "哈希", "签名", "通过",
		"本地", "连接", "数据包", "带宽", "客户端", "剪贴板", "窗口",
		"密钥", "链接", "检测", "刷新", "诊断", "报告", "导入", "导出",
		"复制", "粘贴", "删除", "编辑", "扫描", "备份", "高级", "回环", "便携",
	}

	for k, v := range en {
		if strings.Contains(v, "\u2014") {
			t.Errorf("em-dash U+2014 forbidden in en.%s", k)
		}
		if k != "langToggle" && reArabic.MatchString(v) {
			t.Errorf("Arabic script leak in en.%s: %s", k, v)
		}
		low := strings.ToLower(v)
		for _, buzz := range bannedBuzz {
			if strings.Contains(low, buzz) {
				t.Errorf("banned buzzword %q in en.%s", buzz, k)
			}
		}
	}

	for _, code := range []string{"ar", "fa"} {
		d := dicts[code]
		for k, v := range d {
			if strings.Contains(v, "\u2014") {
				t.Errorf("em-dash U+2014 forbidden in %s.%s", code, k)
			}
			if code == "ar" {
				if strings.Contains(v, "\u0627\u064B") {
					t.Errorf("malformed tanween fath on alef in ar.%s: %s", k, v)
				}
				if strings.Contains(v, "تليجرام") || strings.Contains(v, "تيليغرام") {
					t.Errorf("non-standard Telegram spelling in ar.%s (must use تيليجرام): %s", k, v)
				}
			} else {
				if strings.Contains(v, "تيليجرام") || strings.Contains(v, "تليجرام") || strings.Contains(v, "تيليغرام") {
					t.Errorf("Persian must use تلگرام in fa.%s: %s", k, v)
				}
			}
			if k == "langToggle" {
				continue
			}
			lits := extractJSLiterals(v)
			if len(lits) == 0 {
				t.Errorf("no JS string literals parsed in %s.%s: %s", code, k, v)
				continue
			}
			for _, lit := range lits {
				stripped := reLriSpan.ReplaceAllString(lit, "")
				stripped = reStringTemplateParam.ReplaceAllString(stripped, "")
				if reLatin.MatchString(stripped) {
					t.Errorf("un-isolated Latin leakage in %s.%s: %s (remaining: %s)", code, k, v, stripped)
				}
			}
		}
	}
	if !strings.Contains(rawByLang["fa"], "\u200C") {
		t.Errorf("FA_NO_ZWNJ: fa.js must include ZWNJ (U+200C)")
	}
	for k, v := range dicts["ru"] {
		if strings.Contains(v, "\u2014") {
			t.Errorf("em-dash U+2014 forbidden in ru.%s", k)
		}
	}
	for k, v := range dicts["zh-CN"] {
		if strings.Contains(v, "\u2014") {
			t.Errorf("em-dash U+2014 forbidden in zh-CN.%s", k)
		}
	}
	for k, v := range dicts["zh-TW"] {
		if strings.Contains(v, "\u2014") {
			t.Errorf("em-dash U+2014 forbidden in zh-TW.%s", k)
		}
		for _, leak := range zhTwLeaks {
			if strings.Contains(v, leak) {
				t.Errorf("ZHTW_MAINLAND_LEAK %q in zh-TW.%s: %s", leak, k, v)
			}
		}
	}

	// Verify styles.css and index.html contain zero external font/CDN URLs or em-dashes.
	for _, rel := range []string{"styles.css", "index.html"} {
		b, err := os.ReadFile(filepath.Join("frontend", "dist", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		txt := string(b)
		low := strings.ToLower(txt)
		if strings.Contains(txt, "\u2014") {
			t.Errorf("em-dash U+2014 forbidden in %s", rel)
		}
		for _, bad := range []string{"@import", "fonts.googleapis.com", "fonts.gstatic.com", "cdn.", "unpkg.com", "jsdelivr.net"} {
			if strings.Contains(low, bad) {
				t.Errorf("external font/CDN reference %q forbidden in %s", bad, rel)
			}
		}
	}

	// Verify Go tray localization has zero wrong spelling, Mainland leaks, or em-dash.
	for _, rel := range []string{
		filepath.Join("internal", "syswin", "tray_i18n.go"),
		filepath.Join("internal", "syswin", "tray_windows.go"),
	} {
		tb, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		traySrc := string(tb)
		if strings.Contains(traySrc, "\u2014") {
			t.Errorf("em-dash U+2014 found in %s", rel)
		}
		if strings.Contains(traySrc, "تليجرام") || strings.Contains(traySrc, "تيليغرام") {
			t.Errorf("non-standard Telegram spelling in %s", rel)
		}
	}
	for _, code := range config.SupportedLanguages {
		ts := syswin.GetTrayStrings(code)
		if ts.Open == "" || ts.Connect == "" || ts.Disconnect == "" || ts.Quit == "" {
			t.Errorf("incomplete tray strings for %s", code)
		}
		tip := syswin.FormatTrayTooltip(code, syswin.TrayConnected, "TestSrv")
		if !strings.Contains(tip, "TestSrv") {
			t.Errorf("tray tooltip for %s missing server name: %q", code, tip)
		}
		if syswin.FormatTrayHandshakeTooltip(code) == "" {
			t.Errorf("empty handshake tray tooltip for %s", code)
		}
	}
	arTray := syswin.GetTrayStrings("ar")
	if strings.Contains(arTray.CopyLink, "tg://socks") {
		t.Errorf("Latin leakage in Arabic tray CopyLink: %s", arTray.CopyLink)
	}
	twTray := syswin.GetTrayStrings("zh-TW")
	for _, leak := range zhTwLeaks {
		if strings.Contains(twTray.Open+twTray.Connect+twTray.SwitchServer+twTray.AttachClient+twTray.CopyLink, leak) {
			t.Errorf("ZHTW_MAINLAND_LEAK %q in zh-TW tray strings", leak)
		}
	}
}

func TestConfigLanguageNormalizationAndRtl(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "en"},
		{"en-US", "en"},
		{"ar-IQ", "ar"},
		{"ru_RU", "ru"},
		{"fa-IR", "fa"},
		{"pes", "fa"},
		{"prs-AF", "fa"},
		{"zh", "zh-CN"},
		{"zh-CN", "zh-CN"},
		{"zh-SG", "zh-CN"},
		{"zh-Hans-CN", "zh-CN"},
		{"zh-TW", "zh-TW"},
		{"zh-HK", "zh-TW"},
		{"zh-MO", "zh-TW"},
		{"zh-Hant-TW", "zh-TW"},
		{"fr-FR", "en"},
	}
	for _, tc := range cases {
		if got := config.NormalizeLanguage(tc.in); got != tc.want {
			t.Errorf("NormalizeLanguage(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if !config.IsRtlLanguage("ar") || !config.IsRtlLanguage("fa") {
		t.Fatalf("expected ar and fa to be RTL")
	}
	for _, ltr := range []string{"en", "ru", "zh-CN", "zh-TW"} {
		if config.IsRtlLanguage(ltr) {
			t.Errorf("expected %s to be LTR", ltr)
		}
	}
}

func TestEmbeddedFrontendI18nAssets(t *testing.T) {
	required := []string{
		"frontend/dist/i18n.js",
		"frontend/dist/i18n/lri.js",
		"frontend/dist/i18n/en.js",
		"frontend/dist/i18n/ar.js",
		"frontend/dist/i18n/ru.js",
		"frontend/dist/i18n/fa.js",
		"frontend/dist/i18n/zh-CN.js",
		"frontend/dist/i18n/zh-TW.js",
	}
	for _, p := range required {
		data, err := fs.ReadFile(assets, p)
		if err != nil {
			t.Errorf("embedded asset missing %q: %v", p, err)
			continue
		}
		if len(data) == 0 {
			t.Errorf("embedded asset %q is empty", p)
		}
	}
}
