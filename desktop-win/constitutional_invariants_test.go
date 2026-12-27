package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func resolveRepoRoot(t *testing.T) string {
	t.Helper()
	candidates := []string{".", ".."}
	for _, c := range candidates {
		st1, err1 := os.Stat(filepath.Join(c, "settings.gradle"))
		st2, err2 := os.Stat(filepath.Join(c, "wgbridge-go", "go.mod"))
		if err1 == nil && !st1.IsDir() && err2 == nil && !st2.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	t.Fatalf("unable to locate tracked repo root (settings.gradle + wgbridge-go/go.mod)")
	return ""
}

func readRepoFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("failed reading %s: %v", rel, err)
	}
	return string(b)
}

func TestConstitutionalUsageCounterContract(t *testing.T) {
	root := resolveRepoRoot(t)
	typ := reflect.TypeOf(usageCounterPayload{})
	if typ.NumField() != 7 {
		t.Fatalf("usageCounterPayload must have exactly 7 fields, got %d", typ.NumField())
	}
	expectedTags := map[string]bool{
		"schemaVersion": false,
		"installHash":   false,
		"platform":      false,
		"appVersion":    false,
		"versionCode":   false,
		"osMajor":       false,
		"bucketTs":      false,
	}
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if _, ok := expectedTags[tag]; !ok {
			t.Fatalf("unexpected usageCounterPayload json field: %q", tag)
		}
		expectedTags[tag] = true
	}
	for k, seen := range expectedTags {
		if !seen {
			t.Fatalf("missing usageCounterPayload json field: %q", k)
		}
	}

	if usageCounterMaxPayloadBytes != 512 {
		t.Fatalf("usageCounterMaxPayloadBytes must be 512, got %d", usageCounterMaxPayloadBytes)
	}
	if usageCounterMinNextPingSec < 14400 {
		t.Fatalf("usageCounterMinNextPingSec must be >= 14400, got %d", usageCounterMinNextPingSec)
	}
	if usageCounterMaxNextPingSec > 86400 {
		t.Fatalf("usageCounterMaxNextPingSec must be <= 86400, got %d", usageCounterMaxNextPingSec)
	}
	if usageCounterMinNextPingSec > usageCounterMaxNextPingSec {
		t.Fatalf("usageCounterMinNextPingSec (%d) must be <= usageCounterMaxNextPingSec (%d)",
			usageCounterMinNextPingSec, usageCounterMaxNextPingSec)
	}
	if usageCounterDefaultNextPingSec < usageCounterMinNextPingSec || usageCounterDefaultNextPingSec > usageCounterMaxNextPingSec {
		t.Fatalf("usageCounterDefaultNextPingSec (%d) must lie within [%d, %d]",
			usageCounterDefaultNextPingSec, usageCounterMinNextPingSec, usageCounterMaxNextPingSec)
	}

	salt := strings.Repeat("a", 64)
	raw, err := buildUsageCounterPayload(salt, "2.1.3", "11", 1760000000)
	if err != nil {
		t.Fatalf("buildUsageCounterPayload failed: %v", err)
	}
	if len(raw) > 512 {
		t.Fatalf("usage counter payload exceeded 512 B: %d", len(raw))
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("payload unmarshal failed: %v", err)
	}
	if len(decoded) != 7 {
		t.Fatalf("payload JSON must have exact 7 keys, got %d: %s", len(decoded), string(raw))
	}

	if isValidUsageEndpointURL("http://example.com/v1/ping", false) {
		t.Fatalf("isValidUsageEndpointURL must reject http:// endpoints")
	}
	if !isValidUsageEndpointURL("https://example.com/v1/ping", false) {
		t.Fatalf("isValidUsageEndpointURL must accept https:// endpoints")
	}

	srcLower := strings.ToLower(readRepoFile(t, root, "desktop-win/usage_counter.go"))
	for _, forbidden := range []string{"stats_read_token", "authorization", "bearer"} {
		if strings.Contains(srcLower, forbidden) {
			t.Fatalf("desktop-win/usage_counter.go must not contain %q", forbidden)
		}
	}
}

func TestConstitutionalUpdaterB1OfflineEd25519AndFloor(t *testing.T) {
	root := resolveRepoRoot(t)
	if len(updaterEd25519PrimaryPubHex) != 64 || len(updaterEd25519BackupPubHex) != 64 {
		t.Fatalf("expected 64-hex primary and backup Ed25519 pubkeys")
	}
	if strings.EqualFold(updaterEd25519PrimaryPubHex, updaterEd25519BackupPubHex) {
		t.Fatalf("primary and backup Ed25519 pubkeys must be distinct")
	}

	javaVerifier := readRepoFile(t, root, "app/src/main/java/org/telegram/wgplus/module/WgUpdateManifestVerifier.java")
	primRe := regexp.MustCompile(`ED25519_PRIMARY_PUB_HEX\s*=\s*"([0-9a-fA-F]{64})"`)
	backRe := regexp.MustCompile(`ED25519_BACKUP_PUB_HEX\s*=\s*"([0-9a-fA-F]{64})"`)
	primM := primRe.FindStringSubmatch(javaVerifier)
	backM := backRe.FindStringSubmatch(javaVerifier)
	if primM == nil || !strings.EqualFold(primM[1], updaterEd25519PrimaryPubHex) {
		t.Fatalf("ED25519_PRIMARY_PUB_HEX mismatch or missing between Go and Java")
	}
	if backM == nil || !strings.EqualFold(backM[1], updaterEd25519BackupPubHex) {
		t.Fatalf("ED25519_BACKUP_PUB_HEX mismatch or missing between Go and Java")
	}

	updaterSrc := readRepoFile(t, root, "desktop-win/updater.go")
	for _, required := range []string{
		"func parseAndVerifyManifest(",
		"FLOOR_WRITE_ERR",
		"else if effMin != floor",
	} {
		if !strings.Contains(updaterSrc, required) {
			t.Fatalf("desktop-win/updater.go missing required contract snippet: %q", required)
		}
	}

	relWf := readRepoFile(t, root, ".github/workflows/release-windows.yml")
	if strings.Contains(relWf, "WGPLUS_UPDATER_ED25519_PRIV_HEX") {
		t.Fatalf("release-windows.yml must not reference WGPLUS_UPDATER_ED25519_PRIV_HEX")
	}
	usesRe := regexp.MustCompile(`uses:\s*([^\s#]+)`)
	matches := usesRe.FindAllStringSubmatch(relWf, -1)
	if len(matches) != 4 {
		t.Fatalf("expected 4 pinned actions in release-windows.yml, found %d", len(matches))
	}
	shaPinRe := regexp.MustCompile(`@[0-9a-f]{40}$`)
	for _, m := range matches {
		if !shaPinRe.MatchString(m[1]) {
			t.Fatalf("action in release-windows.yml is not 40-hex SHA pinned: %s", m[1])
		}
	}
}

func TestConstitutionalTestHooksMutexGuard(t *testing.T) {
	root := resolveRepoRoot(t)
	appSrc := readRepoFile(t, root, "desktop-win/app.go")
	if !strings.Contains(appSrc, "testHooksMu") || !strings.Contains(appSrc, "sync.RWMutex") {
		t.Fatalf("desktop-win/app.go must define testHooksMu sync.RWMutex")
	}
	if !strings.Contains(appSrc, "testHooksMu.RLock()") {
		t.Fatalf("desktop-win/app.go hook readers must acquire testHooksMu.RLock()")
	}
	for _, testFile := range []string{
		"desktop-win/wave3_hardening_test.go",
		"desktop-win/app_lifecycle_race_test.go",
	} {
		src := readRepoFile(t, root, testFile)
		if !strings.Contains(src, "testHooksMu.Lock()") {
			t.Fatalf("%s must acquire testHooksMu.Lock() when mutating hooks", testFile)
		}
	}
}

func TestConstitutionalNoEmDashAndDocsLock(t *testing.T) {
	root := resolveRepoRoot(t)
	i18nFiles := []string{"desktop-win/frontend/dist/i18n.js"}
	i18nDir := filepath.Join(root, "desktop-win", "frontend", "dist", "i18n")
	i18nEntries, err := os.ReadDir(i18nDir)
	if err != nil {
		t.Fatalf("failed reading desktop-win/frontend/dist/i18n: %v", err)
	}
	for _, e := range i18nEntries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".js") {
			i18nFiles = append(i18nFiles, filepath.ToSlash(filepath.Join("desktop-win/frontend/dist/i18n", e.Name())))
		}
	}
	for _, rel := range i18nFiles {
		txt := readRepoFile(t, root, rel)
		if strings.Contains(txt, "\u2014") {
			t.Fatalf("%s contains forbidden U+2014 em-dash", rel)
		}
	}

	// AGENTS.md and AI_CONTEXT/ are local-only (git-excluded); enforce when present, skip only on ErrNotExist.
	agentsPath := filepath.Join(root, "AGENTS.md")
	b, err := os.ReadFile(agentsPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed reading AGENTS.md: %v", err)
		}
	} else {
		agents := string(b)
		lineCount := len(strings.Split(strings.TrimRight(agents, "\r\n"), "\n"))
		if lineCount >= 150 {
			t.Fatalf("AGENTS.md must stay strictly < 150 lines, got %d", lineCount)
		}
		if strings.Contains(agents, "\u2014") {
			t.Fatalf("AGENTS.md contains forbidden U+2014 em-dash")
		}
	}
	aiCtxDir := filepath.Join(root, "AI_CONTEXT")
	entries, err := os.ReadDir(aiCtxDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed reading AI_CONTEXT: %v", err)
		}
	} else {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			txt := readRepoFile(t, root, filepath.ToSlash(filepath.Join("AI_CONTEXT", e.Name())))
			if strings.Contains(txt, "\u2014") {
				t.Fatalf("AI_CONTEXT/%s contains forbidden U+2014 em-dash", e.Name())
			}
		}
	}
}
