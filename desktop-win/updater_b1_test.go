package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wgbridge"
	"wgplus-win/internal/vault"
)

func buildTestManifestJSON(t *testing.T, latest, minSupported string) string {
	t.Helper()
	sha := strings.Repeat("a", 64)
	dl := "https://github.com/AliHaider704/wgplus/releases/download/v" + latest + "/WireGuardPlus-Windows-x64.exe"
	m := UpdateManifest{
		SchemaVersion:       1,
		LatestVersion:       latest,
		MinSupportedVersion: minSupported,
		ReleaseURL:          "https://github.com/AliHaider704/wgplus/releases/tag/v" + latest,
		Assets: map[string]ManifestAsset{
			"windows-x64": {
				Name:               windowsAssetNm,
				SHA256:             sha,
				SizeBytes:          123456,
				BrowserDownloadURL: dl,
			},
		},
		NotesEN: []string{"Security update"},
		NotesAR: []string{"تحديث أمني"},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return string(raw)
}

func TestManifestB1MandatoryOptionalAndFailClosed(t *testing.T) {
	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen primary: %v", err)
	}
	backPub, backPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen backup: %v", err)
	}
	_, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen rogue: %v", err)
	}
	primHex := hex.EncodeToString(primPub)
	backHex := hex.EncodeToString(backPub)

	// Mandatory manifest: minSupported (2.3.0) > AppVersion (2.2.0)
	mandRaw := buildTestManifestJSON(t, "2.3.0", "2.3.0")
	mandSig := hex.EncodeToString(ed25519.Sign(primPriv, []byte(mandRaw))) + "  update-manifest.json\n"
	parsedMand, err := parseAndVerifyManifest(mandRaw, mandSig, primHex, backHex)
	if err != nil {
		t.Fatalf("expected valid mandatory manifest: %v", err)
	}
	app := &App{}
	info := app.applyVerifiedManifest(parsedMand, nil)
	if !info.Available || !info.Mandatory || !app.updateBlocked.Load() {
		t.Fatalf("expected mandatory update block, got info=%+v blocked=%v", info, app.updateBlocked.Load())
	}

	// Backup key verification must also succeed
	backSig := hex.EncodeToString(ed25519.Sign(backPriv, []byte(mandRaw))) + "  update-manifest.json\n"
	if _, err := parseAndVerifyManifest(mandRaw, backSig, primHex, backHex); err != nil {
		t.Fatalf("expected backup key signature to verify: %v", err)
	}

	// Signature filename mismatch must fail closed
	wrongNameSig := hex.EncodeToString(ed25519.Sign(primPriv, []byte(mandRaw))) + "  SHA256SUMS-windows.txt\n"
	if _, err := parseAndVerifyManifest(mandRaw, wrongNameSig, primHex); err == nil {
		t.Fatal("expected filename mismatch signature to fail closed")
	}

	// Rogue signature & tampered payload must fail closed
	rogueSig := hex.EncodeToString(ed25519.Sign(roguePriv, []byte(mandRaw))) + "  update-manifest.json\n"
	if _, err := parseAndVerifyManifest(mandRaw, rogueSig, primHex); err == nil {
		t.Fatal("expected rogue signature to fail closed")
	}
	if _, err := parseAndVerifyManifest(mandRaw+" ", mandSig, primHex); err == nil {
		t.Fatal("expected tampered manifest to fail closed")
	}

	// Connect and QuickConnectWarp must fail BEFORE setting busy state
	if err := app.Connect("any"); err == nil || !strings.Contains(err.Error(), "mandatory update required") {
		t.Fatalf("expected mandatory update required error from Connect, got %v", err)
	}
	if app.isBusy() {
		t.Fatal("Connect must not leave App busy when blocked by mandatory update")
	}
	if _, err := app.QuickConnectWarp(false); err == nil || !strings.Contains(err.Error(), "mandatory update required") {
		t.Fatalf("expected mandatory update required error from QuickConnectWarp, got %v", err)
	}
	if app.isBusy() {
		t.Fatal("QuickConnectWarp must not leave App busy when blocked by mandatory update")
	}

	// autoConnectOnLaunch with AutoConnectOnLaunch=true must return immediately without connecting
	app.state.Settings.AutoConnectOnLaunch = true
	app.autoConnectOnLaunch()
	if app.isBusy() {
		t.Fatal("autoConnectOnLaunch must not start connecting when blocked")
	}

	// Monotonic floor: replaying an older signed manifest with lower minSupportedVersion cannot clear block!
	replayLowRaw := buildTestManifestJSON(t, "2.3.0", "2.2.0")
	replayLowSig := hex.EncodeToString(ed25519.Sign(primPriv, []byte(replayLowRaw)))
	parsedReplay, err := parseAndVerifyManifest(replayLowRaw, replayLowSig, primHex)
	if err != nil {
		t.Fatalf("expected valid replay manifest: %v", err)
	}
	replayInfo := app.applyVerifiedManifest(parsedReplay, nil)
	if !replayInfo.Mandatory || !app.updateBlocked.Load() {
		t.Fatalf("monotonic floor must reject lower minSupportedVersion replay: info=%+v blocked=%v", replayInfo, app.updateBlocked.Load())
	}

	// Fresh App with optional manifest (no prior higher floor): allowed without block
	optApp := &App{}
	optInfo := optApp.applyVerifiedManifest(parsedReplay, nil)
	if !optInfo.Available || optInfo.Mandatory || optApp.updateBlocked.Load() {
		t.Fatalf("expected optional update without block on fresh app, got info=%+v blocked=%v", optInfo, optApp.updateBlocked.Load())
	}

	// v2.2.0 hard-cutoff self-acceptance: minSupported=2.2.0 on AppVersion=2.2.0 yields no self-lockout, while 2.1.3 < 2.2.0
	selfRaw := buildTestManifestJSON(t, "2.2.0", "2.2.0")
	selfSig := hex.EncodeToString(ed25519.Sign(primPriv, []byte(selfRaw))) + "  update-manifest.json\n"
	parsedSelf, err := parseAndVerifyManifest(selfRaw, selfSig, primHex, backHex)
	if err != nil {
		t.Fatalf("expected valid v2.2.0 manifest: %v", err)
	}
	selfApp := &App{}
	selfInfo := selfApp.applyVerifiedManifest(parsedSelf, nil)
	if selfInfo.Available || selfInfo.Mandatory || selfApp.updateBlocked.Load() {
		t.Fatalf("v2.2.0 must accept minSupportedVersion=2.2.0 without self-lockout: info=%+v blocked=%v", selfInfo, selfApp.updateBlocked.Load())
	}
	if !versionNewer("2.2.0", "2.1.3") {
		t.Fatal("expected 2.2.0 to be strictly newer than 2.1.3")
	}
}

func TestStrictSemverAndRedirectPortHardening(t *testing.T) {
	for _, good := range []string{"0.0.0", "2.1.3", "10.20.30"} {
		if _, ok := parseStrictSemver3(good); !ok {
			t.Fatalf("expected valid strict semver %q", good)
		}
	}
	for _, bad := range []string{"2.1", "02.1.3", "+2.1.3", "2.1.3-beta", "2.1.3 ", ""} {
		if _, ok := parseStrictSemver3(bad); ok {
			t.Fatalf("expected invalid strict semver %q", bad)
		}
	}
	if isAllowedUpdaterRedirectHost("objects.githubusercontent.com:8443") {
		t.Fatal("non-443 explicit port must be rejected")
	}
	if !isAllowedUpdaterRedirectHost("objects.githubusercontent.com:443") {
		t.Fatal("explicit port 443 must be allowed")
	}
	if isAllowedReleasePageURL("https://github.com/AliHaider704/wgplus/releases/") {
		t.Fatal("bare releases prefix must be rejected")
	}
	if isAllowedReleasePageURL("https://github.com/AliHaider704/wgplus/releases/tag/v2.1.3%2f..") {
		t.Fatal("percent-encoded release URL must be rejected")
	}

	// fetchReleaseFromURL must reject unsafe redirect to non-allowlisted host
	evilTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer evilTarget.Close()
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, err := fetchReleaseFromURL(redirSrv.Client(), redirSrv.URL+"/latest"); err == nil {
		t.Fatal("expected fetchReleaseFromURL to reject non-allowlisted redirect")
	}
}

func TestAtomicFloorPersistAndStartupRestore(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStoreAt(dir, false)
	if err != nil {
		t.Fatalf("NewStoreAt: %v", err)
	}
	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	mandRaw := buildTestManifestJSON(t, "2.3.0", "2.3.0")
	mandSig := hex.EncodeToString(ed25519.Sign(primPriv, []byte(mandRaw))) + "  update-manifest.json\n"
	m, err := parseAndVerifyManifest(mandRaw, mandSig, hex.EncodeToString(primPub))
	if err != nil {
		t.Fatalf("parseAndVerifyManifest: %v", err)
	}
	a1 := &App{store: store}
	info := a1.applyVerifiedManifest(m, nil)
	if !info.Mandatory || !a1.updateBlocked.Load() {
		t.Fatalf("expected mandatory block on a1")
	}

	// Simulate offline restart with fresh App pointing at the same DataDir
	a2 := &App{store: store}
	a2.restorePersistedUpdateBlock()
	if !a2.updateBlocked.Load() {
		t.Fatal("expected offline restart to restore updateBlocked=true from persisted floor")
	}
	// No leftover .tmp files
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp.") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}

	// Applying the same minSupportedVersion again skips rewriting floor file.
	floorPath := filepath.Join(dir, minSupportedFloorFile)
	oldTime := mustShiftFileTime(t, floorPath, -10)
	_ = a1.applyVerifiedManifest(m, nil)
	afterInfo, err := os.Stat(floorPath)
	if err != nil {
		t.Fatalf("stat floor file after skip: %v", err)
	}
	if !oldTime.Equal(afterInfo.ModTime()) {
		t.Fatalf("expected applyVerifiedManifest to skip rewriting unchanged floor: before=%v after=%v", oldTime, afterInfo.ModTime())
	}

	// persistMinSupportedFloorLocked logs FLOOR_WRITE_ERR on write failure.
	badDir := filepath.Join(dir, "missing-subdir")
	badStore, err := vault.NewStoreAt(badDir, false)
	if err != nil {
		t.Fatalf("NewStoreAt badDir: %v", err)
	}
	if err := os.RemoveAll(badDir); err != nil {
		t.Fatalf("RemoveAll badDir: %v", err)
	}
	if err := os.WriteFile(badDir, []byte("file-blocks-dir"), 0o600); err != nil {
		t.Fatalf("WriteFile badDir blocker: %v", err)
	}
	wgbridge.ClearDiagnostics()
	aBad := &App{store: badStore}
	aBad.persistMinSupportedFloorLocked("2.5.0")
	if !strings.Contains(wgbridge.GetDiagnosticsJSON(), "FLOOR_WRITE_ERR") {
		t.Fatalf("expected FLOOR_WRITE_ERR in diagnostics, got %s", wgbridge.GetDiagnosticsJSON())
	}
}

func mustShiftFileTime(t *testing.T, p string, deltaSec int) time.Time {
	t.Helper()
	target := time.Now().Add(time.Duration(deltaSec) * time.Second).Truncate(time.Second)
	if err := os.Chtimes(p, target, target); err != nil {
		t.Fatalf("Chtimes %s: %v", p, err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("Stat %s: %v", p, err)
	}
	return info.ModTime()
}

func TestAppJsUpdateOverlayActiveGuard(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("frontend", "dist", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	src := string(raw)
	for _, needle := range []string{
		"let updateOverlayActive = false;",
		"if (!updateOverlayActive)",
		"tr.updTitleOptional",
		"tr.updLater",
	} {
		if !strings.Contains(src, needle) {
			t.Fatalf("app.js missing expected guard/token: %q", needle)
		}
	}
}
