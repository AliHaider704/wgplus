//go:build ignore

// Offline Ed25519 key generator, signer, verifier, and manifest builder for WireGuard Plus releases.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type androidBuildMeta struct {
	VersionName string `json:"versionName"`
	Artifacts   []struct {
		File      string `json:"file"`
		ABI       string `json:"abi"`
		SizeBytes int64  `json:"sizeBytes"`
		SHA256    string `json:"sha256"`
	} `json:"artifacts"`
}

type manifestAsset struct {
	Name               string `json:"name"`
	SHA256             string `json:"sha256"`
	SizeBytes          int64  `json:"sizeBytes"`
	BrowserDownloadURL string `json:"browserDownloadUrl"`
	APIAssetURL        string `json:"apiAssetUrl,omitempty"`
}

type updateManifest struct {
	SchemaVersion       int                      `json:"schemaVersion"`
	LatestVersion       string                   `json:"latestVersion"`
	MinSupportedVersion string                   `json:"minSupportedVersion"`
	ReleaseURL          string                   `json:"releaseUrl"`
	Assets              map[string]manifestAsset `json:"assets"`
	NotesEN             []string                 `json:"notesEn"`
	NotesAR             []string                 `json:"notesAr"`
}

func main() {
	keygenDir := flag.String("keygen", "", "Directory to write offline primary + backup Ed25519 keypairs")
	force := flag.Bool("force", false, "Overwrite existing keys during -keygen")
	signMode := flag.Bool("sign", false, "Sign checksums or manifest file")
	verifyMode := flag.Bool("verify", false, "Verify Ed25519 signature")
	genManifest := flag.Bool("gen-manifest", false, "Generate deterministic update-manifest.json from dist artifacts")
	distDir := flag.String("dist", "dist", "Dist directory containing android-build-meta.json and Windows exe")
	minSupported := flag.String("min-supported", "", "Minimum supported strict semver for -gen-manifest")
	releaseURL := flag.String("release-url", "", "GitHub release URL for -gen-manifest")
	notesEn := flag.String("notes-en", "", "Optional semicolon-separated EN notes for -gen-manifest")
	notesAr := flag.String("notes-ar", "", "Optional semicolon-separated AR notes for -gen-manifest")
	keyFile := flag.String("key", "", "Path to 128-hex private key file (falls back to WGPLUS_UPDATER_ED25519_PRIV_HEX env var)")
	pubList := flag.String("pub", "", "Comma-separated 64-hex Ed25519 public keys for -verify")
	inPath := flag.String("in", "", "Input file (exact bytes signed)")
	outPath := flag.String("out", "", "Output file path")
	sigPath := flag.String("sig", "", "Input .sig file for -verify")
	flag.Parse()

	if *keygenDir != "" {
		if err := runKeygen(*keygenDir, *force); err != nil {
			fatalf("keygen failed: %v", err)
		}
		return
	}
	if *genManifest {
		out := *outPath
		if strings.TrimSpace(out) == "" {
			out = filepath.Join(*distDir, "update-manifest.json")
		}
		if err := runGenManifest(*distDir, *minSupported, *releaseURL, *notesEn, *notesAr, out, *keyFile); err != nil {
			fatalf("gen-manifest failed: %v", err)
		}
		return
	}
	if *signMode {
		if err := runSign(*keyFile, *inPath, *outPath); err != nil {
			fatalf("sign failed: %v", err)
		}
		return
	}
	if *verifyMode {
		if err := runVerify(*pubList, *inPath, *sigPath); err != nil {
			fatalf("verify failed: %v", err)
		}
		return
	}
	fatalf("must pass one of -keygen, -sign, -verify, or -gen-manifest")
}

func parseStrictSemver3(s string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, part := range parts {
		if len(part) == 0 || len(part) > 9 || (len(part) > 1 && part[0] == '0') {
			return out, false
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return out, false
			}
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

func semverGreater(a, b [3]int) bool {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func isSafeAssetFile(name string) bool {
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return false
	}
	if filepath.Base(name) != name {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func isValidReleaseURL(raw string) bool {
	const prefix = "https://github.com/AliHaider704/wgplus/releases/"
	if raw == "" || !strings.HasPrefix(raw, prefix) || len(raw) <= len(prefix) ||
		strings.ContainsAny(raw, "%?#\\@\t\r\n ") || strings.Contains(raw, "..") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil && strings.EqualFold(u.Hostname(), "github.com")
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func runGenManifest(distDir, minSup, relURL, notesEnStr, notesArStr, outPath, keyFile string) error {
	metaPath := filepath.Join(distDir, "android-build-meta.json")
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", metaPath, err)
	}
	var meta androidBuildMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return fmt.Errorf("parse %s: %w", metaPath, err)
	}
	ver := strings.TrimSpace(meta.VersionName)
	verParsed, ok := parseStrictSemver3(ver)
	if !ok {
		return fmt.Errorf("invalid versionName %q in %s", ver, metaPath)
	}
	minVer := strings.TrimSpace(minSup)
	if minVer == "" {
		minVer = ver
	}
	minParsed, ok := parseStrictSemver3(minVer)
	if !ok {
		return fmt.Errorf("invalid -min-supported %q (expected strict X.Y.Z)", minVer)
	}
	if semverGreater(minParsed, verParsed) {
		return fmt.Errorf("-min-supported %s exceeds latestVersion %s", minVer, ver)
	}
	if strings.TrimSpace(relURL) == "" {
		relURL = "https://github.com/AliHaider704/wgplus/releases/tag/v" + ver
	}
	if !isValidReleaseURL(relURL) {
		return fmt.Errorf("invalid -release-url %q", relURL)
	}

	dlBase := "https://github.com/AliHaider704/wgplus/releases/download/v" + ver + "/"
	assets := make(map[string]manifestAsset, 4)
	for _, a := range meta.Artifacts {
		if !isSafeAssetFile(a.File) {
			return fmt.Errorf("unsafe android artifact filename %q", a.File)
		}
		if _, dup := assets[a.ABI]; dup {
			return fmt.Errorf("duplicate android artifact entry for ABI %q", a.ABI)
		}
		diskPath := filepath.Join(distDir, a.File)
		diskHash, diskSize, hErr := hashFileSHA256(diskPath)
		if hErr != nil {
			return fmt.Errorf("hash %s: %w", diskPath, hErr)
		}
		if a.SizeBytes > 0 && a.SizeBytes != diskSize {
			return fmt.Errorf("size mismatch for %s: meta=%d disk=%d", a.File, a.SizeBytes, diskSize)
		}
		if a.SHA256 != "" && !strings.EqualFold(a.SHA256, diskHash) {
			return fmt.Errorf("sha256 mismatch for %s: meta=%s disk=%s", a.File, a.SHA256, diskHash)
		}
		assets[a.ABI] = manifestAsset{
			Name:               a.File,
			SHA256:             diskHash,
			SizeBytes:          diskSize,
			BrowserDownloadURL: dlBase + a.File,
		}
	}
	for _, req := range []string{"universal", "arm64-v8a", "armeabi-v7a"} {
		if _, ok := assets[req]; !ok {
			return fmt.Errorf("missing android artifact %q in %s", req, metaPath)
		}
	}

	winName := "WireGuardPlus-Windows-x64.exe"
	winPath := filepath.Join(distDir, winName)
	winHash, winSize, err := hashFileSHA256(winPath)
	if err != nil {
		return fmt.Errorf("hash %s: %w", winPath, err)
	}
	assets["windows-x64"] = manifestAsset{
		Name:               winName,
		SHA256:             winHash,
		SizeBytes:          winSize,
		BrowserDownloadURL: dlBase + winName,
	}

	m := updateManifest{
		SchemaVersion:       1,
		LatestVersion:       ver,
		MinSupportedVersion: minVer,
		ReleaseURL:          relURL,
		Assets:              assets,
		NotesEN:             splitNotes(notesEnStr),
		NotesAR:             splitNotes(notesArStr),
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic(outPath, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("OK wrote manifest %s (latest=%s minSupported=%s)\n", outPath, ver, minVer)

	if strings.TrimSpace(keyFile) != "" || strings.TrimSpace(os.Getenv("WGPLUS_UPDATER_ED25519_PRIV_HEX")) != "" {
		sigOut := outPath + ".sig"
		if err := runSign(keyFile, outPath, sigOut); err != nil {
			_ = os.Remove(outPath)
			_ = os.Remove(sigOut)
			return err
		}
		fmt.Printf("OK signed manifest %s\n", sigOut)
	}
	return nil
}

func splitNotes(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ";") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hashFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func runKeygen(dir string, force bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	primPrivPath := filepath.Join(dir, "updater_ed25519_primary.key")
	primPubPath := filepath.Join(dir, "updater_ed25519_primary.pub")
	backPrivPath := filepath.Join(dir, "updater_ed25519_backup.key")
	backPubPath := filepath.Join(dir, "updater_ed25519_backup.pub")
	readmePath := filepath.Join(dir, "README-OFFLINE-KEYS.txt")

	if !force {
		for _, p := range []string{primPrivPath, primPubPath, backPrivPath, backPubPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("refusing to overwrite existing key file %s (pass -force only if rotating intentionally)", p)
			}
		}
	}
	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	backPub, backPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(primPrivPath, []byte(hex.EncodeToString(primPriv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(primPubPath, []byte(hex.EncodeToString(primPub)+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(backPrivPath, []byte(hex.EncodeToString(backPriv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(backPubPath, []byte(hex.EncodeToString(backPub)+"\n"), 0o644); err != nil {
		return err
	}
	readme := "WireGuard Plus Updater - Offline Ed25519 Signing Keys\n" +
		"NEVER commit *.key files. Keep primary and backup keys offline.\n"
	return os.WriteFile(readmePath, []byte(readme), 0o600)
}

func loadPrivateKey(keyFile string) (ed25519.PrivateKey, error) {
	var rawHex string
	if strings.TrimSpace(keyFile) != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, err
		}
		rawHex = strings.TrimSpace(string(b))
	} else {
		rawHex = strings.TrimSpace(os.Getenv("WGPLUS_UPDATER_ED25519_PRIV_HEX"))
	}
	if rawHex == "" {
		return nil, fmt.Errorf("missing Ed25519 private key (-key file or WGPLUS_UPDATER_ED25519_PRIV_HEX)")
	}
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length (want %d hex bytes)", ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(raw), nil
}

func runSign(keyFile, inPath, outPath string) error {
	if inPath == "" || outPath == "" {
		return fmt.Errorf("-in and -out are required for -sign")
	}
	priv, err := loadPrivateKey(keyFile)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, data)
	pub := priv.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, data, sig) {
		return fmt.Errorf("self-verification failed after signing")
	}
	line := hex.EncodeToString(sig) + "  " + filepath.Base(inPath) + "\n"
	return writeFileAtomic(outPath, []byte(line), 0o644)
}

func runVerify(pubList, inPath, sigPath string) error {
	if pubList == "" || inPath == "" || sigPath == "" {
		return fmt.Errorf("-pub, -in, and -sig are required for -verify")
	}
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	fields := strings.Fields(strings.TrimSpace(string(sigRaw)))
	if len(fields) == 0 {
		return fmt.Errorf("empty signature file")
	}
	if len(fields) >= 2 {
		sigName := filepath.Base(strings.TrimPrefix(fields[1], "*"))
		if !strings.EqualFold(sigName, filepath.Base(inPath)) {
			return fmt.Errorf("signature filename mismatch: got %q, want %q", sigName, filepath.Base(inPath))
		}
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(fields[0]))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid Ed25519 signature hex")
	}
	for _, p := range strings.Split(pubList, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pubBytes, pErr := hex.DecodeString(p)
		if pErr != nil || len(pubBytes) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pubBytes), data, sigBytes) {
			fmt.Printf("OK verified Ed25519 signature against public key %s\n", p[:12]+"...")
			return nil
		}
	}
	return fmt.Errorf("signature did not verify against any provided Ed25519 public key")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
