package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"patch-vault/internal/server"
	"patch-vault/internal/store"
)

func setupTestServer(t *testing.T) (*httptest.Server, *store.Store, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	cfgA, tokA, err := st.InitProject(store.InitProjectParams{
		ID:            "demo-patch",
		Title:         "Demo Release Vault",
		PublicBaseURL: "https://patch.example.test",
		QuotaBytes:    4096, // 4 KiB strict test quota
		MaxFileBytes:  2048, // 2 KiB strict test max file
		MaxFiles:      3,
	})
	if err != nil {
		t.Fatalf("InitProject A: %v", err)
	}
	_, tokB, err := st.InitProject(store.InitProjectParams{
		ID:            "other-project",
		PublicBaseURL: "https://patch.example.test",
		QuotaBytes:    4096,
		MaxFileBytes:  2048,
	})
	if err != nil {
		t.Fatalf("InitProject B: %v", err)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := server.New(st, server.Config{
		ReadRatePerMin:  600,
		ReadBurst:       100,
		WriteRatePerMin: 600,
		WriteBurst:      100,
		Logger:          logger,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, tokA, tokB, cfgA.Ed25519PubKeyB64
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestUploadDownloadVerifyAndWebSeedTorrent(t *testing.T) {
	ts, _, tokA, _, pubB64 := setupTestServer(t)

	payload := bytes.Repeat([]byte("DEMO-RELEASE-ARCHIVE-TEST-DATA!"), 40) // 1240 bytes
	sum := sha256Hex(payload)

	// 1. Upload with matching X-File-SHA256 & latest=true
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/patch-v1.0.zip?latest=true&version=1.0.0", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("X-File-SHA256", sum)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT upload: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, body)
	}

	var putRes struct {
		File  store.FileEntry `json:"file"`
		Quota store.QuotaInfo `json:"quota"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&putRes); err != nil {
		t.Fatalf("decode putRes: %v", err)
	}
	if putRes.File.SHA256 != sum {
		t.Fatalf("sha mismatch: got %s want %s", putRes.File.SHA256, sum)
	}
	if !strings.Contains(putRes.File.Magnet, "magnet:?xt=urn:btih:"+putRes.File.InfoHash) || !strings.Contains(putRes.File.Magnet, "&ws=") {
		t.Fatalf("unexpected magnet: %s", putRes.File.Magnet)
	}

	// 2. Download full file + check security headers
	dlResp, err := http.Get(ts.URL + "/v1/p/demo-patch/files/patch-v1.0.zip")
	if err != nil {
		t.Fatalf("GET file: %v", err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET file status=%d", dlResp.StatusCode)
	}
	if got := dlResp.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type=%q", got)
	}
	if got := dlResp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
	if got := dlResp.Header.Get("Content-Disposition"); !strings.Contains(got, `attachment; filename="patch-v1.0.zip"`) {
		t.Fatalf("Content-Disposition=%q", got)
	}
	if got := dlResp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Fatalf("CSP=%q", got)
	}
	gotBytes, _ := io.ReadAll(dlResp.Body)
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes differ from uploaded payload")
	}

	// 3. HTTP Range request (critical for BEP-19 WebSeed & resumable downloads)
	rangeReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/p/demo-patch/files/patch-v1.0.zip", nil)
	rangeReq.Header.Set("Range", "bytes=10-49")
	rangeResp, err := http.DefaultClient.Do(rangeReq)
	if err != nil {
		t.Fatalf("GET range: %v", err)
	}
	defer rangeResp.Body.Close()
	if rangeResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d", rangeResp.StatusCode)
	}
	part, _ := io.ReadAll(rangeResp.Body)
	if !bytes.Equal(part, payload[10:50]) {
		t.Fatalf("range slice mismatch")
	}

	// 4. Download BEP-19 .torrent and verify url-list webseed embedded
	tResp, err := http.Get(ts.URL + "/v1/p/demo-patch/torrents/patch-v1.0.zip.torrent")
	if err != nil {
		t.Fatalf("GET torrent: %v", err)
	}
	defer tResp.Body.Close()
	if tResp.StatusCode != http.StatusOK {
		t.Fatalf("GET torrent status=%d", tResp.StatusCode)
	}
	tBytes, _ := io.ReadAll(tResp.Body)
	if !bytes.Contains(tBytes, []byte("8:url-list")) || !bytes.Contains(tBytes, []byte("https://patch.example.test/v1/p/demo-patch/files/patch-v1.0.zip")) {
		t.Fatalf("torrent missing BEP-19 url-list webseed")
	}

	// 5. Download manifest.json + manifest.json.sig + verify offline Ed25519 & file SHA-256
	mResp, err := http.Get(ts.URL + "/v1/p/demo-patch/manifest.json")
	if err != nil {
		t.Fatalf("GET manifest: %v", err)
	}
	defer mResp.Body.Close()
	mBytes, _ := io.ReadAll(mResp.Body)
	sigHeader := mResp.Header.Get("X-Manifest-Signature")

	sigResp, err := http.Get(ts.URL + "/v1/p/demo-patch/manifest.json.sig")
	if err != nil {
		t.Fatalf("GET sig: %v", err)
	}
	defer sigResp.Body.Close()
	sigBodyBytes, _ := io.ReadAll(sigResp.Body)
	if strings.TrimSpace(string(sigBodyBytes)) != sigHeader {
		t.Fatalf("header sig != body sig")
	}

	tmpPatch := filepath.Join(t.TempDir(), "patch-v1.0.zip")
	_ = os.WriteFile(tmpPatch, gotBytes, 0o600)
	if _, err := store.VerifyManifestOffline(mBytes, sigHeader, pubB64, tmpPatch); err != nil {
		t.Fatalf("VerifyManifestOffline valid failed: %v", err)
	}

	// 6. Tamper test: flip 1 byte in manifest -> MUST fail Ed25519 verification
	tampered := append([]byte(nil), mBytes...)
	tampered[10] ^= 0x01
	if _, err := store.VerifyManifestOffline(tampered, sigHeader, pubB64, ""); err == nil {
		t.Fatalf("expected tampered manifest to fail verification")
	}

	// 7. Tamper test: flip 1 byte in downloaded patch file -> MUST fail SHA-256 verification
	badPatch := filepath.Join(t.TempDir(), "patch-v1.0.zip")
	badBytes := append([]byte(nil), gotBytes...)
	badBytes[0] ^= 0xff
	_ = os.WriteFile(badPatch, badBytes, 0o600)
	if _, err := store.VerifyManifestOffline(mBytes, sigHeader, pubB64, badPatch); err == nil {
		t.Fatalf("expected tampered patch file to fail verification")
	}
}

func TestSecurityControls(t *testing.T) {
	ts, _, tokA, tokB, _ := setupTestServer(t)

	// 1. Unauthenticated upload rejected
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/a.zip", strings.NewReader("abc"))
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Cross-project token rejected (tokB cannot write to demo-patch)
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/a.zip", strings.NewReader("abc"))
	req.Header.Set("Authorization", "Bearer "+tokB)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with cross-project token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. Forbidden extensions (.html, .svg, .js, .exe, .sh) rejected with 415
	for _, bad := range []string{"phish.html", "xss.svg", "evil.js", "dropper.exe", "shell.sh"} {
		req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/"+bad, strings.NewReader("x"))
		req.Header.Set("Authorization", "Bearer "+tokA)
		resp, _ = http.DefaultClient.Do(req)
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415 for %s, got %d", bad, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 4. Traversal / hidden / AppleDouble filenames rejected
	for _, bad := range []string{"..zip", "._patch.zip", ".hidden.zip", "a..b.zip"} {
		req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/"+bad, strings.NewReader("x"))
		req.Header.Set("Authorization", "Bearer "+tokA)
		resp, _ = http.DefaultClient.Do(req)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", bad, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 5. Checksum mismatch rejected before commit
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/badsum.zip", strings.NewReader("real-bytes"))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("X-File-SHA256", strings.Repeat("0", 64))
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on SHA256 mismatch, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. Max file size (2048 B) rejected with 413
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/big.zip", bytes.NewReader(make([]byte, 2049)))
	req.Header.Set("Authorization", "Bearer "+tokA)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized file, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 7. Quota enforcement (4096 B total): 2000 + 2000 ok, +200 -> 507
	for _, name := range []string{"f1.zip", "f2.zip"} {
		req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/"+name, bytes.NewReader(bytes.Repeat([]byte("A"), 2000)))
		req.Header.Set("Authorization", "Bearer "+tokA)
		resp, _ = http.DefaultClient.Do(req)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s expected 201, got %d", name, resp.StatusCode)
		}
		resp.Body.Close()
	}
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/f3.zip", bytes.NewReader(bytes.Repeat([]byte("B"), 200)))
	req.Header.Set("Authorization", "Bearer "+tokA)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 when exceeding quota, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 8. Deleting f1.zip frees quota and allows f3.zip
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/v1/p/demo-patch/files/f1.zip", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete f1 expected 200, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/v1/p/demo-patch/files/f3.zip", bytes.NewReader(bytes.Repeat([]byte("B"), 200)))
	req.Header.Set("Authorization", "Bearer "+tokA)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload f3 after delete expected 201, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}
