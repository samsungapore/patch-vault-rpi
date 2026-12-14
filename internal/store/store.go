package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"patch-vault/internal/bencode"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrInvalidName       = errors.New("invalid identifier or filename")
	ErrForbiddenExt      = errors.New("file extension not allowed")
	ErrFileTooLarge      = errors.New("file exceeds max_file_bytes")
	ErrQuotaExceeded     = errors.New("project storage quota exceeded")
	ErrMaxFilesExceeded  = errors.New("project max_files limit exceeded")
	ErrChecksumMismatch  = errors.New("X-File-SHA256 mismatch")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrEmptyFile         = errors.New("empty file not allowed")
	ErrProjectExists     = errors.New("project already exists")

	projectIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	filenameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// DefaultAllowedExtensions explicitly excludes active web/script/executable payloads
// (.html, .svg, .js, .php, .sh, .exe, .dmg, .app) to prevent XSS, phishing, or malware hosting.
var DefaultAllowedExtensions = []string{
	".zip", ".7z", ".tar", ".gz", ".xz", ".zst",
	".pak", ".patch", ".xdelta", ".vcdiff", ".bps", ".ips",
	".bin", ".dat", ".json", ".txt", ".sha256", ".sig",
}

type ProjectConfig struct {
	ID                string   `json:"id"`
	Title             string   `json:"title,omitempty"`
	TokenSHA256       string   `json:"token_sha256"`
	Ed25519PubKeyB64  string   `json:"ed25519_pubkey_b64"`
	QuotaBytes        int64    `json:"quota_bytes"`
	MaxFileBytes      int64    `json:"max_file_bytes"`
	MaxFiles          int      `json:"max_files"`
	AllowedExtensions []string `json:"allowed_extensions"`
	PublicBaseURL     string   `json:"public_base_url"`
	ExtraWebSeeds     []string `json:"extra_webseeds,omitempty"`
	CreatedAt         string   `json:"created_at"`
}

type FileEntry struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	UploadedAt string `json:"uploaded_at"`
	Version    string `json:"version,omitempty"`
	URL        string `json:"url"`
	TorrentURL string `json:"torrent_url"`
	InfoHash   string `json:"info_hash"`
	Magnet     string `json:"magnet"`
}

type LatestPointer struct {
	File      string `json:"file"`
	Version   string `json:"version,omitempty"`
	Notes     string `json:"notes,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

type Manifest struct {
	Schema           string         `json:"schema"`
	Project          string         `json:"project"`
	Title            string         `json:"title,omitempty"`
	UpdatedAt        string         `json:"updated_at"`
	PublicKeyEd25519 string         `json:"public_key_ed25519"`
	Latest           *LatestPointer `json:"latest,omitempty"`
	Files            []FileEntry    `json:"files"`
}

type QuotaInfo struct {
	Project      string `json:"project"`
	UsedBytes    int64  `json:"used_bytes"`
	QuotaBytes   int64  `json:"quota_bytes"`
	FreeBytes    int64  `json:"free_bytes"`
	MaxFileBytes int64  `json:"max_file_bytes"`
	FileCount    int    `json:"file_count"`
	MaxFiles     int    `json:"max_files"`
}

type projectState struct {
	mu      sync.RWMutex
	cfg     ProjectConfig
	privKey ed25519.PrivateKey
	pubKey  ed25519.PublicKey
}

type Store struct {
	dataDir  string
	mu       sync.RWMutex
	projects map[string]*projectState
}

func ValidateProjectID(id string) error {
	if !projectIDRe.MatchString(id) {
		return ErrInvalidName
	}
	return nil
}

func ValidateFilename(name string) error {
	if !filenameRe.MatchString(name) {
		return ErrInvalidName
	}
	if strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "._") {
		return ErrInvalidName
	}
	if strings.ContainsAny(name, `/\`) {
		return ErrInvalidName
	}
	return nil
}

func Open(dataDir string) (*Store, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{"", "keys", "projects"} {
		if err := os.MkdirAll(filepath.Join(abs, sub), 0o700); err != nil {
			return nil, err
		}
	}
	s := &Store{
		dataDir:  abs,
		projects: make(map[string]*projectState),
	}
	if err := s.loadProjects(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) projectsFile() string {
	return filepath.Join(s.dataDir, "projects.json")
}

func (s *Store) keyFile(projectID string) string {
	return filepath.Join(s.dataDir, "keys", projectID+".ed25519")
}

func (s *Store) projectDir(projectID string) string {
	return filepath.Join(s.dataDir, "projects", projectID)
}

func (s *Store) loadProjects() error {
	data, err := os.ReadFile(s.projectsFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var cfgs []ProjectConfig
	if err := json.Unmarshal(data, &cfgs); err != nil {
		return fmt.Errorf("parse projects.json: %w", err)
	}
	for _, cfg := range cfgs {
		if err := ValidateProjectID(cfg.ID); err != nil {
			return fmt.Errorf("invalid project id in projects.json: %q", cfg.ID)
		}
		privRaw, err := os.ReadFile(s.keyFile(cfg.ID))
		if err != nil {
			return fmt.Errorf("read ed25519 key for %s: %w", cfg.ID, err)
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(privRaw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return fmt.Errorf("invalid ed25519 seed for %s", cfg.ID)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		s.projects[cfg.ID] = &projectState{
			cfg:     cfg,
			privKey: priv,
			pubKey:  pub,
		}
	}
	return nil
}

func (s *Store) saveProjectsLocked() error {
	cfgs := make([]ProjectConfig, 0, len(s.projects))
	for _, ps := range s.projects {
		cfgs = append(cfgs, ps.cfg)
	}
	sort.Slice(cfgs, func(i, j int) bool { return cfgs[i].ID < cfgs[j].ID })
	b, err := json.MarshalIndent(cfgs, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return atomicWriteFile(s.projectsFile(), b, 0o600)
}

func generateToken() (plaintext string, sha256Hex string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	tok := "pv_" + hex.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(tok))
	return tok, hex.EncodeToString(sum[:]), nil
}

type InitProjectParams struct {
	ID                string
	Title             string
	PublicBaseURL     string
	QuotaBytes        int64
	MaxFileBytes      int64
	MaxFiles          int
	AllowedExtensions []string
	ExtraWebSeeds     []string
}

// InitProject creates an isolated project namespace, generates an Ed25519 signing
// keypair and a 256-bit Bearer token (storing ONLY its SHA-256 hash), and returns
// the plaintext token ONCE.
func (s *Store) InitProject(p InitProjectParams) (cfg ProjectConfig, plaintextToken string, err error) {
	if err := ValidateProjectID(p.ID); err != nil {
		return ProjectConfig{}, "", err
	}
	if p.QuotaBytes <= 0 {
		p.QuotaBytes = 5 * 1024 * 1024 * 1024 // 5 GiB
	}
	if p.MaxFileBytes <= 0 {
		p.MaxFileBytes = 512 * 1024 * 1024 // 512 MiB
	}
	if p.MaxFileBytes > p.QuotaBytes {
		p.MaxFileBytes = p.QuotaBytes
	}
	if p.MaxFiles <= 0 {
		p.MaxFiles = 64
	}
	exts := p.AllowedExtensions
	if len(exts) == 0 {
		exts = append([]string(nil), DefaultAllowedExtensions...)
	}
	normExts := make([]string, 0, len(exts))
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		normExts = append(normExts, e)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(p.PublicBaseURL), "/")

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.projects[p.ID]; exists {
		return ProjectConfig{}, "", ErrProjectExists
	}

	tok, tokHash, err := generateToken()
	if err != nil {
		return ProjectConfig{}, "", err
	}

	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return ProjectConfig{}, "", err
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	for _, sub := range []string{"files", "torrents", ".tmp"} {
		if err := os.MkdirAll(filepath.Join(s.projectDir(p.ID), sub), 0o700); err != nil {
			return ProjectConfig{}, "", err
		}
	}

	if err := atomicWriteFile(s.keyFile(p.ID), []byte(base64.StdEncoding.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return ProjectConfig{}, "", err
	}

	cfg = ProjectConfig{
		ID:                p.ID,
		Title:             strings.TrimSpace(p.Title),
		TokenSHA256:       tokHash,
		Ed25519PubKeyB64:  pubB64,
		QuotaBytes:        p.QuotaBytes,
		MaxFileBytes:      p.MaxFileBytes,
		MaxFiles:          p.MaxFiles,
		AllowedExtensions: normExts,
		PublicBaseURL:     baseURL,
		ExtraWebSeeds:     p.ExtraWebSeeds,
		CreatedAt:         time.Now().UTC().Format(time.RFC3339),
	}

	ps := &projectState{
		cfg:     cfg,
		privKey: priv,
		pubKey:  pub,
	}
	s.projects[p.ID] = ps

	// Write initial empty signed manifest.
	initial := Manifest{
		Schema:           "patch-vault/manifest/v1",
		Project:          cfg.ID,
		Title:            cfg.Title,
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
		PublicKeyEd25519: cfg.Ed25519PubKeyB64,
		Files:            []FileEntry{},
	}
	if err := s.writeSignedManifestLocked(ps, &initial); err != nil {
		delete(s.projects, p.ID)
		return ProjectConfig{}, "", err
	}
	if err := s.saveProjectsLocked(); err != nil {
		delete(s.projects, p.ID)
		return ProjectConfig{}, "", err
	}
	return cfg, tok, nil
}

// RotateToken replaces a project's Bearer token hash atomically and returns the new token ONCE.
func (s *Store) RotateToken(projectID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps, ok := s.projects[projectID]
	if !ok {
		return "", ErrNotFound
	}
	tok, tokHash, err := generateToken()
	if err != nil {
		return "", err
	}
	ps.mu.Lock()
	ps.cfg.TokenSHA256 = tokHash
	ps.mu.Unlock()
	if err := s.saveProjectsLocked(); err != nil {
		return "", err
	}
	return tok, nil
}

func (s *Store) getProject(projectID string) (*projectState, error) {
	if err := ValidateProjectID(projectID); err != nil {
		return nil, ErrNotFound
	}
	s.mu.RLock()
	ps, ok := s.projects[projectID]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	return ps, nil
}

// VerifyToken checks a Bearer token for a specific project in constant time.
func (s *Store) VerifyToken(projectID, token string) error {
	ps, err := s.getProject(projectID)
	if err != nil {
		return ErrUnauthorized
	}
	if token == "" {
		return ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(token))
	ps.mu.RLock()
	wantHex := ps.cfg.TokenSHA256
	ps.mu.RUnlock()
	want, err := hex.DecodeString(wantHex)
	if err != nil || len(want) != sha256.Size {
		return ErrUnauthorized
	}
	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return ErrUnauthorized
	}
	return nil
}

func (s *Store) ProjectConfig(projectID string) (ProjectConfig, error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return ProjectConfig{}, err
	}
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.cfg, nil
}

func (s *Store) extensionAllowed(cfg ProjectConfig, filename string) bool {
	lower := strings.ToLower(filename)
	for _, ext := range cfg.AllowedExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func (s *Store) readManifestLocked(projectID string) (*Manifest, []byte, []byte, error) {
	dir := s.projectDir(projectID)
	mBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, nil, nil, err
	}
	sigBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json.sig"))
	if err != nil {
		return nil, nil, nil, err
	}
	var m Manifest
	if err := json.Unmarshal(mBytes, &m); err != nil {
		return nil, nil, nil, err
	}
	return &m, mBytes, sigBytes, nil
}

func (s *Store) writeSignedManifestLocked(ps *projectState, m *Manifest) error {
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Name < m.Files[j].Name })
	mBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	mBytes = append(mBytes, '\n')
	sig := ed25519.Sign(ps.privKey, mBytes)
	sigB64 := []byte(base64.StdEncoding.EncodeToString(sig) + "\n")

	dir := s.projectDir(ps.cfg.ID)
	if err := atomicWriteFile(filepath.Join(dir, "manifest.json"), mBytes, 0o644); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(dir, "manifest.json.sig"), sigB64, 0o644)
}

func (s *Store) GetManifest(projectID string) (m *Manifest, rawJSON []byte, sigB64 string, err error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return nil, nil, "", err
	}
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	m, rawJSON, sigBytes, err := s.readManifestLocked(projectID)
	if err != nil {
		return nil, nil, "", err
	}
	return m, rawJSON, strings.TrimSpace(string(sigBytes)), nil
}

func (s *Store) GetQuota(projectID string) (QuotaInfo, error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return QuotaInfo{}, err
	}
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	m, _, _, err := s.readManifestLocked(projectID)
	if err != nil {
		return QuotaInfo{}, err
	}
	var used int64
	for _, f := range m.Files {
		used += f.Size
	}
	free := ps.cfg.QuotaBytes - used
	if free < 0 {
		free = 0
	}
	return QuotaInfo{
		Project:      ps.cfg.ID,
		UsedBytes:    used,
		QuotaBytes:   ps.cfg.QuotaBytes,
		FreeBytes:    free,
		MaxFileBytes: ps.cfg.MaxFileBytes,
		FileCount:    len(m.Files),
		MaxFiles:     ps.cfg.MaxFiles,
	}, nil
}

type PutOptions struct {
	ExpectedSHA256 string
	Version        string
	MarkLatest     bool
	Notes          string
	ContentLength  int64
}

// PutFile streams an upload to disk safely (constant RAM), verifies optional SHA-256,
// enforces per-file & total project quotas, generates a BEP-19 WebSeed .torrent,
// commits atomically, and re-signs manifest.json with Ed25519.
func (s *Store) PutFile(projectID, filename string, body io.Reader, opts PutOptions) (FileEntry, QuotaInfo, error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}
	if err := ValidateFilename(filename); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}

	ps.mu.RLock()
	cfg := ps.cfg
	ps.mu.RUnlock()

	if !s.extensionAllowed(cfg, filename) {
		return FileEntry{}, QuotaInfo{}, ErrForbiddenExt
	}

	expectedHash := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if expectedHash != "" {
		if len(expectedHash) != 64 {
			return FileEntry{}, QuotaInfo{}, ErrChecksumMismatch
		}
		if _, err := hex.DecodeString(expectedHash); err != nil {
			return FileEntry{}, QuotaInfo{}, ErrChecksumMismatch
		}
	}

	// Stream into project-local .tmp directory (same filesystem for atomic rename).
	tmpDir := filepath.Join(s.projectDir(projectID), ".tmp")
	tmpFile, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	pieceLen := int64(512 * 1024)
	if opts.ContentLength > 0 {
		pieceLen = bencode.PieceLengthForSize(opts.ContentLength)
	}
	shaHasher := sha256.New()
	pieceHasher := bencode.NewPieceHasher(pieceLen)
	mw := io.MultiWriter(tmpFile, shaHasher, pieceHasher)

	n, copyErr := io.Copy(mw, io.LimitReader(body, cfg.MaxFileBytes+1))
	if copyErr != nil {
		return FileEntry{}, QuotaInfo{}, copyErr
	}
	if n == 0 {
		return FileEntry{}, QuotaInfo{}, ErrEmptyFile
	}
	if n > cfg.MaxFileBytes {
		return FileEntry{}, QuotaInfo{}, ErrFileTooLarge
	}
	if err := tmpFile.Sync(); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}
	if err := tmpFile.Close(); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}

	gotHash := hex.EncodeToString(shaHasher.Sum(nil))
	if expectedHash != "" && subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		return FileEntry{}, QuotaInfo{}, ErrChecksumMismatch
	}

	now := time.Now().UTC()
	filePathURL := fmt.Sprintf("/v1/p/%s/files/%s", cfg.ID, filename)
	torrentPathURL := fmt.Sprintf("/v1/p/%s/torrents/%s.torrent", cfg.ID, filename)
	fullFileURL := filePathURL
	fullTorrentURL := torrentPathURL
	var webSeeds []string
	if cfg.PublicBaseURL != "" {
		fullFileURL = cfg.PublicBaseURL + filePathURL
		fullTorrentURL = cfg.PublicBaseURL + torrentPathURL
		webSeeds = append(webSeeds, fullFileURL)
	}
	for _, extra := range cfg.ExtraWebSeeds {
		extra = strings.TrimRight(strings.TrimSpace(extra), "/")
		if extra != "" {
			webSeeds = append(webSeeds, extra+"/"+filename)
		}
	}

	comment := fmt.Sprintf("patch-vault project=%s sha256=%s", cfg.ID, gotHash)
	tMeta, err := bencode.BuildSingleFileTorrent(filename, n, pieceLen, pieceHasher.Sum(), webSeeds, comment, now.Unix())
	if err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}

	// Critical section: verify quota & max_files, commit file + torrent + signed manifest.
	ps.mu.Lock()
	defer ps.mu.Unlock()

	m, _, _, err := s.readManifestLocked(projectID)
	if err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}

	var used int64
	existingIdx := -1
	var existingSize int64
	for i, f := range m.Files {
		used += f.Size
		if f.Name == filename {
			existingIdx = i
			existingSize = f.Size
		}
	}
	if existingIdx == -1 && len(m.Files) >= ps.cfg.MaxFiles {
		return FileEntry{}, QuotaInfo{}, ErrMaxFilesExceeded
	}
	newUsed := used - existingSize + n
	if newUsed > ps.cfg.QuotaBytes {
		return FileEntry{}, QuotaInfo{}, ErrQuotaExceeded
	}

	// Atomic move into files/ and write torrent into torrents/.
	finalPath := filepath.Join(s.projectDir(projectID), "files", filename)
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}
	cleanupTmp = false

	torrentPath := filepath.Join(s.projectDir(projectID), "torrents", filename+".torrent")
	if err := atomicWriteFile(torrentPath, tMeta.Bytes, 0o644); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}

	entry := FileEntry{
		Name:       filename,
		Size:       n,
		SHA256:     gotHash,
		UploadedAt: now.Format(time.RFC3339),
		Version:    strings.TrimSpace(opts.Version),
		URL:        fullFileURL,
		TorrentURL: fullTorrentURL,
		InfoHash:   tMeta.InfoHash,
		Magnet:     tMeta.Magnet,
	}

	if existingIdx >= 0 {
		m.Files[existingIdx] = entry
	} else {
		m.Files = append(m.Files, entry)
	}
	m.UpdatedAt = now.Format(time.RFC3339)
	if opts.MarkLatest || m.Latest == nil {
		m.Latest = &LatestPointer{
			File:      filename,
			Version:   strings.TrimSpace(opts.Version),
			Notes:     strings.TrimSpace(opts.Notes),
			UpdatedAt: now.Format(time.RFC3339),
		}
	}

	if err := s.writeSignedManifestLocked(ps, m); err != nil {
		return FileEntry{}, QuotaInfo{}, err
	}

	qi := QuotaInfo{
		Project:      ps.cfg.ID,
		UsedBytes:    newUsed,
		QuotaBytes:   ps.cfg.QuotaBytes,
		FreeBytes:    ps.cfg.QuotaBytes - newUsed,
		MaxFileBytes: ps.cfg.MaxFileBytes,
		FileCount:    len(m.Files),
		MaxFiles:     ps.cfg.MaxFiles,
	}
	return entry, qi, nil
}

func (s *Store) SetLatest(projectID, filename, version, notes string) (*LatestPointer, error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return nil, err
	}
	if err := ValidateFilename(filename); err != nil {
		return nil, err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()

	m, _, _, err := s.readManifestLocked(projectID)
	if err != nil {
		return nil, err
	}
	found := false
	for _, f := range m.Files {
		if f.Name == filename {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrNotFound
	}
	now := time.Now().UTC().Format(time.RFC3339)
	m.Latest = &LatestPointer{
		File:      filename,
		Version:   strings.TrimSpace(version),
		Notes:     strings.TrimSpace(notes),
		UpdatedAt: now,
	}
	m.UpdatedAt = now
	if err := s.writeSignedManifestLocked(ps, m); err != nil {
		return nil, err
	}
	return m.Latest, nil
}

func (s *Store) DeleteFile(projectID, filename string) (QuotaInfo, error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return QuotaInfo{}, err
	}
	if err := ValidateFilename(filename); err != nil {
		return QuotaInfo{}, err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()

	m, _, _, err := s.readManifestLocked(projectID)
	if err != nil {
		return QuotaInfo{}, err
	}
	idx := -1
	for i, f := range m.Files {
		if f.Name == filename {
			idx = i
			break
		}
	}
	if idx == -1 {
		return QuotaInfo{}, ErrNotFound
	}

	// Use os.OpenRoot for kernel-enforced containment on delete.
	if root, err := os.OpenRoot(filepath.Join(s.projectDir(projectID), "files")); err == nil {
		_ = root.Remove(filename)
		_ = root.Close()
	}
	if root, err := os.OpenRoot(filepath.Join(s.projectDir(projectID), "torrents")); err == nil {
		_ = root.Remove(filename + ".torrent")
		_ = root.Close()
	}

	m.Files = append(m.Files[:idx], m.Files[idx+1:]...)
	if m.Latest != nil && m.Latest.File == filename {
		if len(m.Files) > 0 {
			// Pick most recently uploaded remaining file.
			newest := m.Files[0]
			for _, f := range m.Files[1:] {
				if f.UploadedAt > newest.UploadedAt {
					newest = f
				}
			}
			m.Latest = &LatestPointer{
				File:      newest.Name,
				Version:   newest.Version,
				UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			}
		} else {
			m.Latest = nil
		}
	}
	m.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.writeSignedManifestLocked(ps, m); err != nil {
		return QuotaInfo{}, err
	}

	var used int64
	for _, f := range m.Files {
		used += f.Size
	}
	return QuotaInfo{
		Project:      ps.cfg.ID,
		UsedBytes:    used,
		QuotaBytes:   ps.cfg.QuotaBytes,
		FreeBytes:    ps.cfg.QuotaBytes - used,
		MaxFileBytes: ps.cfg.MaxFileBytes,
		FileCount:    len(m.Files),
		MaxFiles:     ps.cfg.MaxFiles,
	}, nil
}

// OpenFileRead opens a published file using os.OpenRoot (immune to symlink/traversal escapes).
func (s *Store) OpenFileRead(projectID, filename string) (*os.File, os.FileInfo, string, error) {
	ps, err := s.getProject(projectID)
	if err != nil {
		return nil, nil, "", err
	}
	if err := ValidateFilename(filename); err != nil {
		return nil, nil, "", ErrNotFound
	}
	ps.mu.RLock()
	m, _, _, mErr := s.readManifestLocked(projectID)
	ps.mu.RUnlock()
	if mErr != nil {
		return nil, nil, "", ErrNotFound
	}
	var sha string
	found := false
	for _, f := range m.Files {
		if f.Name == filename {
			sha = f.SHA256
			found = true
			break
		}
	}
	if !found {
		return nil, nil, "", ErrNotFound
	}

	root, err := os.OpenRoot(filepath.Join(s.projectDir(projectID), "files"))
	if err != nil {
		return nil, nil, "", ErrNotFound
	}
	defer root.Close()

	f, err := root.Open(filename)
	if err != nil {
		return nil, nil, "", ErrNotFound
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, "", ErrNotFound
	}
	return f, fi, sha, nil
}

// OpenTorrentRead opens the auto-generated BEP-19 .torrent file safely via os.OpenRoot.
func (s *Store) OpenTorrentRead(projectID, torrentFilename string) (*os.File, os.FileInfo, error) {
	if _, err := s.getProject(projectID); err != nil {
		return nil, nil, err
	}
	if !strings.HasSuffix(torrentFilename, ".torrent") {
		return nil, nil, ErrNotFound
	}
	base := strings.TrimSuffix(torrentFilename, ".torrent")
	if err := ValidateFilename(base); err != nil {
		return nil, nil, ErrNotFound
	}
	root, err := os.OpenRoot(filepath.Join(s.projectDir(projectID), "torrents"))
	if err != nil {
		return nil, nil, ErrNotFound
	}
	defer root.Close()

	f, err := root.Open(torrentFilename)
	if err != nil {
		return nil, nil, ErrNotFound
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, ErrNotFound
	}
	return f, fi, nil
}

// VerifyManifestOffline checks an Ed25519 signature over manifest bytes and optionally verifies a file's SHA-256.
func VerifyManifestOffline(manifestBytes []byte, sigB64 string, pubKeyB64 string, optionalFilePath string) (*Manifest, error) {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKeyB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("invalid Ed25519 signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), manifestBytes, sig) {
		return nil, errors.New("Ed25519 signature verification FAILED")
	}
	var m Manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, fmt.Errorf("manifest JSON invalid: %w", err)
	}
	if optionalFilePath != "" {
		f, err := os.Open(optionalFilePath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, err
		}
		got := hex.EncodeToString(h.Sum(nil))
		base := filepath.Base(optionalFilePath)
		matched := false
		for _, entry := range m.Files {
			if entry.Name == base {
				if subtle.ConstantTimeCompare([]byte(entry.SHA256), []byte(got)) != 1 {
					return nil, fmt.Errorf("SHA-256 mismatch for %s: expected %s got %s", base, entry.SHA256, got)
				}
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("file %q not listed in signed manifest", base)
		}
	}
	return &m, nil
}

func atomicWriteFile(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	ok = true
	return nil
}
