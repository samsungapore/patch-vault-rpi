package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"patch-vault/internal/ratelimit"
	"patch-vault/internal/store"
)

type Config struct {
	ReadRatePerMin  float64
	ReadBurst       int
	WriteRatePerMin float64
	WriteBurst      int
	MaxConcRead     int
	MaxConcWrite   int
	DefaultProject string
	TrustedProxies []*net.IPNet
	Logger         *slog.Logger
}

type Server struct {
	store          *store.Store
	readLim        *ratelimit.Limiter
	writeLim       *ratelimit.Limiter
	readSem        chan struct{}
	writeSem       chan struct{}
	trustedProxies []*net.IPNet
	logger         *slog.Logger
	indexTmpl      *template.Template
	mux            *http.ServeMux
}

func New(st *store.Store, cfg Config) *Server {
	if cfg.ReadRatePerMin <= 0 {
		cfg.ReadRatePerMin = 120
	}
	if cfg.ReadBurst <= 0 {
		cfg.ReadBurst = 30
	}
	if cfg.WriteRatePerMin <= 0 {
		cfg.WriteRatePerMin = 20
	}
	if cfg.WriteBurst <= 0 {
		cfg.WriteBurst = 5
	}
	if cfg.MaxConcRead <= 0 {
		cfg.MaxConcRead = 32
	}
	if cfg.MaxConcWrite <= 0 {
		cfg.MaxConcWrite = 2
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	tmpl := template.Must(template.New("index").Funcs(template.FuncMap{
		"humanBytes": humanBytes,
	}).Parse(indexHTML))

	s := &Server{
		store:     st,
		readLim:   ratelimit.New(cfg.ReadRatePerMin, cfg.ReadBurst, 4096),
		writeLim:  ratelimit.New(cfg.WriteRatePerMin, cfg.WriteBurst, 1024),
		readSem:        make(chan struct{}, cfg.MaxConcRead),
		writeSem:       make(chan struct{}, cfg.MaxConcWrite),
		trustedProxies: cfg.TrustedProxies,
		logger:         cfg.Logger,
		indexTmpl: tmpl,
		mux:       http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	if cfg.DefaultProject != "" && store.ValidateProjectID(cfg.DefaultProject) == nil {
		defaultTarget := "/p/" + cfg.DefaultProject + "/"
		s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, defaultTarget, http.StatusFound)
		})
	}
	s.mux.HandleFunc("GET /v1/p/{project}/pubkey", s.handlePubKey)
	s.mux.HandleFunc("GET /v1/p/{project}/manifest.json", s.handleManifest)
	s.mux.HandleFunc("GET /v1/p/{project}/manifest.json.sig", s.handleManifestSig)
	s.mux.HandleFunc("GET /v1/p/{project}/latest", s.handleLatestGet)
	s.mux.HandleFunc("GET /v1/p/{project}/files/{filename}", s.handleFileGet)
	s.mux.HandleFunc("HEAD /v1/p/{project}/files/{filename}", s.handleFileGet)
	s.mux.HandleFunc("GET /v1/p/{project}/torrents/{torrent}", s.handleTorrentGet)
	s.mux.HandleFunc("GET /p/{project}/", s.handleProjectPage)
	s.mux.HandleFunc("GET /p/{project}", func(w http.ResponseWriter, r *http.Request) {
		proj := r.PathValue("project")
		if err := store.ValidateProjectID(proj); err != nil {
			s.writeError(w, http.StatusNotFound, "not found")
			return
		}
		http.Redirect(w, r, "/p/"+proj+"/", http.StatusMovedPermanently)
	})

	// Authenticated write/admin endpoints scoped to {project}.
	s.mux.HandleFunc("PUT /v1/p/{project}/files/{filename}", s.handleFilePut)
	s.mux.HandleFunc("DELETE /v1/p/{project}/files/{filename}", s.handleFileDelete)
	s.mux.HandleFunc("PUT /v1/p/{project}/latest", s.handleLatestPut)
	s.mux.HandleFunc("GET /v1/p/{project}/quota", s.handleQuotaGet)

	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ip := ratelimit.ClientIP(r, s.trustedProxies...)

		// Apply universal security headers on every response.
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		s.mux.ServeHTTP(sw, r)

		// Structured audit log — NEVER logs Authorization header or tokens.
		s.logger.Info("http_request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"bytes", sw.bytes,
			"ip", ip,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) allowRead(w http.ResponseWriter, r *http.Request) bool {
	if !s.readLim.Allow(ratelimit.ClientIP(r, s.trustedProxies...)) {
		w.Header().Set("Retry-After", "10")
		s.writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return false
	}
	return true
}

func (s *Server) authenticateWrite(w http.ResponseWriter, r *http.Request, projectID string) bool {
	ip := ratelimit.ClientIP(r, s.trustedProxies...)
	if !s.writeLim.Allow(ip) {
		w.Header().Set("Retry-After", "30")
		s.writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return false
	}
	authz := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(authz, prefix) {
		s.writeLim.RecordAuthFailure(ip)
		w.Header().Set("WWW-Authenticate", `Bearer realm="patch-vault"`)
		s.writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	token := strings.TrimSpace(authz[len(prefix):])
	if err := s.store.VerifyToken(projectID, token); err != nil {
		s.writeLim.RecordAuthFailure(ip)
		s.logger.Warn("auth_failed", "project", projectID, "ip", ip, "path", r.URL.Path)
		w.Header().Set("WWW-Authenticate", `Bearer realm="patch-vault"`)
		s.writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	s.writeLim.RecordAuthSuccess(ip)
	return true
}

func (s *Server) acquireSem(w http.ResponseWriter, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "5")
		s.writeError(w, http.StatusServiceUnavailable, "server busy, retry shortly")
		return false
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "patch-vault",
	})
}

func (s *Server) handlePubKey(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	cfg, err := s.store.ProjectConfig(r.PathValue("project"))
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write([]byte(cfg.Ed25519PubKeyB64 + "\n"))
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	_, rawJSON, sigB64, err := s.store.GetManifest(r.PathValue("project"))
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Manifest-Signature", sigB64)
	w.Header().Set("Cache-Control", "public, max-age=30")
	_, _ = w.Write(rawJSON)
}

func (s *Server) handleManifestSig(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	_, _, sigB64, err := s.store.GetManifest(r.PathValue("project"))
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=30")
	_, _ = w.Write([]byte(sigB64 + "\n"))
}

func (s *Server) handleLatestGet(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	project := r.PathValue("project")
	m, _, sigB64, err := s.store.GetManifest(project)
	if err != nil || m.Latest == nil {
		s.writeError(w, http.StatusNotFound, "no latest release")
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") || r.URL.Query().Get("format") == "json" {
		for _, f := range m.Files {
			if f.Name == m.Latest.File {
				w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
				w.Header().Set("X-Manifest-Signature", sigB64)
				s.writeJSON(w, http.StatusOK, map[string]any{
					"latest": m.Latest,
					"file":   f,
				})
				return
			}
		}
		s.writeError(w, http.StatusNotFound, "latest file missing")
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/v1/p/%s/files/%s", project, m.Latest.File), http.StatusFound)
}

func (s *Server) handleFileGet(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	if !s.acquireSem(w, s.readSem) {
		return
	}
	defer func() { <-s.readSem }()

	project := r.PathValue("project")
	filename := r.PathValue("filename")
	f, fi, sha, err := s.store.OpenFileRead(project, filename)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()

	// Strict anti-XSS / anti-phishing download headers + Range support (required for BEP-19 WebSeed).
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("ETag", `"`+sha+`"`)
	w.Header().Set("X-File-SHA256", sha)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")

	http.ServeContent(w, r, filename, fi.ModTime(), f)
}

func (s *Server) handleTorrentGet(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	project := r.PathValue("project")
	torrent := r.PathValue("torrent")
	f, fi, err := s.store.OpenTorrentRead(project, torrent)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/x-bittorrent")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, torrent))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeContent(w, r, torrent, fi.ModTime(), f)
}

func (s *Server) handleFilePut(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.authenticateWrite(w, r, project) {
		return
	}
	if !s.acquireSem(w, s.writeSem) {
		return
	}
	defer func() { <-s.writeSem }()

	filename := r.PathValue("filename")
	q := r.URL.Query()
	markLatest := q.Get("latest") == "1" || strings.EqualFold(q.Get("latest"), "true")

	entry, qi, err := s.store.PutFile(project, filename, r.Body, store.PutOptions{
		ExpectedSHA256: r.Header.Get("X-File-SHA256"),
		Version:        q.Get("version"),
		Notes:          q.Get("notes"),
		MarkLatest:     markLatest,
		ContentLength:  r.ContentLength,
	})
	if err != nil {
		s.mapStoreError(w, err)
		return
	}

	s.logger.Info("file_uploaded",
		"project", project,
		"file", entry.Name,
		"size", entry.Size,
		"sha256", entry.SHA256,
		"info_hash", entry.InfoHash,
	)

	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	s.writeJSON(w, http.StatusCreated, map[string]any{
		"file":  entry,
		"quota": qi,
	})
}

func (s *Server) handleFileDelete(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.authenticateWrite(w, r, project) {
		return
	}
	filename := r.PathValue("filename")
	qi, err := s.store.DeleteFile(project, filename)
	if err != nil {
		s.mapStoreError(w, err)
		return
	}
	s.logger.Info("file_deleted", "project", project, "file", filename)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	s.writeJSON(w, http.StatusOK, map[string]any{
		"deleted": filename,
		"quota":   qi,
	})
}

func (s *Server) handleLatestPut(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.authenticateWrite(w, r, project) {
		return
	}
	var payload struct {
		File    string `json:"file"`
		Version string `json:"version"`
		Notes   string `json:"notes"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	lp, err := s.store.SetLatest(project, payload.File, payload.Version, payload.Notes)
	if err != nil {
		s.mapStoreError(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	s.writeJSON(w, http.StatusOK, map[string]any{"latest": lp})
}

func (s *Server) handleQuotaGet(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.authenticateWrite(w, r, project) {
		return
	}
	qi, err := s.store.GetQuota(project)
	if err != nil {
		s.mapStoreError(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	s.writeJSON(w, http.StatusOK, qi)
}

func (s *Server) handleProjectPage(w http.ResponseWriter, r *http.Request) {
	if !s.allowRead(w, r) {
		return
	}
	project := r.PathValue("project")
	m, _, _, err := s.store.GetManifest(project)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "public, max-age=30")
	_ = s.indexTmpl.Execute(w, m)
}

func (s *Server) mapStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrInvalidName), errors.Is(err, store.ErrEmptyFile), errors.Is(err, store.ErrChecksumMismatch):
		s.writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrForbiddenExt):
		s.writeError(w, http.StatusUnsupportedMediaType, err.Error())
	case errors.Is(err, store.ErrFileTooLarge):
		s.writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, store.ErrQuotaExceeded), errors.Is(err, store.ErrMaxFilesExceeded):
		s.writeError(w, http.StatusInsufficientStorage, err.Error())
	default:
		s.logger.Error("store_error", "err", err)
		s.writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, map[string]string{"error": msg})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if .Title}}{{.Title}}{{else}}{{.Project}}{{end}}</title>
<style>
:root{color-scheme:dark light;--bg:#0b0c10;--fg:#e8eaed;--muted:#9aa0a6;--line:#262a33;--accent:#7aa2f7}
@media(prefers-color-scheme:light){:root{--bg:#fafafa;--fg:#111;--muted:#555;--line:#e2e4e9;--accent:#1a56db}}
body{margin:0;padding:2rem 1.25rem;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif}
main{max-width:860px;margin:0 auto}
h1{font-size:1.35rem;margin:0 0 1rem;font-weight:600}
table{width:100%;border-collapse:collapse;margin-top:1rem}
th,td{text-align:left;padding:.65rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500;font-size:.82rem}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.8rem;word-break:break-all}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.meta{color:var(--muted);font-size:.82rem;margin-top:1.5rem}
.links{display:flex;gap:.75rem;flex-wrap:wrap}
</style>
</head>
<body>
<main>
<h1>{{if .Title}}{{.Title}}{{else}}{{.Project}}{{end}}</h1>
{{if .Latest}}
<p><a href="/v1/p/{{.Project}}/files/{{.Latest.File}}">{{.Latest.File}}</a>{{if .Latest.Version}} ({{.Latest.Version}}){{end}}</p>
{{end}}
<table>
<thead><tr><th>File</th><th>Size</th><th>SHA-256</th><th>Download</th></tr></thead>
<tbody>
{{range .Files}}
<tr>
<td><code>{{.Name}}</code></td>
<td>{{humanBytes .Size}}</td>
<td><code>{{.SHA256}}</code></td>
<td class="links">
<a href="/v1/p/{{$.Project}}/files/{{.Name}}">HTTPS</a>
<a href="/v1/p/{{$.Project}}/torrents/{{.Name}}.torrent">.torrent</a>
</td>
</tr>
{{else}}
<tr><td colspan="4">No files published yet.</td></tr>
{{end}}
</tbody>
</table>
<div class="meta">
<a href="/v1/p/{{.Project}}/manifest.json">manifest.json</a> ·
<a href="/v1/p/{{.Project}}/manifest.json.sig">signature</a> ·
<a href="/v1/p/{{.Project}}/pubkey">Ed25519 key</a>
</div>
</main>
</body>
</html>
`
