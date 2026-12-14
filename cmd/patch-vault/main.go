package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"patch-vault/internal/ratelimit"
	"patch-vault/internal/server"
	"patch-vault/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "init-project":
		err = cmdInitProject(os.Args[2:])
	case "rotate-token":
		err = cmdRotateToken(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `patch-vault — hardened patch distribution & BEP-19 WebSeed server

Commands:
  serve         Run HTTP server (default: 127.0.0.1:3045)
  init-project  Create an isolated project namespace, Ed25519 key, and Bearer token
  rotate-token  Rotate a project's upload Bearer token (prints new token once)
  verify        Verify a downloaded manifest.json + .sig + optional patch file offline`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:3045", "Listen address (loopback recommended)")
	dataDir := fs.String("data", "./data", "Data directory on APFS storage")
	readRPM := fs.Float64("read-rpm", 120, "Read requests per minute per IP")
	writeRPM := fs.Float64("write-rpm", 20, "Write requests per minute per IP")
	maxConcRead := fs.Int("max-conc-read", 32, "Max concurrent file downloads")
	maxConcWrite := fs.Int("max-conc-write", 2, "Max concurrent uploads")
	defaultProject := fs.String("default-project", "", "Optional project slug for GET / redirect")
	trustedProxyCIDRs := fs.String("trusted-proxy-cidrs", "", "Optional comma-separated proxy CIDRs allowed to forward client IPs (loopback is always trusted)")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "Explicitly permit binding outside loopback")
	_ = fs.Parse(args)

	trustedProxies, err := ratelimit.ParseCIDRs(*trustedProxyCIDRs)
	if err != nil {
		return fmt.Errorf("invalid --trusted-proxy-cidrs: %w", err)
	}

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("invalid --listen %q: %w", *listen, err)
	}
	ip := net.ParseIP(host)
	isLoopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !isLoopback && !*allowNonLoopback {
		return fmt.Errorf("refusing to bind non-loopback address %q without --allow-non-loopback", *listen)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}

	srv := server.New(st, server.Config{
		ReadRatePerMin:  *readRPM,
		ReadBurst:       30,
		WriteRatePerMin: *writeRPM,
		WriteBurst:      5,
		MaxConcRead:     *maxConcRead,
		MaxConcWrite:   *maxConcWrite,
		DefaultProject: *defaultProject,
		TrustedProxies: trustedProxies,
		Logger:         logger,
	})

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("patch_vault_started", "listen", ln.Addr().String(), "data_dir", *dataDir)
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	logger.Info("patch_vault_stopped")
	return nil
}

func cmdInitProject(args []string) error {
	fs := flag.NewFlagSet("init-project", flag.ExitOnError)
	dataDir := fs.String("data", "./data", "Data directory")
	id := fs.String("id", "", "Project slug (e.g. hundredline-fr)")
	title := fs.String("title", "", "Display title")
	baseURL := fs.String("base-url", "", "Public HTTPS origin (e.g. https://patch.example.com)")
	quotaMB := fs.Int64("quota-mb", 5120, "Total storage quota in MiB")
	maxFileMB := fs.Int64("max-file-mb", 512, "Max single file size in MiB")
	maxFiles := fs.Int("max-files", 64, "Max files allowed in project")
	extraSeeds := fs.String("extra-webseeds", "", "Comma-separated extra BEP-19 WebSeed base URLs")
	_ = fs.Parse(args)

	if *id == "" {
		return errors.New("--id is required")
	}
	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	var seeds []string
	for _, s := range strings.Split(*extraSeeds, ",") {
		if s = strings.TrimSpace(s); s != "" {
			seeds = append(seeds, s)
		}
	}
	cfg, tok, err := st.InitProject(store.InitProjectParams{
		ID:            *id,
		Title:         *title,
		PublicBaseURL: *baseURL,
		QuotaBytes:    *quotaMB * 1024 * 1024,
		MaxFileBytes:  *maxFileMB * 1024 * 1024,
		MaxFiles:      *maxFiles,
		ExtraWebSeeds: seeds,
	})
	if err != nil {
		return err
	}
	out := map[string]any{
		"project":           cfg.ID,
		"title":             cfg.Title,
		"public_base_url":   cfg.PublicBaseURL,
		"quota_bytes":       cfg.QuotaBytes,
		"max_file_bytes":    cfg.MaxFileBytes,
		"ed25519_pubkey":    cfg.Ed25519PubKeyB64,
		"upload_token_once": tok,
		"note":              "Save upload_token_once now; only its SHA-256 hash is stored on disk.",
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func cmdRotateToken(args []string) error {
	fs := flag.NewFlagSet("rotate-token", flag.ExitOnError)
	dataDir := fs.String("data", "./data", "Data directory")
	id := fs.String("id", "", "Project slug")
	_ = fs.Parse(args)
	if *id == "" {
		return errors.New("--id is required")
	}
	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	tok, err := st.RotateToken(*id)
	if err != nil {
		return err
	}
	fmt.Printf("project=%s\nnew_upload_token_once=%s\n", *id, tok)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	manifestPath := fs.String("manifest", "", "Path to manifest.json")
	sigPath := fs.String("sig", "", "Path to manifest.json.sig (base64)")
	pubkeyPath := fs.String("pubkey", "", "Path to pubkey file (base64)")
	pubkeyB64 := fs.String("pubkey-b64", "", "Inline base64 Ed25519 public key")
	filePath := fs.String("file", "", "Optional patch file to verify SHA-256 against signed manifest")
	_ = fs.Parse(args)

	if *manifestPath == "" || *sigPath == "" {
		return errors.New("--manifest and --sig are required")
	}
	mBytes, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	sigBytes, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	pub := *pubkeyB64
	if pub == "" {
		if *pubkeyPath == "" {
			return errors.New("--pubkey or --pubkey-b64 is required")
		}
		pb, err := os.ReadFile(*pubkeyPath)
		if err != nil {
			return err
		}
		pub = string(pb)
	}
	m, err := store.VerifyManifestOffline(mBytes, string(sigBytes), pub, *filePath)
	if err != nil {
		return err
	}
	fmt.Printf("OK: Ed25519 signature valid for project=%s (files=%d)\n", m.Project, len(m.Files))
	if *filePath != "" {
		fmt.Printf("OK: SHA-256 verified for %s\n", *filePath)
	}
	return nil
}
