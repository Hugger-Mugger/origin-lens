package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/origin-lens/originlens/internal/db"
	"github.com/origin-lens/originlens/internal/forensics"
	"github.com/origin-lens/originlens/internal/note"
	"github.com/origin-lens/originlens/internal/xclient"
)

//go:embed web/index.html
var webIndexHTML []byte

const (
	defaultThreshold               = 8
	defaultMinCorroboratingSignals = 2
)

type config struct {
	DBPath         string
	SignaturesPath string
	RulesPath      string
	WorkerPath     string
	PythonBin      string
	OutDir         string
	Threshold      int
}

// AnalyzeRequest represents either CLI inputs or POST /api/v1/analyze JSON body.
type AnalyzeRequest struct {
	Source string `json:"source"`
	Claim  string `json:"claim"`
	PHash  string `json:"phash,omitempty"`
	PostID string `json:"post_id,omitempty"`
}

// AnalyzeResponse is returned by both `originlens analyze` and `POST /api/v1/analyze`.
type AnalyzeResponse struct {
	CacheHit           bool                        `json:"cache_hit"`
	CacheSource        string                      `json:"cache_source,omitempty"`
	SHA256             string                      `json:"sha256,omitempty"`
	PHash              string                      `json:"phash"`
	PHashUint64        uint64                      `json:"phash_uint64"`
	Claim              string                      `json:"claim"`
	Verdict            string                      `json:"verdict"`
	Signals            []forensics.Signal          `json:"signals"`
	KnownClipMatch     *db.KnownClip               `json:"known_clip_match,omitempty"`
	HammingDistance    *int                        `json:"hamming_distance,omitempty"`
	ReceiptPath        string                      `json:"receipt_path,omitempty"`
	ReceiptURL         string                      `json:"receipt_url,omitempty"`
	SourceMetadata     *forensics.SourceMetadata   `json:"source_metadata,omitempty"`
	CommunityNoteDraft string                      `json:"community_note_draft"`
	XNoteSubmission    *xclient.CreateNoteResponse `json:"x_note_submission,omitempty"`
}

// Service coordinates SQLite lookups, Python forensics, note synthesis, and X v2 client.
type Service struct {
	store     *db.Store
	runner    *forensics.Runner
	xClient   *xclient.Client
	threshold int
	minSig    int
}

func defaultConfig() config {
	return config{
		DBPath:         "./data/originlens.db",
		SignaturesPath: "../signatures/known_clips.yaml",
		RulesPath:      "../rules/criteria.yaml",
		WorkerPath:     "../worker-python/forensics.py",
		PythonBin:      "python3",
		OutDir:         "./out",
		Threshold:      defaultThreshold,
	}
}

func newService(cfg config) (*Service, int, error) {
	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return nil, 0, err
	}

	loaded, err := store.LoadKnownClipsYAML(cfg.SignaturesPath)
	if err != nil {
		_ = store.Close()
		return nil, 0, err
	}

	runner := &forensics.Runner{
		PythonBin:  cfg.PythonBin,
		ScriptPath: cfg.WorkerPath,
		RulesPath:  cfg.RulesPath,
		OutDir:     cfg.OutDir,
	}

	return &Service{
		store:     store,
		runner:    runner,
		xClient:   xclient.NewFromEnv(),
		threshold: cfg.Threshold,
		minSig:    defaultMinCorroboratingSignals,
	}, loaded, nil
}

func (s *Service) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

// Analyze checks SQLite (SHA-256 and <= 8-bit Hamming pHash) before invoking Python forensics.
func (s *Service) Analyze(ctx context.Context, req AnalyzeRequest) (*AnalyzeResponse, error) {
	if strings.TrimSpace(req.Source) == "" && strings.TrimSpace(req.PHash) == "" {
		return nil, errors.New("either source or phash is required")
	}

	// 1a. Pre-Python perceptual hash lookup if caller supplied a 64-bit pHash.
	if strings.TrimSpace(req.PHash) != "" {
		target, err := db.ParsePHashHex(req.PHash)
		if err != nil {
			return nil, err
		}
		match, err := s.store.FindNearestPHash(ctx, target, s.threshold)
		if err != nil {
			return nil, err
		}
		if match != nil {
			return s.buildCachedPHashResponse(ctx, req, target, match)
		}
	}

	// 1b. Pre-Python SHA-256 lookup if source is an existing local file.
	if req.Source != "" && !isHTTPURL(req.Source) {
		if info, statErr := os.Stat(req.Source); statErr == nil && !info.IsDir() {
			sha, err := forensics.ComputeFileSHA256(req.Source)
			if err != nil {
				return nil, fmt.Errorf("hash local source: %w", err)
			}
			cached, err := s.store.FindBySHA256(ctx, sha)
			if err != nil {
				return nil, err
			}
			if cached != nil {
				return s.buildCachedRecordResponse(ctx, req, cached)
			}
		}
	}

	if strings.TrimSpace(req.Source) == "" {
		return nil, errors.New("phash did not match local cache and no source URL/path was provided")
	}

	// 2. Execute Python forensics worker.
	res, err := s.runner.Run(ctx, req.Source, req.Claim)
	if err != nil {
		return nil, err
	}

	signals := append([]forensics.Signal(nil), res.Signals...)

	// 3. Check all extracted keyframe pHashes against known_clips (<= threshold bits).
	matchedClip, matchedDist, err := s.matchFramesAgainstKnownClips(ctx, res)
	if err != nil {
		return nil, err
	}
	if matchedClip != nil {
		signals = append(signals, forensics.Signal{
			Type: "known_clip_phash_match",
			Key:  matchedClip.ID,
			Detail: fmt.Sprintf(
				"Matched known archive clip %q (%s, %s) within Hamming distance %d bits; source: %s",
				matchedClip.ID,
				matchedClip.OriginalLocation,
				matchedClip.OriginalDate,
				matchedDist,
				matchedClip.SourceURL,
			),
		})
	}

	verdict := recomputeVerdict(signals, s.minSig)
	draft := note.Synthesize(note.Input{
		Verdict:         verdict,
		Claim:           req.Claim,
		Signals:         signals,
		KnownClip:       matchedClip,
		HammingDistance: matchedDist,
	})

	var distPtr *int
	if matchedClip != nil {
		d := matchedDist
		distPtr = &d
	}

	sigBytes, err := json.Marshal(signals)
	if err != nil {
		return nil, fmt.Errorf("marshal signals: %w", err)
	}

	if err := s.store.SaveAnalysis(ctx, &db.AnalysisRecord{
		SHA256:      res.SHA256,
		PHashHex:    res.PHash,
		PHashUint64: res.PHashUint64,
		Claim:       req.Claim,
		Verdict:     verdict,
		SignalsJSON: string(sigBytes),
		ReceiptPath: res.ReceiptPath,
	}); err != nil {
		return nil, err
	}

	resp := &AnalyzeResponse{
		CacheHit:           false,
		SHA256:             res.SHA256,
		PHash:              res.PHash,
		PHashUint64:        res.PHashUint64,
		Claim:              req.Claim,
		Verdict:            verdict,
		Signals:            signals,
		KnownClipMatch:     matchedClip,
		HammingDistance:    distPtr,
		ReceiptPath:        res.ReceiptPath,
		SourceMetadata:     res.SourceMetadata,
		CommunityNoteDraft: draft,
	}

	if err := s.maybeAttachXNote(ctx, req, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Service) buildCachedPHashResponse(ctx context.Context, req AnalyzeRequest, target uint64, match *db.PHashMatch) (*AnalyzeResponse, error) {
	d := match.Distance
	if match.Kind == "known_clip" && match.KnownClip != nil {
		sig := forensics.Signal{
			Type: "known_clip_phash_match",
			Key:  match.KnownClip.ID,
			Detail: fmt.Sprintf(
				"Matched known archive clip %q (%s, %s) within Hamming distance %d bits; source: %s",
				match.KnownClip.ID,
				match.KnownClip.OriginalLocation,
				match.KnownClip.OriginalDate,
				match.Distance,
				match.KnownClip.SourceURL,
			),
		}
		signals := []forensics.Signal{sig}
		verdict := recomputeVerdict(signals, s.minSig)
		draft := note.Synthesize(note.Input{
			Verdict:         verdict,
			Claim:           req.Claim,
			Signals:         signals,
			KnownClip:       match.KnownClip,
			HammingDistance: match.Distance,
		})
		resp := &AnalyzeResponse{
			CacheHit:           true,
			CacheSource:        "known_clips",
			PHash:              fmt.Sprintf("%016x", target),
			PHashUint64:        target,
			Claim:              req.Claim,
			Verdict:            verdict,
			Signals:            signals,
			KnownClipMatch:     match.KnownClip,
			HammingDistance:    &d,
			CommunityNoteDraft: draft,
		}
		if err := s.maybeAttachXNote(ctx, req, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}

	if match.CachedScan != nil {
		resp, err := s.buildCachedRecordResponse(ctx, req, match.CachedScan)
		if err != nil {
			return nil, err
		}
		resp.CacheSource = "analyzed_videos_phash"
		resp.HammingDistance = &d
		return resp, nil
	}
	return nil, errors.New("unexpected empty phash match")
}

func (s *Service) buildCachedRecordResponse(ctx context.Context, req AnalyzeRequest, rec *db.AnalysisRecord) (*AnalyzeResponse, error) {
	var signals []forensics.Signal
	if rec.SignalsJSON != "" {
		if err := json.Unmarshal([]byte(rec.SignalsJSON), &signals); err != nil {
			signals = []forensics.Signal{}
		}
	}

	clip, dist, err := s.store.FindNearestKnownClip(ctx, rec.PHashUint64, s.threshold)
	if err != nil {
		return nil, err
	}
	var distPtr *int
	if clip != nil {
		d := dist
		distPtr = &d
	}

	claim := req.Claim
	if claim == "" {
		claim = rec.Claim
	}
	verdict := recomputeVerdict(signals, s.minSig)
	draft := note.Synthesize(note.Input{
		Verdict:         verdict,
		Claim:           claim,
		Signals:         signals,
		KnownClip:       clip,
		HammingDistance: dist,
	})

	resp := &AnalyzeResponse{
		CacheHit:           true,
		CacheSource:        "analyzed_videos_sha256",
		SHA256:             rec.SHA256,
		PHash:              rec.PHashHex,
		PHashUint64:        rec.PHashUint64,
		Claim:              claim,
		Verdict:            verdict,
		Signals:            signals,
		KnownClipMatch:     clip,
		HammingDistance:    distPtr,
		ReceiptPath:        rec.ReceiptPath,
		CommunityNoteDraft: draft,
	}
	if err := s.maybeAttachXNote(ctx, req, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Service) matchFramesAgainstKnownClips(ctx context.Context, res *forensics.Result) (*db.KnownClip, int, error) {
	candidates := make([]uint64, 0, len(res.Frames)+1)
	if res.PHashUint64 != 0 || res.PHash != "" {
		candidates = append(candidates, res.PHashUint64)
	}
	for _, f := range res.Frames {
		candidates = append(candidates, f.PHashUint64)
	}

	var bestClip *db.KnownClip
	bestDist := s.threshold + 1
	for _, h := range candidates {
		clip, dist, err := s.store.FindNearestKnownClip(ctx, h, s.threshold)
		if err != nil {
			return nil, 0, err
		}
		if clip != nil && dist < bestDist {
			bestClip = clip
			bestDist = dist
		}
	}
	if bestClip == nil {
		return nil, 0, nil
	}
	return bestClip, bestDist, nil
}

func (s *Service) maybeAttachXNote(ctx context.Context, req AnalyzeRequest, resp *AnalyzeResponse) error {
	if strings.TrimSpace(req.PostID) == "" {
		return nil
	}
	// Never submit an automated note unless TEST_MODE=true or HIGH_CONFIDENCE_MISMATCH is confirmed.
	if !s.xClient.TestMode() && resp.Verdict != "HIGH_CONFIDENCE_MISMATCH" {
		return nil
	}
	sub, err := s.xClient.SubmitNote(ctx, xclient.CreateNoteRequest{
		PostID: req.PostID,
		Info: xclient.NoteInfo{
			Classification:     "misinformed_or_potentially_misleading",
			MisleadingTags:     []string{"outdated_or_manipulated_media"},
			Text:               resp.CommunityNoteDraft,
			TrustworthySources: resp.KnownClipMatch != nil,
		},
	})
	if err != nil {
		return err
	}
	resp.XNoteSubmission = sub
	return nil
}

func recomputeVerdict(signals []forensics.Signal, minCorroborating int) string {
	mismatchCount := 0
	for _, s := range signals {
		switch s.Type {
		case "regional_script_mismatch",
			"regional_marker_mismatch",
			"known_clip_phash_match",
			"metadata_geo_mismatch",
			"stale_upload_date",
			"ocr_geo_conflict":
			mismatchCount++
		}
	}
	if len(signals) >= minCorroborating && mismatchCount >= 1 {
		return "HIGH_CONFIDENCE_MISMATCH"
	}
	if len(signals) >= 1 {
		return "INCONCLUSIVE_REVIEW_NEEDED"
	}
	return "NO_MISMATCH_DETECTED"
}

func isHTTPURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func registerCommonFlags(fs *flag.FlagSet, cfg *config) {
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "Path to SQLite database file")
	fs.StringVar(&cfg.SignaturesPath, "signatures", cfg.SignaturesPath, "Path to signatures/known_clips.yaml")
	fs.StringVar(&cfg.RulesPath, "rules", cfg.RulesPath, "Path to rules/criteria.yaml")
	fs.StringVar(&cfg.WorkerPath, "worker", cfg.WorkerPath, "Path to worker-python/forensics.py")
	fs.StringVar(&cfg.PythonBin, "python", cfg.PythonBin, "Python interpreter binary (e.g. ../worker-python/.venv/bin/python)")
	fs.StringVar(&cfg.OutDir, "out-dir", cfg.OutDir, "Directory for generated PNG evidence receipts")
	fs.IntVar(&cfg.Threshold, "threshold", cfg.Threshold, "Maximum 64-bit pHash Hamming distance")
}

func runAnalyzeCmd(args []string) error {
	cfg := defaultConfig()
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	registerCommonFlags(fs, &cfg)

	var req AnalyzeRequest
	fs.StringVar(&req.Source, "source", "", "Local video file path or HTTP(S) URL")
	fs.StringVar(&req.Claim, "claim", "", "Claim text associated with the video")
	fs.StringVar(&req.PHash, "phash", "", "Optional 64-bit hex pHash for pre-worker cache/registry lookup")
	fs.StringVar(&req.PostID, "post-id", "", "Optional X post ID for /2/notes draft payload (TEST_MODE=true default)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	svc, _, err := newService(cfg)
	if err != nil {
		return err
	}
	defer svc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	resp, err := svc.Analyze(ctx, req)
	if err != nil {
		return err
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(resp)
}

func runServeCmd(args []string) error {
	cfg := defaultConfig()
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	registerCommonFlags(fs, &cfg)

	addr := ":8080"
	fs.StringVar(&addr, "addr", addr, "HTTP listen address")

	if err := fs.Parse(args); err != nil {
		return err
	}

	absOut, err := filepath.Abs(cfg.OutDir)
	if err == nil {
		cfg.OutDir = absOut
	}
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return fmt.Errorf("create out-dir %q: %w", cfg.OutDir, err)
	}

	svc, loadedClips, err := newService(cfg)
	if err != nil {
		return err
	}
	defer svc.Close()

	attachReceiptURL := func(resp *AnalyzeResponse) {
		if resp != nil && resp.ReceiptPath != "" {
			resp.ReceiptURL = "/out/" + filepath.Base(resp.ReceiptPath)
		}
	}

	handleAnalyzeJSON := func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var req AnalyzeRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
			return
		}
		resp, err := svc.Analyze(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		attachReceiptURL(resp)
		writeJSON(w, http.StatusOK, resp)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(webIndexHTML)
	})

	mux.HandleFunc("GET /out/{filename}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("filename")
		if name == "" ||
			strings.ContainsAny(name, `/\`) ||
			strings.Contains(name, "..") ||
			filepath.Base(name) != name ||
			!strings.HasSuffix(strings.ToLower(name), ".png") {
			http.NotFound(w, r)
			return
		}
		fullPath := filepath.Join(cfg.OutDir, name)
		cleanOut := filepath.Clean(cfg.OutDir)
		cleanTarget := filepath.Clean(fullPath)
		if !strings.HasPrefix(cleanTarget, cleanOut+string(os.PathSeparator)) {
			http.NotFound(w, r)
			return
		}
		info, err := os.Stat(cleanTarget)
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		http.ServeFile(w, r, cleanTarget)
	})

	mux.HandleFunc("POST /api/analyze", func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if !strings.HasPrefix(ct, "multipart/form-data") {
			handleAnalyzeJSON(w, r)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid multipart form: %v", err))
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		req := AnalyzeRequest{
			Source: strings.TrimSpace(r.FormValue("source")),
			Claim:  strings.TrimSpace(r.FormValue("claim")),
			PHash:  strings.TrimSpace(r.FormValue("phash")),
			PostID: strings.TrimSpace(r.FormValue("post_id")),
		}

		file, header, err := r.FormFile("file")
		if err == nil {
			defer file.Close()
			ext := strings.ToLower(filepath.Ext(header.Filename))
			if ext == "" || len(ext) > 10 || strings.ContainsAny(ext, `/\`) {
				ext = ".mp4"
			}
			tmpFile, createErr := os.CreateTemp("", "originlens-upload-*"+ext)
			if createErr != nil {
				writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("create temp upload: %v", createErr))
				return
			}
			tmpPath := tmpFile.Name()
			defer os.Remove(tmpPath)

			if _, copyErr := io.Copy(tmpFile, file); copyErr != nil {
				_ = tmpFile.Close()
				writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save upload: %v", copyErr))
				return
			}
			if closeErr := tmpFile.Close(); closeErr != nil {
				writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("close upload: %v", closeErr))
				return
			}
			req.Source = tmpPath
		} else if !errors.Is(err, http.ErrMissingFile) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read uploaded file: %v", err))
			return
		}

		resp, err := svc.Analyze(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		attachReceiptURL(resp)
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("POST /api/v1/analyze", handleAnalyzeJSON)

	mux.HandleFunc("GET /api/v1/ledger", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
			if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 {
				limit = parsed
			}
		}
		rows, err := svc.store.ListLedger(r.Context(), limit)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   len(rows),
			"records": rows,
		})
	})

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("OriginLens HTTP server listening on %s (loaded %d known clips, TEST_MODE=%v)", addr, loadedClips, svc.xClient.TestMode())
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `OriginLens CLI

Usage:
  originlens analyze --source <path_or_url> --claim "<text>" [flags]
  originlens serve [--addr :8080] [flags]
`)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "analyze":
		err = runAnalyzeCmd(os.Args[2:])
	case "serve":
		err = runServeCmd(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		log.Fatalf("originlens error: %v", err)
	}
}
