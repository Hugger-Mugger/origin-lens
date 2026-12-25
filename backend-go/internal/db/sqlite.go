package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

// KnownClip represents an entry in signatures/known_clips.yaml.
type KnownClip struct {
	ID               string `yaml:"id" json:"id"`
	PHashHex         string `yaml:"phash" json:"phash"`
	PHashUint64      uint64 `yaml:"-" json:"phash_uint64"`
	OriginalDate     string `yaml:"original_date" json:"original_date"`
	OriginalLocation string `yaml:"original_location" json:"original_location"`
	SourceURL        string `yaml:"source_url" json:"source_url"`
	Summary          string `yaml:"summary" json:"summary"`
}

type knownClipsYAML struct {
	SchemaVersion string      `yaml:"schema_version"`
	Clips         []KnownClip `yaml:"clips"`
}

// AnalysisRecord mirrors a row in the analyzed_videos SQLite table.
type AnalysisRecord struct {
	ID          int64  `json:"id"`
	SHA256      string `json:"sha256"`
	PHashHex    string `json:"phash_hex"`
	PHashUint64 uint64 `json:"phash_uint64"`
	Claim       string `json:"claim"`
	Verdict     string `json:"verdict"`
	SignalsJSON string `json:"signals_json"`
	ReceiptPath string `json:"receipt_path"`
	CreatedAt   string `json:"created_at"`
}

// PHashMatch holds the closest perceptual hash match within the Hamming threshold.
type PHashMatch struct {
	Kind       string          `json:"kind"` // "known_clip" or "analyzed_video"
	Distance   int             `json:"distance"`
	KnownClip  *KnownClip      `json:"known_clip,omitempty"`
	CachedScan *AnalysisRecord `json:"cached_scan,omitempty"`
}

// Store manages the SQLite database for OriginLens.
type Store struct {
	sqlDB *sql.DB
}

// HammingDistance64 computes the bitwise Hamming distance between two 64-bit pHashes.
func HammingDistance64(a, b uint64) int {
	return bits.OnesCount64(a ^ b)
}

// ParsePHashHex parses a 16-character hexadecimal perceptual hash into a uint64.
func ParsePHashHex(s string) (uint64, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if cleaned == "" {
		return 0, errors.New("empty phash string")
	}
	v, err := strconv.ParseUint(cleaned, 16, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid 64-bit phash hex %q: %w", s, err)
	}
	return v, nil
}

// Open initializes the SQLite database (pure-Go modernc.org/sqlite) and creates tables.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create db directory: %w", err)
			}
		}
	}

	dsn := dbPath
	if !strings.Contains(dsn, "?") {
		dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	}

	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	store := &Store{sqlDB: conn}
	if err := store.initSchema(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return store, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.sqlDB == nil {
		return nil
	}
	return s.sqlDB.Close()
}

func (s *Store) initSchema() error {
	const schema = `
CREATE TABLE IF NOT EXISTS analyzed_videos (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	sha256 TEXT NOT NULL,
	phash_hex TEXT NOT NULL DEFAULT '',
	phash_uint64 INTEGER NOT NULL,
	claim TEXT NOT NULL,
	verdict TEXT NOT NULL,
	signals_json TEXT NOT NULL,
	receipt_path TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_analyzed_videos_sha256 ON analyzed_videos(sha256);
CREATE INDEX IF NOT EXISTS idx_analyzed_videos_created_at ON analyzed_videos(created_at DESC);

CREATE TABLE IF NOT EXISTS known_clips (
	id TEXT PRIMARY KEY,
	phash_hex TEXT NOT NULL,
	phash_uint64 INTEGER NOT NULL,
	original_date TEXT NOT NULL,
	original_location TEXT NOT NULL,
	source_url TEXT NOT NULL,
	summary TEXT NOT NULL
);
`
	if _, err := s.sqlDB.Exec(schema); err != nil {
		return fmt.Errorf("initialize sqlite schema: %w", err)
	}
	return nil
}

// LoadKnownClipsYAML parses signatures/known_clips.yaml and upserts entries into SQLite.
func (s *Store) LoadKnownClipsYAML(yamlPath string) (int, error) {
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return 0, fmt.Errorf("read known_clips yaml %q: %w", yamlPath, err)
	}

	var parsed knownClipsYAML
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return 0, fmt.Errorf("parse known_clips yaml %q: %w", yamlPath, err)
	}

	tx, err := s.sqlDB.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin known_clips tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	stmt, err := tx.Prepare(`
INSERT INTO known_clips (id, phash_hex, phash_uint64, original_date, original_location, source_url, summary)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	phash_hex = excluded.phash_hex,
	phash_uint64 = excluded.phash_uint64,
	original_date = excluded.original_date,
	original_location = excluded.original_location,
	source_url = excluded.source_url,
	summary = excluded.summary;
`)
	if err != nil {
		return 0, fmt.Errorf("prepare known_clips upsert: %w", err)
	}
	defer stmt.Close()

	count := 0
	for _, clip := range parsed.Clips {
		val, err := ParsePHashHex(clip.PHashHex)
		if err != nil {
			return 0, fmt.Errorf("known clip %q: %w", clip.ID, err)
		}
		normalizedHex := fmt.Sprintf("%016x", val)
		if _, err := stmt.Exec(
			clip.ID,
			normalizedHex,
			int64(val),
			clip.OriginalDate,
			clip.OriginalLocation,
			clip.SourceURL,
			clip.Summary,
		); err != nil {
			return 0, fmt.Errorf("upsert known clip %q: %w", clip.ID, err)
		}
		count++
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit known_clips tx: %w", err)
	}
	return count, nil
}

// FindBySHA256 looks up the most recent cached analysis for an exact SHA-256 hash.
func (s *Store) FindBySHA256(ctx context.Context, sha256Hex string) (*AnalysisRecord, error) {
	row := s.sqlDB.QueryRowContext(ctx, `
SELECT id, sha256, phash_hex, phash_uint64, claim, verdict, signals_json, receipt_path, created_at
FROM analyzed_videos
WHERE sha256 = ?
ORDER BY id DESC
LIMIT 1;
`, strings.ToLower(strings.TrimSpace(sha256Hex)))

	var rec AnalysisRecord
	var signedPHash int64
	err := row.Scan(
		&rec.ID,
		&rec.SHA256,
		&rec.PHashHex,
		&signedPHash,
		&rec.Claim,
		&rec.Verdict,
		&rec.SignalsJSON,
		&rec.ReceiptPath,
		&rec.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query analyzed_videos by sha256: %w", err)
	}
	rec.PHashUint64 = uint64(signedPHash)
	return &rec, nil
}

// FindNearestKnownClip finds the closest known clip within maxDistance bits.
func (s *Store) FindNearestKnownClip(ctx context.Context, target uint64, maxDistance int) (*KnownClip, int, error) {
	rows, err := s.sqlDB.QueryContext(ctx, `
SELECT id, phash_hex, phash_uint64, original_date, original_location, source_url, summary
FROM known_clips;
`)
	if err != nil {
		return nil, 0, fmt.Errorf("query known_clips: %w", err)
	}
	defer rows.Close()

	var best *KnownClip
	bestDist := maxDistance + 1

	for rows.Next() {
		var clip KnownClip
		var signedPHash int64
		if err := rows.Scan(
			&clip.ID,
			&clip.PHashHex,
			&signedPHash,
			&clip.OriginalDate,
			&clip.OriginalLocation,
			&clip.SourceURL,
			&clip.Summary,
		); err != nil {
			return nil, 0, fmt.Errorf("scan known_clip: %w", err)
		}
		clip.PHashUint64 = uint64(signedPHash)
		dist := HammingDistance64(target, clip.PHashUint64)
		if dist <= maxDistance && dist < bestDist {
			copyClip := clip
			best = &copyClip
			bestDist = dist
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate known_clips: %w", err)
	}
	if best == nil {
		return nil, 0, nil
	}
	return best, bestDist, nil
}

// FindNearestPHash checks known_clips first and then analyzed_videos for a match <= maxDistance bits.
func (s *Store) FindNearestPHash(ctx context.Context, target uint64, maxDistance int) (*PHashMatch, error) {
	clip, dist, err := s.FindNearestKnownClip(ctx, target, maxDistance)
	if err != nil {
		return nil, err
	}
	if clip != nil {
		return &PHashMatch{
			Kind:      "known_clip",
			Distance:  dist,
			KnownClip: clip,
		}, nil
	}

	rows, err := s.sqlDB.QueryContext(ctx, `
SELECT id, sha256, phash_hex, phash_uint64, claim, verdict, signals_json, receipt_path, created_at
FROM analyzed_videos
ORDER BY id DESC;
`)
	if err != nil {
		return nil, fmt.Errorf("query analyzed_videos for phash: %w", err)
	}
	defer rows.Close()

	var best *AnalysisRecord
	bestDist := maxDistance + 1

	for rows.Next() {
		var rec AnalysisRecord
		var signedPHash int64
		if err := rows.Scan(
			&rec.ID,
			&rec.SHA256,
			&rec.PHashHex,
			&signedPHash,
			&rec.Claim,
			&rec.Verdict,
			&rec.SignalsJSON,
			&rec.ReceiptPath,
			&rec.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan analyzed_video: %w", err)
		}
		rec.PHashUint64 = uint64(signedPHash)
		d := HammingDistance64(target, rec.PHashUint64)
		if d <= maxDistance && d < bestDist {
			copyRec := rec
			best = &copyRec
			bestDist = d
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate analyzed_videos: %w", err)
	}
	if best == nil {
		return nil, nil
	}

	return &PHashMatch{
		Kind:       "analyzed_video",
		Distance:   bestDist,
		CachedScan: best,
	}, nil
}

// SaveAnalysis inserts a completed analysis record into analyzed_videos.
func (s *Store) SaveAnalysis(ctx context.Context, rec *AnalysisRecord) error {
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.PHashHex == "" {
		rec.PHashHex = fmt.Sprintf("%016x", rec.PHashUint64)
	}

	res, err := s.sqlDB.ExecContext(ctx, `
INSERT INTO analyzed_videos (sha256, phash_hex, phash_uint64, claim, verdict, signals_json, receipt_path, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);
`,
		strings.ToLower(strings.TrimSpace(rec.SHA256)),
		rec.PHashHex,
		int64(rec.PHashUint64),
		rec.Claim,
		rec.Verdict,
		rec.SignalsJSON,
		rec.ReceiptPath,
		rec.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert analyzed_video: %w", err)
	}
	id, err := res.LastInsertId()
	if err == nil {
		rec.ID = id
	}
	return nil
}

// ListLedger returns recent analyzed videos ordered newest first.
func (s *Store) ListLedger(ctx context.Context, limit int) ([]AnalysisRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.sqlDB.QueryContext(ctx, `
SELECT id, sha256, phash_hex, phash_uint64, claim, verdict, signals_json, receipt_path, created_at
FROM analyzed_videos
ORDER BY id DESC
LIMIT ?;
`, limit)
	if err != nil {
		return nil, fmt.Errorf("list analyzed_videos: %w", err)
	}
	defer rows.Close()

	records := make([]AnalysisRecord, 0)
	for rows.Next() {
		var rec AnalysisRecord
		var signedPHash int64
		if err := rows.Scan(
			&rec.ID,
			&rec.SHA256,
			&rec.PHashHex,
			&signedPHash,
			&rec.Claim,
			&rec.Verdict,
			&rec.SignalsJSON,
			&rec.ReceiptPath,
			&rec.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan ledger row: %w", err)
		}
		rec.PHashUint64 = uint64(signedPHash)
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ledger rows: %w", err)
	}
	return records, nil
}
