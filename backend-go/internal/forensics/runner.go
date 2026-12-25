package forensics

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Signal represents an individual forensic indicator emitted by forensics.py or Go registry matching.
type Signal struct {
	Type   string `json:"type"`
	Key    string `json:"key"`
	Detail string `json:"detail"`
	Frames []int  `json:"frames,omitempty"`
}

// FrameHash represents one extracted keyframe's 64-bit perceptual hash.
type FrameHash struct {
	Index       int    `json:"index"`
	PHash       string `json:"phash"`
	PHashUint64 uint64 `json:"phash_uint64"`
}

// SourceMetadata captures optional yt-dlp .info.json metadata parsed by forensics.py.
type SourceMetadata struct {
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Location    string   `json:"location,omitempty"`
	UploadDate  string   `json:"upload_date,omitempty"`
	Uploader    string   `json:"uploader,omitempty"`
}

// IsEmpty reports whether all metadata fields are unset.
func (m *SourceMetadata) IsEmpty() bool {
	if m == nil {
		return true
	}
	return strings.TrimSpace(m.Title) == "" &&
		strings.TrimSpace(m.Description) == "" &&
		len(m.Tags) == 0 &&
		strings.TrimSpace(m.Location) == "" &&
		strings.TrimSpace(m.UploadDate) == "" &&
		strings.TrimSpace(m.Uploader) == ""
}

// Result mirrors the JSON schema printed to stdout by worker-python/forensics.py.
type Result struct {
	Source         string          `json:"source"`
	Claim          string          `json:"claim"`
	SHA256         string          `json:"sha256"`
	PHash          string          `json:"phash"`
	PHashUint64    uint64          `json:"phash_uint64"`
	FrameCount     int             `json:"frame_count"`
	Frames         []FrameHash     `json:"frames"`
	OCRLanguages   []string        `json:"ocr_languages"`
	Signals        []Signal        `json:"signals"`
	Watermarks     []string        `json:"watermarks"`
	ReceiptPath    string          `json:"receipt_path"`
	Verdict        string          `json:"verdict"`
	SourceMetadata *SourceMetadata `json:"source_metadata,omitempty"`
}

// Runner invokes the Python forensics worker as a subprocess.
type Runner struct {
	PythonBin  string
	ScriptPath string
	RulesPath  string
	OutDir     string
}

// ComputeFileSHA256 returns the lowercase hex SHA-256 digest of a local file.
func ComputeFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Run executes forensics.py and parses its deterministic JSON stdout.
func (r *Runner) Run(ctx context.Context, source, claim string) (*Result, error) {
	pythonBin := r.PythonBin
	if pythonBin == "" {
		pythonBin = "python3"
	}

	args := []string{
		r.ScriptPath,
		source,
		"--claim", claim,
		"--rules", r.RulesPath,
		"--out-dir", r.OutDir,
	}

	cmd := exec.CommandContext(ctx, pythonBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("python forensics worker failed (%w): %s", err, strings.TrimSpace(stderr.String()))
	}

	var res Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		return nil, fmt.Errorf("parse forensics.py JSON output: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}

	if res.PHashUint64 == 0 && res.PHash != "" {
		if parsed, err := strconv.ParseUint(strings.TrimSpace(res.PHash), 16, 64); err == nil {
			res.PHashUint64 = parsed
		}
	}
	if res.SourceMetadata != nil && res.SourceMetadata.IsEmpty() {
		res.SourceMetadata = nil
	}

	return &res, nil
}
