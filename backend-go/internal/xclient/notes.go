package xclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultBaseURL is the official X API v2 host.
	DefaultBaseURL = "https://api.x.com"
	// CreateNoteEndpoint is the official X v2 Community Notes creation endpoint.
	CreateNoteEndpoint = "/2/notes"
	// EligiblePostsEndpoint is the official X v2 Community Notes search endpoint.
	EligiblePostsEndpoint = "/2/notes/search/posts_eligible_for_notes"
)

// Config holds X API v2 Community Notes client configuration.
type Config struct {
	BaseURL     string
	BearerToken string
	TestMode    bool
}

// NoteInfo represents the "info" payload of POST /2/notes.
type NoteInfo struct {
	Classification      string   `json:"classification"`
	MisleadingTags      []string `json:"misleading_tags,omitempty"`
	Text                string   `json:"text"`
	TrustworthySources  bool     `json:"trustworthy_sources"`
}

// CreateNoteRequest matches the official X v2 POST /2/notes request body.
type CreateNoteRequest struct {
	PostID   string   `json:"post_id"`
	Info     NoteInfo `json:"info"`
	TestMode bool     `json:"test_mode"`
}

// CreateNoteResponse captures the API response or local dry-run preview.
type CreateNoteResponse struct {
	DryRun   bool              `json:"dry_run"`
	Endpoint string            `json:"endpoint"`
	TestMode bool              `json:"test_mode"`
	NoteID   string            `json:"note_id,omitempty"`
	Payload  CreateNoteRequest `json:"payload"`
	RawBody  string            `json:"raw_body,omitempty"`
}

// Client interacts with X v2 Community Notes endpoints (/2/notes/...).
type Client struct {
	cfg        Config
	httpClient *http.Client
}

// NewFromEnv builds a Client from environment variables, defaulting TEST_MODE=true.
func NewFromEnv() *Client {
	testMode := true
	if raw := strings.TrimSpace(strings.ToLower(os.Getenv("TEST_MODE"))); raw == "false" || raw == "0" {
		testMode = false
	}

	baseURL := strings.TrimSpace(os.Getenv("X_API_BASE_URL"))
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	return New(Config{
		BaseURL:     strings.TrimRight(baseURL, "/"),
		BearerToken: strings.TrimSpace(os.Getenv("X_BEARER_TOKEN")),
		TestMode:    testMode,
	})
}

// New constructs a Client with explicit configuration.
func New(cfg Config) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// TestMode reports whether the client is configured for X Community Notes test mode.
func (c *Client) TestMode() bool {
	return c.cfg.TestMode
}

// SubmitNote prepares or sends a POST /2/notes request.
// When TEST_MODE=true and no X_BEARER_TOKEN is configured, it returns a dry-run preview without network I/O.
func (c *Client) SubmitNote(ctx context.Context, req CreateNoteRequest) (*CreateNoteResponse, error) {
	if strings.TrimSpace(req.PostID) == "" {
		return nil, errors.New("post_id is required for /2/notes submission")
	}
	if strings.TrimSpace(req.Info.Text) == "" {
		return nil, errors.New("note text is required for /2/notes submission")
	}
	if utf8.RuneCountInString(req.Info.Text) > 280 {
		return nil, fmt.Errorf("note text exceeds 280 characters (%d)", utf8.RuneCountInString(req.Info.Text))
	}
	if req.Info.Classification == "" {
		req.Info.Classification = "misinformed_or_potentially_misleading"
	}

	req.TestMode = c.cfg.TestMode
	endpoint := c.cfg.BaseURL + CreateNoteEndpoint

	if c.cfg.TestMode && c.cfg.BearerToken == "" {
		return &CreateNoteResponse{
			DryRun:   true,
			Endpoint: endpoint,
			TestMode: true,
			Payload:  req,
		}, nil
	}
	if c.cfg.BearerToken == "" {
		return nil, errors.New("X_BEARER_TOKEN is required when TEST_MODE=false")
	}

	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal /2/notes request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("build /2/notes request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("call %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read /2/notes response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("X API %s returned HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(respBytes, &parsed)

	return &CreateNoteResponse{
		DryRun:   false,
		Endpoint: endpoint,
		TestMode: req.TestMode,
		NoteID:   parsed.Data.ID,
		Payload:  req,
		RawBody:  string(respBytes),
	}, nil
}
