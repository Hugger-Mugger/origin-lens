# OriginLens

OriginLens is a lightweight, open-source video provenance and context-verification toolkit. It combines a pure-Go backend (`modernc.org/sqlite` cache, 64-bit Hamming perceptual hash matching, neutral Community Note synthesis, X v2 `/2/notes` integration, and an embedded web UI) with a Python forensics worker (`yt-dlp`, `ffmpeg`, `imagehash`, dynamically region-routed `EasyOCR`, and `Pillow` PNG receipt rendering).

![Sample Forensic Receipt](docs/sample-receipt.png)

## Repository Layout

- `rules/criteria.yaml` — Open verification schema (`min_corroborating_signals`, `phash_hamming_threshold`, dynamic EasyOCR language routing, regional script exclusions, and commercial/transit markers).
- `signatures/known_clips.yaml` — Community-maintained registry of archived clips with 64-bit perceptual hashes (`phash`) and provenance citations.
- `worker-python/forensics.py` — Standalone Python forensics CLI that hashes media, extracts keyframes, runs region-routed OCR, evaluates signals, renders a `1080x1350` dark-mode PNG receipt card, and prints deterministic JSON.
- `backend-go/` — Pure-Go CLI and HTTP server (`originlens analyze` and `originlens serve`) backed by SQLite.

## Setup Instructions

### 1. System Prerequisites (`ffmpeg` required)

`ffmpeg` must be available on `PATH` for keyframe extraction.

**macOS (Homebrew):**
```bash
brew install ffmpeg go python
```

**Linux (Debian / Ubuntu):**
```bash
sudo apt-get update
sudo apt install -y ffmpeg python3 python3-venv golang
```

### 2. Python Forensics Worker (`.venv`)

```bash
cd worker-python
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Go Backend (`backend-go`)

```bash
cd backend-go
go mod tidy
go build -o originlens ./cmd/originlens
```

## Usage

### Standalone Python Worker

```bash
cd worker-python
.venv/bin/python forensics.py <source_url_or_path> \
  --claim "<claim text>" \
  --rules ../rules/criteria.yaml \
  --out-dir ./out
```

Outputs deterministic JSON to `stdout` and saves a `1080x1350` dark-mode PNG receipt at `out/receipt_<sha256[:12]>.png`.

### Go CLI (`originlens analyze`)

```bash
cd backend-go
./originlens analyze \
  --source ../sample.mp4 \
  --claim "Claimed event in Mumbai, India" \
  --python ../worker-python/.venv/bin/python
```

### Go HTTP Server & Web UI (`originlens serve`)

Start the zero-terminal dark-mode web UI embedded directly in the Go binary:

```bash
cd backend-go
./originlens serve --addr :8080 --python ../worker-python/.venv/bin/python
```

Open `http://localhost:8080` to paste a video URL or upload a local `.mp4` file, enter the social media claim, and view the verdict banner, detected signals, `source_metadata`, copyable Community Note draft, and rendered PNG receipt card.

Endpoints:
- `GET /` — Embedded single-page web UI (`//go:embed`)
- `POST /api/analyze` — Accepts `multipart/form-data` (`file` or `source`, plus `claim`) or JSON; reuses the CLI analysis and SQLite caching pipeline
- `GET /out/<filename>` — Serves generated PNG receipt cards from `--out-dir`
- `POST /api/v1/analyze` — JSON body: `{"source": "...", "claim": "...", "phash": "(optional)", "post_id": "(optional)"}`
- `GET /api/v1/ledger` — Lists cached/analyzed videos from SQLite (`?limit=50`).

### X v2 Community Notes Client (`TEST_MODE=true` default)

By default, `TEST_MODE=true` and `X_BEARER_TOKEN` is unset, so any request including `post_id` produces a dry-run `/2/notes` payload preview without making external network calls. To enable live submissions (only when explicitly intended), set:

```bash
export TEST_MODE=false
export X_BEARER_TOKEN="<your_token>"
```

## 2-Signal Verification Rules & Neutrality

OriginLens enforces strict safeguards to reduce false positives and maintain neutral reporting:

1. **Two Independent Signals Required (`min_corroborating_signals: 2`):**
   A clip is only labeled `HIGH_CONFIDENCE_MISMATCH` when at least **2** independent signals corroborate a mismatch (e.g., an out-of-region script or commercial/transit marker combined with a `@handle` re-upload watermark or a `known_clips.yaml` pHash match within Hamming distance `<= 8` bits). A single signal produces `INCONCLUSIVE_REVIEW_NEEDED`.
2. **Valid-Region Exclusions:**
   Script rules explicitly define valid geographic regions so authentic clips are not flagged—for example, Bengali script (`U+0980–U+09FF`) is valid for claims mentioning Bangladesh as well as West Bengal, Assam, or Tripura in India.
3. **8GB RAM-Safe Dynamic OCR Routing:**
   `forensics.py` inspects the claim text against `region_routing` in `rules/criteria.yaml` and loads only the relevant language pair (`["en", "bn"]`, `["en", "ur"]`, `["en", "hi"]`, `["en", "ch_sim"]`, or `["en", "es", "ru"]`) into `easyocr.Reader`.
4. **Objective Community Note Synthesis:**
   Drafted notes are capped at `<= 280` characters, avoid accusatory language, and cite Hamming distance, original location/date, and source URLs verbatim.

## PR Contribution Guide

Contributions to `signatures/known_clips.yaml` and `rules/criteria.yaml` are welcome:

### Adding a Known Clip (`signatures/known_clips.yaml`)
1. Compute the 64-bit `phash` from a representative keyframe (`imagehash.phash`).
2. Add an entry with a unique `id`, quoted 16-char hex `phash`, `original_date` (`YYYY-MM-DD`), `original_location`, a primary/archival `source_url`, and an objective `summary`.
3. Verify `go build ./...` and startup loading (`originlens analyze`) succeed without YAML parse errors.

### Adding Regional Markers or Script Rules (`rules/criteria.yaml`)
1. Place commercial or transit markers under the appropriate region (`south_asia`, `east_asia`, `us_eu`).
2. Include `valid_claim_regions` covering every country, state, or city where the brand, transit network, or script legitimately appears.
3. Keep pattern tokens unambiguous to minimize false OCR matches.
