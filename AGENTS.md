# OriginLens Engineering Boundaries & Execution Contract

## 1. Use Existing Libraries & CLIs Only (Zero Reinvention)
- **Video download:** Call `yt-dlp` via subprocess (`--no-playlist`). Never write custom scrapers.
- **Keyframes:** Call `ffmpeg` via subprocess (`select='gt(scene,0.25)',scale=1280:-1` with `fps=0.5` fallback).
- **OCR:** Use `EasyOCR` (`easyocr.Reader`). Route languages dynamically by claimed region so 8GB RAM is never exceeded (`['en','bn']` / `['en','ur']` / `['en','hi']` for South Asia; `['en','ch_sim']` for East Asia; `['en','es','ru']` for US/EU).
- **Perceptual Hashing:** Use `imagehash.phash` in Python and 64-bit XOR + `math/bits.OnesCount64` in Go.
- **PNG Receipt Card:** Render the `1080x1350` dark-mode evidence card in Python using `Pillow` (`ImageDraw`, `ImageFont`), NOT Go pixel loops.
- **Database:** Use pure-Go `modernc.org/sqlite` (zero CGo).
- **X Integration:** Structure around official X v2 Community Notes endpoints (`/2/notes/...`).

## 2. Verification & Neutrality
- Require `>= 2` independent corroborating signals before outputting `HIGH_CONFIDENCE_MISMATCH`.
- Keep all summaries and Community Note drafts strictly objective, non-accusatory, and citation-backed.

## 3. Strict Scope Lock (No Freelancing)
- **Build ONLY the files explicitly listed in the active prompt.** Do NOT create extra dashboards, Dockerfiles, web UIs, Telegram bots, or unrequested abstractions unless asked.
- **Do NOT refactor or rename existing files/schemas** outside the current task.
- **Do NOT install global system packages** (`brew install`, `pip install` outside `.venv`, `npm install -g`).

## 4. Hard Stop & Verification Gates
- **Plan Before Writing:** Present a brief file-by-file checklist and wait for approval if any requirement is ambiguous.
- **Verify With Evidence:** After generating Go files, run ONLY `go mod tidy` and `go build ./...` inside `backend-go/`. Read the full terminal output before claiming success.
- **HALT Condition (When to Stop):**
  1. **Stop immediately** once all requested files are written and `go build ./...` passes with exit code `0`.
  2. **Stop immediately and ask the user** if `go build` fails twice on the same error, if a dependency conflicts, or if a step requires network downloads of heavy ML models (`EasyOCR`) or external API credentials.
  3. **Never** run live X API calls (`POST /2/notes`) or start long-running background servers (`originlens serve`) unless explicitly instructed in that turn.
