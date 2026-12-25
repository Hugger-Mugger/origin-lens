package note

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/origin-lens/originlens/internal/db"
	"github.com/origin-lens/originlens/internal/forensics"
)

// MaxNoteLength is the X Community Notes 280-character limit.
const MaxNoteLength = 280

// Input carries the corroborated evidence used to draft a neutral Community Note.
type Input struct {
	Verdict         string
	Claim           string
	Signals         []forensics.Signal
	KnownClip       *db.KnownClip
	HammingDistance int
}

// Synthesize drafts an objective, non-accusatory, citation-backed Community Note <= 280 runes.
func Synthesize(in Input) string {
	if in.KnownClip != nil {
		base := fmt.Sprintf(
			"This clip matches archived footage from %s (%s; pHash distance %d bits).",
			in.KnownClip.OriginalLocation,
			in.KnownClip.OriginalDate,
			in.HammingDistance,
		)
		extra := conciseSignalClause(in.Signals)
		source := strings.TrimSpace(in.KnownClip.SourceURL)

		if source != "" && extra != "" {
			candidate := fmt.Sprintf("%s %s Source: %s", base, extra, source)
			if utf8.RuneCountInString(candidate) <= MaxNoteLength {
				return candidate
			}
		}
		if source != "" {
			return fitWithSuffix(base, " Source: "+source, MaxNoteLength)
		}
		if extra != "" {
			return truncateRunes(base+" "+extra, MaxNoteLength)
		}
		return truncateRunes(base, MaxNoteLength)
	}

	if in.Verdict == "HIGH_CONFIDENCE_MISMATCH" {
		parts := make([]string, 0, 2)
		for _, s := range in.Signals {
			label := shortSignalPhrase(s)
			if label != "" {
				parts = append(parts, label)
			}
			if len(parts) == 2 {
				break
			}
		}
		if len(parts) == 0 {
			return truncateRunes(
				"Automated visual checks identified multiple indicators that differ from the stated location or context.",
				MaxNoteLength,
			)
		}
		text := fmt.Sprintf(
			"Visual indicators in this video differ from the stated context (%d corroborating signals): %s.",
			len(in.Signals),
			strings.Join(parts, "; "),
		)
		return truncateRunes(text, MaxNoteLength)
	}

	return truncateRunes(
		fmt.Sprintf(
			"Automated checks found %d indicator(s); at least 2 independent corroborating signals are required before flagging a context mismatch.",
			len(in.Signals),
		),
		MaxNoteLength,
	)
}

func conciseSignalClause(signals []forensics.Signal) string {
	for _, s := range signals {
		if s.Type == "known_clip_phash_match" {
			continue
		}
		phrase := shortSignalPhrase(s)
		if phrase != "" {
			return "Frame OCR also notes " + phrase + "."
		}
	}
	return ""
}

func shortSignalPhrase(s forensics.Signal) string {
	switch s.Type {
	case "regional_script_mismatch":
		return fmt.Sprintf("non-matching regional script (%s)", s.Key)
	case "regional_marker_mismatch":
		return fmt.Sprintf("regional marker (%s)", s.Key)
	case "watermark_handle":
		return fmt.Sprintf("re-upload handle %s", s.Key)
	case "watermark_platform":
		return fmt.Sprintf("platform overlay (%s)", s.Key)
	case "known_clip_phash_match":
		return fmt.Sprintf("archived pHash match (%s)", s.Key)
	case "metadata_geo_mismatch":
		return fmt.Sprintf("source metadata conflicts with claimed region (%s)", s.Key)
	case "stale_upload_date":
		return fmt.Sprintf("source upload_date %s predates immediacy claim", s.Key)
	case "ocr_geo_conflict":
		return fmt.Sprintf("on-screen OCR location conflicts with claim (%s)", s.Key)
	default:
		if s.Detail != "" {
			return s.Detail
		}
		return s.Key
	}
}

func fitWithSuffix(prefix, suffix string, limit int) string {
	suffixLen := utf8.RuneCountInString(suffix)
	if suffixLen >= limit {
		return truncateRunes(suffix, limit)
	}
	combined := prefix + suffix
	if utf8.RuneCountInString(combined) <= limit {
		return combined
	}
	avail := limit - suffixLen
	return truncateRunes(prefix, avail) + suffix
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	if limit <= 3 {
		return string(runes[:limit])
	}
	return string(runes[:limit-3]) + "..."
}
