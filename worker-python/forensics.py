#!/usr/bin/env python3
"""OriginLens Python forensics worker.

Downloads or reads a video file, extracts up to 8 keyframes via ffmpeg, computes
64-bit perceptual hashes (imagehash.phash), runs dynamic region-routed EasyOCR,
evaluates regional script/marker/watermark signals against criteria.yaml, renders
a 1080x1350 dark-mode PNG receipt card with Pillow, and prints deterministic JSON
to stdout.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Any

import easyocr
import imagehash
import yaml
from PIL import Image, ImageDraw, ImageFont, ImageOps


CARD_WIDTH = 1080
CARD_HEIGHT = 1350


def log_err(msg: str) -> None:
    """Write diagnostic messages strictly to stderr so stdout remains valid JSON."""
    sys.stderr.write(f"[originlens-worker] {msg}\n")


def load_criteria(rules_path: Path) -> dict[str, Any]:
    with rules_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid YAML structure in rules file: {rules_path}")
    return data


def is_url(source: str) -> bool:
    lower = source.strip().lower()
    return lower.startswith("http://") or lower.startswith("https://")


NON_VIDEO_SUFFIXES = (
    ".part",
    ".ytdl",
    ".info.json",
    ".json",
    ".description",
    ".jpg",
    ".jpeg",
    ".png",
    ".webp",
)


def parse_info_json(info_path: Path | None) -> dict[str, Any]:
    """Parse yt-dlp .info.json into normalized provenance metadata fields."""
    if info_path is None or not info_path.is_file():
        return {}
    try:
        raw = json.loads(info_path.read_text(encoding="utf-8"))
    except Exception as exc:
        log_err(f"Failed to parse yt-dlp info.json ({info_path}): {exc}")
        return {}
    if not isinstance(raw, dict):
        return {}

    raw_tags = raw.get("tags") or []
    tags = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []

    upload_date = str(raw.get("upload_date") or raw.get("release_date") or "").strip()
    if not upload_date and raw.get("timestamp") is not None:
        try:
            ts = int(raw["timestamp"])
            upload_date = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y%m%d")
        except (TypeError, ValueError, OSError):
            upload_date = ""

    return {
        "title": str(raw.get("title") or "").strip(),
        "description": str(raw.get("description") or "").strip(),
        "tags": tags,
        "location": str(raw.get("location") or "").strip(),
        "upload_date": upload_date,
        "uploader": str(raw.get("uploader") or raw.get("channel") or "").strip(),
    }


def download_video(url: str, work_dir: Path) -> tuple[Path, dict[str, Any]]:
    """Download video and .info.json via yt-dlp subprocess with --no-playlist."""
    output_tpl = str(work_dir / "video.%(ext)s")
    cmd = [
        "yt-dlp",
        "--no-playlist",
        "--write-info-json",
        "-f",
        "bv*[ext=mp4]+ba[ext=m4a]/b[ext=mp4]/b",
        "--merge-output-format",
        "mp4",
        "-o",
        output_tpl,
        url,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"yt-dlp failed (exit {proc.returncode}): {proc.stderr.strip()}")

    candidates = sorted(
        p
        for p in work_dir.glob("video.*")
        if p.is_file() and not any(p.name.lower().endswith(sfx) for sfx in NON_VIDEO_SUFFIXES)
    )
    if not candidates:
        raise RuntimeError("yt-dlp completed but no downloaded video file was found")

    info_path = work_dir / "video.info.json"
    if not info_path.is_file():
        info_candidates = sorted(work_dir.glob("*.info.json"))
        info_path = info_candidates[0] if info_candidates else None

    return candidates[0], parse_info_json(info_path)


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_keyframes(video_path: Path, frames_dir: Path, max_frames: int) -> list[Path]:
    """Extract keyframes via ffmpeg scene detection with fps=0.5 fallback."""
    if shutil.which("ffmpeg") is None:
        sys.stderr.write(
            "ffmpeg not found on PATH. Install it with: brew install ffmpeg (macOS) or sudo apt install ffmpeg (Linux)\n"
        )
        sys.exit(1)

    frames_dir.mkdir(parents=True, exist_ok=True)
    pattern = str(frames_dir / "frame_%03d.jpg")

    scene_cmd = [
        "ffmpeg",
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-i",
        str(video_path),
        "-vf",
        "select='gt(scene,0.25)',scale=1280:-1",
        "-vsync",
        "vfr",
        "-frames:v",
        str(max_frames),
        pattern,
    ]
    proc = subprocess.run(scene_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        log_err(f"ffmpeg scene pass returned {proc.returncode}: {proc.stderr.strip()}")

    frames = sorted(Path(p) for p in glob.glob(str(frames_dir / "frame_*.jpg")))
    if frames:
        return frames[:max_frames]

    fallback_cmd = [
        "ffmpeg",
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-i",
        str(video_path),
        "-vf",
        "fps=0.5,scale=1280:-1",
        "-frames:v",
        str(max_frames),
        pattern,
    ]
    proc_fb = subprocess.run(fallback_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc_fb.returncode != 0:
        raise RuntimeError(
            f"ffmpeg fallback extraction failed (exit {proc_fb.returncode}): {proc_fb.stderr.strip()}"
        )

    frames = sorted(Path(p) for p in glob.glob(str(frames_dir / "frame_*.jpg")))
    if not frames:
        raise RuntimeError("No keyframes could be extracted from input video")
    return frames[:max_frames]


def compute_frame_phashes(frame_paths: list[Path]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for idx, fpath in enumerate(frame_paths, start=1):
        with Image.open(fpath) as img:
            ph = imagehash.phash(img)
        val = int(str(ph), 16)
        results.append(
            {
                "index": idx,
                "phash": f"{val:016x}",
                "phash_uint64": val,
            }
        )
    return results


def select_ocr_languages(claim: str, criteria: dict[str, Any]) -> list[str]:
    """Dynamically route EasyOCR languages from the claimed region to keep RAM < 8GB."""
    routing = criteria.get("region_routing", {})
    default_langs = list(routing.get("default_ocr_langs", ["en"]))
    claim_lower = (claim or "").lower()

    for route in routing.get("routes", []):
        triggers = [str(t).lower() for t in route.get("triggers", [])]
        if any(trigger_in_text(trig, claim_lower) for trig in triggers):
            langs = [str(lang) for lang in route.get("ocr_langs", default_langs)]
            return langs or default_langs

    return default_langs


def trigger_in_text(token: str, text_lower: str) -> bool:
    token = token.strip().lower()
    if not token or not text_lower:
        return False
    if token.isascii() and len(token) <= 4 and " " not in token:
        return re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text_lower) is not None
    return token in text_lower


def claim_matches_valid_regions(claim_lower: str, valid_regions: list[str]) -> bool:
    if not claim_lower.strip():
        return False
    return any(trigger_in_text(str(region), claim_lower) for region in valid_regions)


def run_ocr(frame_paths: list[Path], ocr_langs: list[str], min_conf: float) -> list[dict[str, Any]]:
    reader = easyocr.Reader(ocr_langs, gpu=False, verbose=False)
    frame_texts: list[dict[str, Any]] = []
    for idx, fpath in enumerate(frame_paths, start=1):
        detections = reader.readtext(str(fpath))
        kept: list[str] = []
        for det in detections:
            if len(det) < 3:
                continue
            text = str(det[1]).strip()
            conf = float(det[2])
            if text and conf >= min_conf:
                kept.append(text)
        frame_texts.append({"frame_index": idx, "texts": kept, "joined": " ".join(kept)})
    return frame_texts


def count_script_chars(text: str, unicode_ranges: list[list[str]]) -> int:
    ranges: list[tuple[int, int]] = []
    for pair in unicode_ranges:
        if len(pair) == 2:
            ranges.append((int(str(pair[0]), 16), int(str(pair[1]), 16)))

    count = 0
    for ch in text:
        cp = ord(ch)
        if any(lo <= cp <= hi for lo, hi in ranges):
            count += 1
    return count


def phrase_in_text(token: str, text_lower: str) -> bool:
    """Match an English/ASCII geo alias or keyword on word boundaries."""
    token = token.strip().lower()
    if not token or not text_lower:
        return False
    if token.isascii():
        return re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text_lower) is not None
    return token in text_lower


def extract_geo_matches(text: str, geo_locations: dict[str, Any]) -> dict[str, list[str]]:
    """Return {country_id: [matched_aliases]} found in text using word-boundary matching."""
    text_lower = (text or "").lower()
    if not text_lower.strip():
        return {}
    matches: dict[str, list[str]] = {}
    for country_id, cfg in geo_locations.items():
        if not isinstance(cfg, dict):
            continue
        found: list[str] = []
        for alias in cfg.get("aliases", []):
            alias_str = str(alias).strip().lower()
            if alias_str and phrase_in_text(alias_str, text_lower) and alias_str not in found:
                found.append(alias_str)
        if found:
            matches[str(country_id)] = found
    return matches


def is_multi_country_compilation_claim(
    claim_lower: str,
    claimed_countries: dict[str, list[str]],
    criteria: dict[str, Any],
) -> bool:
    """Detect whether the claim explicitly frames a multi-country compilation."""
    if len(claimed_countries) >= 2:
        return True
    keywords = [str(k).lower() for k in criteria.get("multi_country_framing_keywords", [])]
    return any(phrase_in_text(kw, claim_lower) for kw in keywords)


def evaluate_signals(
    claim: str,
    criteria: dict[str, Any],
    frame_ocr: list[dict[str, Any]],
    source_metadata: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    claim_lower = (claim or "").lower()
    signals: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    watermarks_set: set[str] = set()
    source_metadata = source_metadata or {}

    geo_locations = criteria.get("geo_locations", {})
    claimed_countries = extract_geo_matches(claim_lower, geo_locations)
    multi_country_claim = is_multi_country_compilation_claim(claim_lower, claimed_countries, criteria)

    # 1. Regional script detection with valid-region exclusions.
    scripts = criteria.get("regional_scripts", {})
    for script_id, cfg in scripts.items():
        valid_regions = [str(r) for r in cfg.get("valid_claim_regions", [])]
        if claim_matches_valid_regions(claim_lower, valid_regions):
            continue
        if not claim_lower.strip():
            continue

        min_chars = int(cfg.get("min_chars", 4))
        unicode_ranges = cfg.get("unicode_ranges", [])
        total_chars = 0
        matched_frames: list[int] = []
        for item in frame_ocr:
            c = count_script_chars(item["joined"], unicode_ranges)
            if c > 0:
                total_chars += c
                matched_frames.append(item["frame_index"])

        if total_chars >= min_chars:
            key = ("regional_script_mismatch", script_id)
            if key not in seen_keys:
                seen_keys.add(key)
                origins = ", ".join(str(x) for x in cfg.get("typical_origins", []))
                label = str(cfg.get("label", script_id))
                signals.append(
                    {
                        "type": "regional_script_mismatch",
                        "key": script_id,
                        "detail": (
                            f"Detected {total_chars} {label} characters across frame(s) "
                            f"{matched_frames}; typically associated with {origins}, "
                            f"which diverges from the claimed location."
                        ),
                        "frames": matched_frames,
                    }
                )

    # 2. Commercial and transit markers across South Asia, East Asia, and US/EU.
    marker_groups = criteria.get("commercial_and_transit_markers", {})
    for group_name, markers in marker_groups.items():
        if not isinstance(markers, list):
            continue
        for marker in markers:
            marker_id = str(marker.get("id", "unknown"))
            valid_regions = [str(r) for r in marker.get("valid_claim_regions", [])]
            if claim_lower.strip() and claim_matches_valid_regions(claim_lower, valid_regions):
                continue

            patterns = [str(p).lower() for p in marker.get("patterns", [])]
            matched_patterns: list[str] = []
            matched_frames: list[int] = []
            for item in frame_ocr:
                txt_lower = item["joined"].lower()
                for pat in patterns:
                    if trigger_in_text(pat, txt_lower):
                        if pat not in matched_patterns:
                            matched_patterns.append(pat)
                        if item["frame_index"] not in matched_frames:
                            matched_frames.append(item["frame_index"])

            if matched_patterns and claim_lower.strip():
                key = ("regional_marker_mismatch", marker_id)
                if key not in seen_keys:
                    seen_keys.add(key)
                    signals.append(
                        {
                            "type": "regional_marker_mismatch",
                            "key": marker_id,
                            "detail": (
                                f"Observed {marker.get('category', 'regional')} marker "
                                f"'{marker.get('name', marker_id)}' ({marker.get('origin_region', group_name)}) "
                                f"via OCR token(s) {matched_patterns} in frame(s) {matched_frames}."
                            ),
                            "frames": matched_frames,
                        }
                    )

    # 3. @handle watermarks and short-form platform markers.
    wm_cfg = criteria.get("watermark_patterns", {})
    handle_re = re.compile(str(wm_cfg.get("handle_regex", r"(?<![A-Za-z0-9._-])@[A-Za-z0-9_.-]{3,30}")))
    platform_keywords = [str(k).lower() for k in wm_cfg.get("platform_keywords", [])]

    for item in frame_ocr:
        text = item["joined"]
        for handle in handle_re.findall(text):
            handle_clean = handle.strip(".,;:!?")
            if not handle_clean:
                continue
            watermarks_set.add(handle_clean)
            key = ("watermark_handle", handle_clean.lower())
            if key not in seen_keys:
                seen_keys.add(key)
                signals.append(
                    {
                        "type": "watermark_handle",
                        "key": handle_clean.lower(),
                        "detail": (
                            f"Detected on-screen social watermark '{handle_clean}' "
                            f"in frame {item['frame_index']}, suggesting secondary re-upload."
                        ),
                        "frames": [item["frame_index"]],
                    }
                )

        text_lower = text.lower()
        for plat in platform_keywords:
            if trigger_in_text(plat, text_lower):
                watermarks_set.add(plat)
                key = ("watermark_platform", plat)
                if key not in seen_keys:
                    seen_keys.add(key)
                    signals.append(
                        {
                            "type": "watermark_platform",
                            "key": plat,
                            "detail": (
                                f"Detected platform overlay indicator '{plat}' "
                                f"in frame {item['frame_index']}."
                            ),
                            "frames": [item["frame_index"]],
                        }
                    )

    # 4. Metadata geo mismatch (yt-dlp info.json location, title, tags, description vs claim).
    if source_metadata and claimed_countries and not multi_country_claim:
        claimed_desc = ", ".join(
            f"{geo_locations.get(cid, {}).get('label', cid)} ({', '.join(toks)})"
            for cid, toks in claimed_countries.items()
        )
        meta_fields = [
            ("location", str(source_metadata.get("location") or "")),
            ("title", str(source_metadata.get("title") or "")),
            ("tags", ", ".join(source_metadata.get("tags") or [])),
            ("description", str(source_metadata.get("description") or "")),
        ]
        combined_meta_text = " ".join(val for _, val in meta_fields if val.strip())
        all_meta_matches = extract_geo_matches(combined_meta_text, geo_locations)
        conflict_evidence: dict[str, dict[str, Any]] = {}
        if not any(cid in claimed_countries for cid in all_meta_matches):
            for field_name, field_val in meta_fields:
                if not field_val.strip():
                    continue
                field_matches = extract_geo_matches(field_val, geo_locations)
                if not field_matches:
                    continue
                if field_name in ("description", "tags") and len(field_matches) >= 3:
                    continue
                for cid, toks in field_matches.items():
                    if cid in claimed_countries:
                        continue
                    bucket = conflict_evidence.setdefault(cid, {"fields": [], "tokens": []})
                    if field_name not in bucket["fields"]:
                        bucket["fields"].append(field_name)
                    for t in toks:
                        if t not in bucket["tokens"]:
                            bucket["tokens"].append(t)

        title_snippet = str(source_metadata.get("title") or "").strip()
        if len(title_snippet) > 90:
            title_snippet = title_snippet[:87] + "..."
        for cid, ev in conflict_evidence.items():
            key = ("metadata_geo_mismatch", cid)
            if key not in seen_keys:
                seen_keys.add(key)
                country_label = str(geo_locations.get(cid, {}).get("label", cid))
                field_citations = [
                    f"location=\"{source_metadata['location']}\""
                    if f == "location"
                    else (f"title=\"{title_snippet}\"" if f == "title" else f)
                    for f in ev["fields"]
                ]
                signals.append(
                    {
                        "type": "metadata_geo_mismatch",
                        "key": cid,
                        "detail": (
                            f"Source info.json metadata ({', '.join(field_citations)}) references "
                            f"{country_label} ({', '.join(ev['tokens'])}), conflicting with claimed region "
                            f"{claimed_desc}."
                        ),
                    }
                )

    # 5. Stale upload_date check when claim asserts immediacy.
    temporal_cfg = criteria.get("temporal_checks", {})
    stale_threshold_days = int(temporal_cfg.get("stale_upload_days_threshold", 7))
    immediacy_keywords = [str(k).lower() for k in temporal_cfg.get("immediacy_keywords", [])]
    matched_immediacy = [kw for kw in immediacy_keywords if phrase_in_text(kw, claim_lower)]
    upload_date_raw = str(source_metadata.get("upload_date") or "").strip()
    if matched_immediacy and re.fullmatch(r"\d{8}", upload_date_raw):
        try:
            upload_dt = dt.datetime.strptime(upload_date_raw, "%Y%m%d").date()
            age_days = (dt.datetime.now(dt.timezone.utc).date() - upload_dt).days
            if age_days > stale_threshold_days:
                key = ("stale_upload_date", upload_date_raw)
                if key not in seen_keys:
                    seen_keys.add(key)
                    uploader = str(source_metadata.get("uploader") or "").strip()
                    uploader_note = f" (uploader: {uploader})" if uploader else ""
                    signals.append(
                        {
                            "type": "stale_upload_date",
                            "key": upload_date_raw,
                            "detail": (
                                f"Claim asserts immediacy ('{matched_immediacy[0]}'), but source "
                                f"upload_date is {upload_dt.isoformat()}{uploader_note}, {age_days} days "
                                f"older than current UTC date (>{stale_threshold_days}-day threshold)."
                            ),
                        }
                    )
        except ValueError:
            pass

    # 6. Explicit English country/city OCR geo conflict vs claimed location.
    if claimed_countries and not multi_country_claim:
        claimed_desc = ", ".join(
            f"{geo_locations.get(cid, {}).get('label', cid)} ({', '.join(toks)})"
            for cid, toks in claimed_countries.items()
        )
        ocr_conflicts: dict[str, dict[str, Any]] = {}
        for item in frame_ocr:
            frame_matches = extract_geo_matches(item["joined"], geo_locations)
            if not frame_matches:
                continue
            has_claimed = any(cid in claimed_countries for cid in frame_matches)
            if has_claimed and len(frame_matches) >= 3:
                continue
            for cid, toks in frame_matches.items():
                if cid in claimed_countries:
                    continue
                bucket = ocr_conflicts.setdefault(cid, {"tokens": [], "frames": []})
                for t in toks:
                    t_upper = t.upper()
                    if t_upper not in bucket["tokens"]:
                        bucket["tokens"].append(t_upper)
                if item["frame_index"] not in bucket["frames"]:
                    bucket["frames"].append(item["frame_index"])

        for cid, ev in ocr_conflicts.items():
            key = ("ocr_geo_conflict", cid)
            if key not in seen_keys:
                seen_keys.add(key)
                country_label = str(geo_locations.get(cid, {}).get("label", cid))
                signals.append(
                    {
                        "type": "ocr_geo_conflict",
                        "key": cid,
                        "detail": (
                            f"EasyOCR detected explicit location text {ev['tokens']} "
                            f"({country_label}) in frame(s) {ev['frames']}, conflicting with "
                            f"claimed region {claimed_desc}."
                        ),
                        "frames": ev["frames"],
                    }
                )

    return signals, sorted(watermarks_set)


def determine_verdict(signals: list[dict[str, Any]], min_corroborating: int) -> str:
    mismatch_signals = [
        s
        for s in signals
        if s.get("type")
        in (
            "regional_script_mismatch",
            "regional_marker_mismatch",
            "known_clip_phash_match",
            "metadata_geo_mismatch",
            "stale_upload_date",
            "ocr_geo_conflict",
        )
    ]
    if len(signals) >= min_corroborating and len(mismatch_signals) >= 1:
        return "HIGH_CONFIDENCE_MISMATCH"
    if len(signals) >= 1:
        return "INCONCLUSIVE_REVIEW_NEEDED"
    return "NO_MISMATCH_DETECTED"


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "/System/Library/Fonts/SFNS.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def render_receipt_card(
    out_path: Path,
    sha256_hex: str,
    phash_hex: str,
    claim: str,
    verdict: str,
    ocr_langs: list[str],
    signals: list[dict[str, Any]],
    frame_paths: list[Path],
    source_metadata: dict[str, Any] | None = None,
) -> None:
    """Render a 1080x1350 dark-mode evidence card using Pillow."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    source_metadata = source_metadata or {}

    bg_color = (15, 23, 42)
    surface_color = (30, 41, 59)
    border_color = (51, 65, 85)
    text_primary = (248, 250, 252)
    text_muted = (148, 163, 184)

    verdict_colors = {
        "HIGH_CONFIDENCE_MISMATCH": (220, 38, 38),
        "INCONCLUSIVE_REVIEW_NEEDED": (217, 119, 6),
        "NO_MISMATCH_DETECTED": (22, 163, 74),
    }
    badge_color = verdict_colors.get(verdict, (71, 85, 105))

    img = Image.new("RGB", (CARD_WIDTH, CARD_HEIGHT), color=bg_color)
    draw = ImageDraw.Draw(img)

    font_title = load_font(34, bold=True)
    font_sub = load_font(20, bold=False)
    font_badge = load_font(26, bold=True)
    font_head = load_font(22, bold=True)
    font_body = load_font(20, bold=False)
    font_mono = load_font(18, bold=False)

    # Header card
    draw.rounded_rectangle([40, 36, 1040, 190], radius=16, fill=surface_color, outline=border_color, width=2)
    draw.text((64, 54), "ORIGINLENS FORENSIC RECEIPT", font=font_title, fill=text_primary)
    utc_now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    draw.text((64, 100), f"Generated: {utc_now}   |   OCR Route: {', '.join(ocr_langs)}", font=font_sub, fill=text_muted)
    draw.text((64, 134), f"SHA-256: {sha256_hex}", font=font_mono, fill=text_muted)
    draw.text((64, 158), f"Primary 64-bit pHash: {phash_hex}", font=font_mono, fill=text_muted)

    # Verdict banner
    draw.rounded_rectangle([40, 210, 1040, 278], radius=12, fill=badge_color)
    draw.text((64, 229), f"VERDICT: {verdict}", font=font_badge, fill=text_primary)

    # Claim & source metadata block
    draw.rounded_rectangle([40, 298, 1040, 444], radius=14, fill=surface_color, outline=border_color, width=2)
    draw.text((64, 314), "EVALUATED CLAIM", font=font_head, fill=text_muted)
    claim_display = claim.strip() if claim.strip() else "(No claim text provided)"
    wrapped_claim = textwrap.wrap(claim_display, width=78)[:2]
    y_cursor = 346
    for line in wrapped_claim:
        draw.text((64, y_cursor), line, font=font_body, fill=text_primary)
        y_cursor += 28
    meta_parts: list[str] = []
    if source_metadata.get("upload_date"):
        meta_parts.append(f"upload_date={source_metadata['upload_date']}")
    if source_metadata.get("location"):
        meta_parts.append(f"location={source_metadata['location']}")
    if source_metadata.get("uploader"):
        meta_parts.append(f"uploader={source_metadata['uploader']}")
    if source_metadata.get("title"):
        meta_parts.append(f"title={source_metadata['title']}")
    if meta_parts:
        meta_line = "Source metadata: " + " | ".join(meta_parts)
        if len(meta_line) > 90:
            meta_line = meta_line[:87] + "..."
        draw.text((64, 408), meta_line, font=font_mono, fill=text_muted)

    # Keyframes thumbnail strip (up to 4 frames)
    draw.rounded_rectangle([40, 464, 1040, 676], radius=14, fill=surface_color, outline=border_color, width=2)
    draw.text((64, 480), f"EXTRACTED KEYFRAMES ({len(frame_paths)} total)", font=font_head, fill=text_muted)
    thumb_w, thumb_h = 224, 132
    start_x = 64
    gap = 18
    for i, fpath in enumerate(frame_paths[:4]):
        tx = start_x + i * (thumb_w + gap)
        ty = 520
        try:
            with Image.open(fpath) as fimg:
                thumb = ImageOps.fit(fimg.convert("RGB"), (thumb_w, thumb_h), method=Image.Resampling.LANCZOS)
            img.paste(thumb, (tx, ty))
            draw.rectangle([tx, ty, tx + thumb_w, ty + thumb_h], outline=border_color, width=2)
        except Exception as exc:
            log_err(f"Thumbnail render skipped for {fpath}: {exc}")

    # Signals section
    draw.rounded_rectangle([40, 696, 1040, 1226], radius=14, fill=surface_color, outline=border_color, width=2)
    draw.text((64, 716), f"OBJECTIVE SIGNALS ({len(signals)})", font=font_head, fill=text_muted)

    sig_y = 758
    if not signals:
        draw.text(
            (64, sig_y),
            "- No metadata, upload date, OCR geo, script, marker, or watermark mismatch detected.",
            font=font_body,
            fill=text_primary,
        )
    else:
        for idx, sig in enumerate(signals[:6], start=1):
            header = f"{idx}. [{sig.get('type', 'signal')}]"
            draw.text((64, sig_y), header, font=font_head, fill=(125, 211, 252))
            sig_y += 28
            detail_lines = textwrap.wrap(str(sig.get("detail", "")), width=80)[:2]
            for line in detail_lines:
                if sig_y > 1190:
                    break
                draw.text((82, sig_y), line, font=font_body, fill=text_primary)
                sig_y += 26
            sig_y += 8
            if sig_y > 1190:
                break

    # Footer disclaimer
    draw.rounded_rectangle([40, 1246, 1040, 1316], radius=12, fill=surface_color, outline=border_color, width=1)
    draw.text(
        (64, 1268),
        "Automated forensic summary; requires >= 2 independent signals for HIGH_CONFIDENCE_MISMATCH.",
        font=font_sub,
        fill=text_muted,
    )

    img.save(out_path, format="PNG")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OriginLens Python forensics worker")
    parser.add_argument("source", help="Local video path or HTTP(S) video URL")
    parser.add_argument("--claim", default="", help="Claim text associated with the video")
    parser.add_argument(
        "--rules",
        default=str(Path(__file__).resolve().parent.parent / "rules" / "criteria.yaml"),
        help="Path to criteria.yaml verification rules",
    )
    parser.add_argument("--out-dir", default="./out", help="Directory for output receipt PNG")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    rules_path = Path(args.rules).resolve()
    out_dir = Path(args.out_dir).resolve()
    criteria = load_criteria(rules_path)
    verification = criteria.get("verification", {})
    max_keyframes = int(verification.get("max_keyframes", 8))
    min_conf = float(verification.get("ocr_min_confidence", 0.45))
    min_corroborating = int(verification.get("min_corroborating_signals", 2))

    with tempfile.TemporaryDirectory(prefix="originlens_") as tmp:
        tmp_dir = Path(tmp)
        source_metadata: dict[str, Any] = {}
        if is_url(args.source):
            video_path, source_metadata = download_video(args.source, tmp_dir)
        else:
            video_path = Path(args.source).resolve()
            if not video_path.is_file():
                raise FileNotFoundError(f"Source video file not found: {video_path}")

        sha256_hex = compute_sha256(video_path)
        frames_dir = tmp_dir / "frames"
        frame_paths = extract_keyframes(video_path, frames_dir, max_keyframes)
        frame_phashes = compute_frame_phashes(frame_paths)

        primary_idx = len(frame_phashes) // 2 if len(frame_phashes) > 1 else 0
        primary_phash = frame_phashes[primary_idx]["phash"]
        primary_phash_uint64 = frame_phashes[primary_idx]["phash_uint64"]

        ocr_langs = select_ocr_languages(args.claim, criteria)
        frame_ocr = run_ocr(frame_paths, ocr_langs, min_conf)
        signals, watermarks = evaluate_signals(args.claim, criteria, frame_ocr, source_metadata)
        verdict = determine_verdict(signals, min_corroborating)

        receipt_path = out_dir / f"receipt_{sha256_hex[:12]}.png"
        render_receipt_card(
            out_path=receipt_path,
            sha256_hex=sha256_hex,
            phash_hex=primary_phash,
            claim=args.claim,
            verdict=verdict,
            ocr_langs=ocr_langs,
            signals=signals,
            frame_paths=frame_paths,
            source_metadata=source_metadata,
        )

    payload = {
        "claim": args.claim,
        "frame_count": len(frame_phashes),
        "frames": frame_phashes,
        "ocr_languages": ocr_langs,
        "phash": primary_phash,
        "phash_uint64": primary_phash_uint64,
        "receipt_path": str(receipt_path),
        "sha256": sha256_hex,
        "signals": signals,
        "source": args.source,
        "source_metadata": source_metadata,
        "verdict": verdict,
        "watermarks": watermarks,
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        log_err(f"Fatal error: {exc}")
        sys.exit(1)
