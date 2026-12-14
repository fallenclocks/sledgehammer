//! Developer-only narration transcript parsing and trace timeline alignment.
//!
//! Parses offline speech-to-text outputs (SRT, WebVTT, OpenAI Whisper / `faster-whisper`
//! JSON, `whisper.cpp` JSON, and native `sledgehammer.narration/1` JSON), normalizes
//! segment timestamps onto the `.shtrace` monotonic clock, ranks functions per spoken
//! segment by window-occurrence lift (`segment_rate - baseline_rate`), and splits matched
//! spoken segments into positive vs. non-overlapping control intervals for differential
//! ranking.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::format::Trace;

/// Native narration transcript schema identifier.
pub const NARRATION_SCHEMA: &str = "sledgehammer.narration/1";

/// One spoken narration segment normalized onto the trace clock.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NarrationSegment {
    /// Segment start timestamp on the trace clock, in milliseconds.
    pub start_ms: u64,
    /// Segment end timestamp on the trace clock, in milliseconds.
    pub end_ms: u64,
    /// Trimmed spoken transcript text.
    pub text: String,
    /// Optional ASR confidence score when supplied by the transcript source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
}

/// Complete narration transcript aligned to a `.shtrace` recording.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NarrationTranscript {
    /// Schema identifier ([`NARRATION_SCHEMA`]).
    pub schema: String,
    /// Detected or declared source format (`"srt"`, `"vtt"`, `"whisper_openai"`,
    /// `"whisper_cpp"`, or `"native"`).
    pub source_format: String,
    /// Monotonic trace timestamp (ms) when audio capture began.
    pub audio_start_trace_ms: u64,
    /// Manual synchronization offset applied when aligning timestamps (ms).
    pub offset_ms: i64,
    /// Non-empty spoken segments sorted by `(start_ms, end_ms)`.
    pub segments: Vec<NarrationSegment>,
}

/// Options controlling how spoken narration segments correlate with trace windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrationCorrelateOptions {
    /// Lead-in duration before segment start (ms) included in the search window.
    pub pre_ms: u64,
    /// Tail duration after segment end (ms) included in the search window.
    pub post_ms: u64,
    /// Maximum number of ranked leaf and stack functions returned per segment.
    pub top_functions: usize,
}

impl Default for NarrationCorrelateOptions {
    fn default() -> Self {
        Self {
            pre_ms: 1000,
            post_ms: 1500,
            top_functions: 12,
        }
    }
}

/// One function's occurrence and lift statistics within a correlated narration segment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NarrationFunctionHit {
    /// Function RVA inside the game executable.
    pub rva: u32,
    /// Number of matching trace windows in this segment where the function ran.
    pub in_segment_windows: u32,
    /// Total sampled hits for this function across the segment's matching windows.
    pub in_segment_samples: u32,
    /// Fraction of all trace windows across the session in which the function ran.
    pub baseline_rate: f64,
    /// Fraction of this segment's matching windows in which the function ran.
    pub segment_rate: f64,
    /// Window-occurrence lift (`segment_rate - baseline_rate`).
    pub lift: f64,
}

/// One narration segment correlated against a trace's leaf and stack function activity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlignedSegment {
    /// Zero-based index into [`NarrationTranscript::segments`].
    pub index: usize,
    /// Spoken segment start time on the session timeline (before `pre_ms` expansion).
    pub audio_start_ms: u64,
    /// Spoken segment end time on the session timeline (before `post_ms` expansion).
    pub audio_end_ms: u64,
    /// Correlated trace window start (`audio_start_ms.saturating_sub(pre_ms)`).
    pub trace_start_ms: u64,
    /// Correlated trace window end (`audio_end_ms.saturating_add(post_ms)`).
    pub trace_end_ms: u64,
    /// Spoken segment text.
    pub text: String,
    /// Number of trace windows overlapping `[trace_start_ms, trace_end_ms)`.
    pub matching_windows: usize,
    /// Top leaf functions ranked descending by lift.
    pub top_leaf: Vec<NarrationFunctionHit>,
    /// Top stack functions ranked descending by lift.
    pub top_stack: Vec<NarrationFunctionHit>,
}

/// Positive and non-overlapping control trial intervals extracted from spoken keywords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrationTrialGroup {
    /// Normalized query summary string.
    pub query: String,
    /// Segment indices matching any query term.
    pub positive_segments: Vec<usize>,
    /// Other spoken segment indices whose expanded window does not overlap any positive window.
    pub control_segments: Vec<usize>,
    /// Expanded `(start_ms, end_ms)` windows for positive segments.
    pub positive_windows: Vec<(u64, u64)>,
    /// Expanded `(start_ms, end_ms)` windows for non-overlapping control segments.
    pub control_windows: Vec<(u64, u64)>,
}

/// Auto-detects a transcript format (native JSON, Whisper JSON, WebVTT, or SRT) and
/// normalizes timestamps onto the `.shtrace` clock.
///
/// # Errors
/// Returns an error if the input is empty, unrecognized, or malformed.
pub fn parse_transcript(
    input: &str,
    audio_start_trace_ms: u64,
    offset_ms: i64,
) -> Result<NarrationTranscript, String> {
    let stripped = strip_bom(input);
    let trimmed = stripped.trim_start();
    if trimmed.is_empty() {
        return Err("transcript input is empty".to_owned());
    }
    if trimmed.starts_with('{') {
        let value: Value =
            serde_json::from_str(stripped).map_err(|e| format!("invalid transcript JSON: {e}"))?;
        if value
            .get("schema")
            .and_then(Value::as_str)
            .is_some_and(|s| s == NARRATION_SCHEMA)
        {
            return parse_native_json(stripped);
        }
        if value.get("schema").is_some()
            && value.get("segments").is_some()
            && value.get("transcription").is_none()
        {
            return parse_native_json(stripped);
        }
        return parse_whisper_json(stripped, audio_start_trace_ms, offset_ms);
    }
    if is_vtt_header(trimmed) {
        return parse_vtt(stripped, audio_start_trace_ms, offset_ms);
    }
    if stripped.contains("-->") {
        return parse_srt(stripped, audio_start_trace_ms, offset_ms);
    }
    Err("unrecognized narration transcript format".to_owned())
}

/// Parses a SubRip (`.srt`) transcript and aligns timestamps onto the `.shtrace` clock.
///
/// # Errors
/// Returns an error if no valid SRT cue blocks are found or a timestamp is malformed.
pub fn parse_srt(
    input: &str,
    audio_start_trace_ms: u64,
    offset_ms: i64,
) -> Result<NarrationTranscript, String> {
    let stripped = strip_bom(input);
    let mut segments = Vec::new();
    let mut saw_arrow = false;

    for block in split_blank_blocks(stripped) {
        let Some(arrow_idx) = block.iter().position(|line| line.contains("-->")) else {
            continue;
        };
        saw_arrow = true;
        let (raw_start, raw_end) = parse_cue_span(block[arrow_idx])?;
        let text = join_cue_text(&block[arrow_idx + 1..]);
        if !text.is_empty() {
            segments.push(build_segment(
                raw_start,
                raw_end,
                text,
                None,
                audio_start_trace_ms,
                offset_ms,
            ));
        }
    }

    if !saw_arrow {
        return Err("no valid SRT cue timestamps found".to_owned());
    }

    sort_segments(&mut segments);
    Ok(NarrationTranscript {
        schema: NARRATION_SCHEMA.to_owned(),
        source_format: "srt".to_owned(),
        audio_start_trace_ms,
        offset_ms,
        segments,
    })
}

/// Parses a WebVTT (`.vtt`) transcript and aligns timestamps onto the `.shtrace` clock.
///
/// # Errors
/// Returns an error if the `WEBVTT` header is missing or a cue timestamp is malformed.
pub fn parse_vtt(
    input: &str,
    audio_start_trace_ms: u64,
    offset_ms: i64,
) -> Result<NarrationTranscript, String> {
    let stripped = strip_bom(input);
    let mut blocks = split_blank_blocks(stripped);
    let Some(first_block) = blocks.next() else {
        return Err("empty WebVTT transcript".to_owned());
    };
    let Some(first_line) = first_block.first() else {
        return Err("missing WEBVTT header".to_owned());
    };
    if !is_vtt_header(first_line) {
        return Err("missing WEBVTT header".to_owned());
    }

    let mut segments = Vec::new();
    for block in blocks {
        let Some(first) = block.first() else {
            continue;
        };
        if is_vtt_metadata_block(first) {
            continue;
        }
        let Some(arrow_idx) = block.iter().position(|line| line.contains("-->")) else {
            continue;
        };
        let (raw_start, raw_end) = parse_cue_span(block[arrow_idx])?;
        let text = join_cue_text(&block[arrow_idx + 1..]);
        if !text.is_empty() {
            segments.push(build_segment(
                raw_start,
                raw_end,
                text,
                None,
                audio_start_trace_ms,
                offset_ms,
            ));
        }
    }

    sort_segments(&mut segments);
    Ok(NarrationTranscript {
        schema: NARRATION_SCHEMA.to_owned(),
        source_format: "vtt".to_owned(),
        audio_start_trace_ms,
        offset_ms,
        segments,
    })
}

/// Parses either OpenAI Whisper / `faster-whisper` JSON (`"segments"`) or `whisper.cpp`
/// JSON (`"transcription"`) and aligns timestamps onto the `.shtrace` clock.
///
/// # Errors
/// Returns an error if the input is not valid JSON or lacks a recognized Whisper structure.
pub fn parse_whisper_json(
    input: &str,
    audio_start_trace_ms: u64,
    offset_ms: i64,
) -> Result<NarrationTranscript, String> {
    let stripped = strip_bom(input);
    let root: Value =
        serde_json::from_str(stripped).map_err(|e| format!("invalid Whisper JSON: {e}"))?;

    if let Some(arr) = root.get("segments").and_then(Value::as_array) {
        let mut segments = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let start_sec = item
                .get("start")
                .and_then(Value::as_f64)
                .ok_or_else(|| format!("Whisper segment {i} missing numeric 'start'"))?;
            let end_sec = item
                .get("end")
                .and_then(Value::as_f64)
                .ok_or_else(|| format!("Whisper segment {i} missing numeric 'end'"))?;
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Whisper segment {i} missing string 'text'"))?
                .trim()
                .to_owned();
            if text.is_empty() {
                continue;
            }
            let raw_start = seconds_to_ms(start_sec, i, "start")?;
            let raw_end = seconds_to_ms(end_sec, i, "end")?;
            let confidence = extract_confidence(item);
            segments.push(build_segment(
                raw_start,
                raw_end,
                text,
                confidence,
                audio_start_trace_ms,
                offset_ms,
            ));
        }
        sort_segments(&mut segments);
        return Ok(NarrationTranscript {
            schema: NARRATION_SCHEMA.to_owned(),
            source_format: "whisper_openai".to_owned(),
            audio_start_trace_ms,
            offset_ms,
            segments,
        });
    }

    if let Some(arr) = root.get("transcription").and_then(Value::as_array) {
        let mut segments = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("whisper.cpp entry {i} missing string 'text'"))?
                .trim()
                .to_owned();
            if text.is_empty() {
                continue;
            }
            let (raw_start, raw_end) = parse_whisper_cpp_span(item, i)?;
            let confidence = extract_confidence(item);
            segments.push(build_segment(
                raw_start,
                raw_end,
                text,
                confidence,
                audio_start_trace_ms,
                offset_ms,
            ));
        }
        sort_segments(&mut segments);
        return Ok(NarrationTranscript {
            schema: NARRATION_SCHEMA.to_owned(),
            source_format: "whisper_cpp".to_owned(),
            audio_start_trace_ms,
            offset_ms,
            segments,
        });
    }

    Err("unrecognized Whisper JSON: expected 'segments' or 'transcription' array".to_owned())
}

/// Parses a native `sledgehammer.narration/1` JSON document.
///
/// # Errors
/// Returns an error if JSON decoding fails or `schema` does not match [`NARRATION_SCHEMA`].
pub fn parse_native_json(input: &str) -> Result<NarrationTranscript, String> {
    let stripped = strip_bom(input);
    let mut doc: NarrationTranscript = serde_json::from_str(stripped)
        .map_err(|e| format!("invalid native narration JSON: {e}"))?;
    if doc.schema != NARRATION_SCHEMA {
        return Err(format!(
            "unsupported narration schema {:?}: expected {NARRATION_SCHEMA:?}",
            doc.schema
        ));
    }
    doc.segments.retain_mut(|seg| {
        let trimmed = seg.text.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.len() != seg.text.len() {
            seg.text = trimmed.to_owned();
        }
        seg.end_ms = seg.end_ms.max(seg.start_ms);
        true
    });
    sort_segments(&mut doc.segments);
    Ok(doc)
}

/// Correlates every spoken segment in `transcript` against `trace`, ranking leaf and stack
/// functions by window-occurrence lift (`segment_rate - baseline_rate`).
#[must_use]
pub fn align_with_trace(
    trace: &Trace,
    transcript: &NarrationTranscript,
    opts: &NarrationCorrelateOptions,
) -> Vec<AlignedSegment> {
    let win_len = u64::from(trace.window_ms.max(1));
    let total_windows = trace.windows.len();
    let (leaf_baseline, stack_baseline) = baseline_window_counts(trace);

    transcript
        .segments
        .iter()
        .enumerate()
        .map(|(index, seg)| {
            let trace_start_ms = seg.start_ms.saturating_sub(opts.pre_ms);
            let trace_end_ms = seg.end_ms.saturating_add(opts.post_ms);
            let mut matching_windows = 0usize;
            let mut leaf_stats: HashMap<u32, (u32, u32)> = HashMap::new();
            let mut stack_stats: HashMap<u32, (u32, u32)> = HashMap::new();
            let mut seen_rvas = HashSet::new();

            for win in &trace.windows {
                if !window_overlaps_span(win.t, win_len, trace_start_ms, trace_end_ms) {
                    continue;
                }
                matching_windows += 1;
                accumulate_window(&win.leaf, &mut seen_rvas, &mut leaf_stats);
                accumulate_window(&win.hits, &mut seen_rvas, &mut stack_stats);
            }

            let top_leaf = rank_hits(
                &leaf_stats,
                &leaf_baseline,
                matching_windows,
                total_windows,
                opts.top_functions,
            );
            let top_stack = rank_hits(
                &stack_stats,
                &stack_baseline,
                matching_windows,
                total_windows,
                opts.top_functions,
            );

            AlignedSegment {
                index,
                audio_start_ms: seg.start_ms,
                audio_end_ms: seg.end_ms,
                trace_start_ms,
                trace_end_ms,
                text: seg.text.clone(),
                matching_windows,
                top_leaf,
                top_stack,
            }
        })
        .collect()
}

/// Splits spoken segments matching any case-insensitive substring in `query_terms` into
/// positive intervals and collects other spoken segments whose expanded windows do not
/// overlap any positive interval as controls.
#[must_use]
pub fn extract_query_trials(
    transcript: &NarrationTranscript,
    query_terms: &[&str],
    pre_ms: u64,
    post_ms: u64,
) -> NarrationTrialGroup {
    let normalized_terms: Vec<String> = query_terms
        .iter()
        .map(|term| term.trim().to_ascii_lowercase())
        .filter(|term| !term.is_empty())
        .collect();
    let query = query_terms
        .iter()
        .map(|term| term.trim())
        .filter(|term| !term.is_empty())
        .collect::<Vec<_>>()
        .join(", ");

    let mut positive_segments = Vec::new();
    let mut positive_windows = Vec::new();
    let mut candidate_controls = Vec::new();

    for (index, seg) in transcript.segments.iter().enumerate() {
        let lower = seg.text.to_ascii_lowercase();
        let window = (
            seg.start_ms.saturating_sub(pre_ms),
            seg.end_ms.saturating_add(post_ms),
        );
        if normalized_terms.iter().any(|term| lower.contains(term)) {
            positive_segments.push(index);
            positive_windows.push(window);
        } else {
            candidate_controls.push((index, window));
        }
    }

    let mut control_segments = Vec::new();
    let mut control_windows = Vec::new();
    for (index, window) in candidate_controls {
        if !positive_windows
            .iter()
            .any(|&pos| intervals_overlap(window, pos))
        {
            control_segments.push(index);
            control_windows.push(window);
        }
    }

    NarrationTrialGroup {
        query,
        positive_segments,
        control_segments,
        positive_windows,
        control_windows,
    }
}

fn strip_bom(input: &str) -> &str {
    input.strip_prefix('\u{FEFF}').unwrap_or(input)
}

fn is_vtt_header(text: &str) -> bool {
    let first_line = text.lines().next().unwrap_or("").trim_end_matches('\r');
    match first_line.strip_prefix("WEBVTT") {
        Some("") => true,
        Some(rest) => rest.starts_with([' ', '\t']),
        None => false,
    }
}

fn is_vtt_metadata_block(first_line: &str) -> bool {
    let trimmed = first_line.trim_start();
    trimmed == "NOTE"
        || trimmed.starts_with("NOTE ")
        || trimmed.starts_with("NOTE\t")
        || trimmed == "STYLE"
        || trimmed.starts_with("STYLE ")
        || trimmed == "REGION"
        || trimmed.starts_with("REGION ")
}

fn split_blank_blocks(input: &str) -> impl Iterator<Item = Vec<&str>> {
    let mut blocks = Vec::new();
    let mut current = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    blocks.into_iter()
}

fn parse_cue_span(line: &str) -> Result<(u64, u64), String> {
    let (left, right) = line
        .split_once("-->")
        .ok_or_else(|| format!("missing '-->' in cue timestamp line: {line:?}"))?;
    let start_str = left.trim();
    let end_str = right.split_whitespace().next().unwrap_or("");
    let start_ms = parse_timestamp_ms(start_str)?;
    let end_ms = parse_timestamp_ms(end_str)?;
    Ok((start_ms, end_ms))
}

fn parse_timestamp_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty timestamp".to_owned());
    }
    let (hms, frac_ms) = match s.rsplit_once(['.', ',']) {
        Some((main, frac)) => (main, parse_fractional_ms(frac)?),
        None => (s, 0),
    };
    let parts: Vec<&str> = hms.split(':').collect();
    let (hours, minutes, seconds) = match parts.as_slice() {
        [m, sec] => {
            let m: u64 = m
                .parse()
                .map_err(|_| format!("invalid minutes in timestamp {raw:?}"))?;
            let sec: u64 = sec
                .parse()
                .map_err(|_| format!("invalid seconds in timestamp {raw:?}"))?;
            if sec >= 60 {
                return Err(format!("seconds >= 60 in timestamp {raw:?}"));
            }
            (0, m, sec)
        }
        [h, m, sec] => {
            let h: u64 = h
                .parse()
                .map_err(|_| format!("invalid hours in timestamp {raw:?}"))?;
            let m: u64 = m
                .parse()
                .map_err(|_| format!("invalid minutes in timestamp {raw:?}"))?;
            let sec: u64 = sec
                .parse()
                .map_err(|_| format!("invalid seconds in timestamp {raw:?}"))?;
            if m >= 60 || sec >= 60 {
                return Err(format!("minutes/seconds >= 60 in timestamp {raw:?}"));
            }
            (h, m, sec)
        }
        _ => return Err(format!("invalid timestamp format {raw:?}")),
    };
    let total_secs = hours
        .checked_mul(3600)
        .and_then(|v| v.checked_add(minutes.checked_mul(60)?))
        .and_then(|v| v.checked_add(seconds))
        .ok_or_else(|| format!("timestamp overflow in {raw:?}"))?;
    total_secs
        .checked_mul(1000)
        .and_then(|v| v.checked_add(frac_ms))
        .ok_or_else(|| format!("timestamp millisecond overflow in {raw:?}"))
}

fn parse_fractional_ms(frac: &str) -> Result<u64, String> {
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid fractional milliseconds {frac:?}"));
    }
    let bytes = frac.as_bytes();
    let d0 = u64::from(bytes[0] - b'0');
    let d1 = bytes.get(1).map_or(0, |&b| u64::from(b - b'0'));
    let d2 = bytes.get(2).map_or(0, |&b| u64::from(b - b'0'));
    Ok(d0 * 100 + d1 * 10 + d2)
}

fn join_cue_text(lines: &[&str]) -> String {
    lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_whisper_cpp_span(item: &Value, index: usize) -> Result<(u64, u64), String> {
    if let Some(offsets) = item.get("offsets") {
        let from = offsets
            .get("from")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("whisper.cpp entry {index} missing integer 'offsets.from'"))?;
        let to = offsets
            .get("to")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("whisper.cpp entry {index} missing integer 'offsets.to'"))?;
        let start = u64::try_from(from.max(0)).unwrap_or(0);
        let end = u64::try_from(to.max(0)).unwrap_or(0);
        return Ok((start, end));
    }
    if let Some(timestamps) = item.get("timestamps") {
        let from = timestamps
            .get("from")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("whisper.cpp entry {index} missing 'timestamps.from'"))?;
        let to = timestamps
            .get("to")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("whisper.cpp entry {index} missing 'timestamps.to'"))?;
        return Ok((parse_timestamp_ms(from)?, parse_timestamp_ms(to)?));
    }
    Err(format!(
        "whisper.cpp entry {index} missing 'offsets' or 'timestamps'"
    ))
}

fn seconds_to_ms(seconds: f64, index: usize, field: &str) -> Result<u64, String> {
    if !seconds.is_finite() {
        return Err(format!(
            "Whisper segment {index} has non-finite '{field}' timestamp"
        ));
    }
    let clamped = (seconds * 1000.0).round().max(0.0);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let ms = if clamped >= u64::MAX as f64 {
        u64::MAX
    } else {
        clamped as u64
    };
    Ok(ms)
}

#[allow(clippy::cast_possible_truncation)]
fn extract_confidence(item: &Value) -> Option<f32> {
    item.get("confidence")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .map(|v| v as f32)
}

fn build_segment(
    raw_start_ms: u64,
    raw_end_ms: u64,
    text: String,
    confidence: Option<f32>,
    audio_start_trace_ms: u64,
    offset_ms: i64,
) -> NarrationSegment {
    let start_ms = normalize_ms(audio_start_trace_ms, raw_start_ms, offset_ms);
    let end_ms = normalize_ms(audio_start_trace_ms, raw_end_ms, offset_ms).max(start_ms);
    NarrationSegment {
        start_ms,
        end_ms,
        text,
        confidence,
    }
}

fn normalize_ms(audio_start_trace_ms: u64, seg_ms: u64, offset_ms: i64) -> u64 {
    let aligned = i128::from(audio_start_trace_ms) + i128::from(seg_ms) + i128::from(offset_ms);
    if aligned <= 0 {
        0
    } else if aligned >= i128::from(u64::MAX) {
        u64::MAX
    } else {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            aligned as u64
        }
    }
}

fn sort_segments(segments: &mut [NarrationSegment]) {
    segments.sort_by_key(|seg| (seg.start_ms, seg.end_ms));
}

fn baseline_window_counts(trace: &Trace) -> (HashMap<u32, u32>, HashMap<u32, u32>) {
    let mut leaf_counts = HashMap::new();
    let mut stack_counts = HashMap::new();
    let mut seen = HashSet::new();
    for win in &trace.windows {
        count_window_presence(&win.leaf, &mut seen, &mut leaf_counts);
        count_window_presence(&win.hits, &mut seen, &mut stack_counts);
    }
    (leaf_counts, stack_counts)
}

fn count_window_presence(
    entries: &[(u32, u32)],
    seen: &mut HashSet<u32>,
    counts: &mut HashMap<u32, u32>,
) {
    seen.clear();
    for &(rva, samples) in entries {
        if samples > 0 && seen.insert(rva) {
            *counts.entry(rva).or_default() += 1;
        }
    }
}

fn accumulate_window(
    entries: &[(u32, u32)],
    seen: &mut HashSet<u32>,
    stats: &mut HashMap<u32, (u32, u32)>,
) {
    seen.clear();
    for &(rva, samples) in entries {
        if samples == 0 {
            continue;
        }
        let entry = stats.entry(rva).or_insert((0, 0));
        if seen.insert(rva) {
            entry.0 = entry.0.saturating_add(1);
        }
        entry.1 = entry.1.saturating_add(samples);
    }
}

fn rank_hits(
    seg_stats: &HashMap<u32, (u32, u32)>,
    baseline: &HashMap<u32, u32>,
    matching_windows: usize,
    total_windows: usize,
    limit: usize,
) -> Vec<NarrationFunctionHit> {
    if matching_windows == 0 || total_windows == 0 || limit == 0 {
        return Vec::new();
    }
    #[allow(clippy::cast_precision_loss)]
    let seg_denom = matching_windows as f64;
    #[allow(clippy::cast_precision_loss)]
    let base_denom = total_windows as f64;

    // Collect deterministically by RVA before sorting by lift.
    let ordered: BTreeMap<u32, (u32, u32)> = seg_stats.iter().map(|(&k, &v)| (k, v)).collect();
    let mut ranked: Vec<NarrationFunctionHit> = ordered
        .into_iter()
        .map(|(rva, (in_segment_windows, in_segment_samples))| {
            let base_wins = baseline.get(&rva).copied().unwrap_or(0);
            let segment_rate = f64::from(in_segment_windows) / seg_denom;
            let baseline_rate = f64::from(base_wins) / base_denom;
            NarrationFunctionHit {
                rva,
                in_segment_windows,
                in_segment_samples,
                baseline_rate,
                segment_rate,
                lift: segment_rate - baseline_rate,
            }
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.lift
            .total_cmp(&a.lift)
            .then_with(|| b.segment_rate.total_cmp(&a.segment_rate))
            .then_with(|| b.in_segment_samples.cmp(&a.in_segment_samples))
            .then_with(|| a.rva.cmp(&b.rva))
    });
    ranked.truncate(limit);
    ranked
}

const fn window_overlaps_span(win_t: u64, win_len: u64, start_ms: u64, end_ms: u64) -> bool {
    let win_end = win_t.saturating_add(win_len);
    if start_ms == end_ms {
        win_t <= start_ms && start_ms < win_end
    } else {
        win_t < end_ms && start_ms < win_end
    }
}

const fn intervals_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    if a.0 == a.1 && b.0 == b.1 {
        a.0 == b.0
    } else if a.0 == a.1 {
        b.0 <= a.0 && a.0 < b.1
    } else if b.0 == b.1 {
        a.0 <= b.0 && b.0 < a.1
    } else {
        a.0 < b.1 && b.0 < a.1
    }
}
