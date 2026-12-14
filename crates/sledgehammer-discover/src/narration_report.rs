//! Narration alignment report and offline synced audio playback viewer
//! (`sledgehammer.narration-report/1`).
//!
//! Bridges [`sledgehammer_trace::narration`] into `sledgehammer-discover`:
//! * [`build_narration_report`] aligns parsed transcripts against `.shtrace` windows,
//!   aggregates session-wide top leaf/stack RVAs ranked by lift, and optionally generates
//!   positive/control query trials plus a ready-to-run `differential` Plan JSON.
//! * [`render_narration_html`] renders a self-contained, zero-CDN, CSP-safe offline HTML
//!   timeline synced with `<audio id="player" controls>` playback and strict HTML/script
//!   escaping.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::is_valid_sha256;
use sledgehammer_trace::narration::{
    align_with_trace, extract_query_trials, AlignedSegment, NarrationCorrelateOptions,
    NarrationFunctionHit, NarrationTranscript, NarrationTrialGroup,
};
use sledgehammer_trace::Trace;

/// Schema identifier for serialized narration alignment reports.
pub const NARRATION_REPORT_SCHEMA: &str = "sledgehammer.narration-report/1";

/// Complete narration-to-trace alignment report (`sledgehammer.narration-report/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NarrationReport {
    /// Schema identifier ([`NARRATION_REPORT_SCHEMA`]).
    pub schema: String,
    /// Executable SHA-256 recorded in the trace header.
    pub exe_sha256: String,
    /// Optional `.shtrace` file SHA-256 when provided by the CLI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_sha256: Option<String>,
    /// Detected transcript source format (`"srt"`, `"vtt"`, `"whisper_openai"`, etc.).
    pub source_format: String,
    /// Monotonic trace timestamp (ms) when audio recording began.
    pub audio_start_trace_ms: u64,
    /// Manual timestamp alignment offset applied during transcript parsing (ms).
    pub offset_ms: i64,
    /// Trace sampling window size in milliseconds.
    pub window_ms: u32,
    /// Total trace duration in milliseconds.
    pub trace_duration_ms: u64,
    /// Correlation options used to build this report.
    pub options: NarrationCorrelateOptions,
    /// Correlated spoken narration segments ordered chronologically.
    pub segments: Vec<AlignedSegment>,
    /// Peak-lift leaf functions ranked across all correlated segments.
    pub top_leaf: Vec<NarrationFunctionHit>,
    /// Peak-lift stack functions ranked across all correlated segments.
    pub top_stack: Vec<NarrationFunctionHit>,
    /// Optional positive vs. non-overlapping control trial group for a query phrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_trials: Option<NarrationTrialGroup>,
    /// Optional ready-to-run `differential` Plan JSON generated from `query_trials`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub differential_plan: Option<Value>,
}

/// Builds a [`NarrationReport`] correlating `transcript` against `trace` using `opts`,
/// optionally extracting positive/control trials and a `differential` Plan JSON for `query`.
#[must_use]
pub fn build_narration_report(
    trace: &Trace,
    transcript: &NarrationTranscript,
    opts: &NarrationCorrelateOptions,
    query: Option<&str>,
) -> NarrationReport {
    build_narration_report_with_trace_sha256(trace, None, transcript, opts, query)
}

/// Builds a [`NarrationReport`] with an explicit `.shtrace` SHA-256 digest so generated
/// `differential` Plan JSONs carry exact `train` and `labels[*].trace` digests.
#[must_use]
pub fn build_narration_report_with_trace_sha256(
    trace: &Trace,
    trace_sha256: Option<&str>,
    transcript: &NarrationTranscript,
    opts: &NarrationCorrelateOptions,
    query: Option<&str>,
) -> NarrationReport {
    let segments = align_with_trace(trace, transcript, opts);
    let top_leaf = aggregate_peak_hits(&segments, true, opts.top_functions);
    let top_stack = aggregate_peak_hits(&segments, false, opts.top_functions);

    let trace_id = trace_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let (query_trials, differential_plan) = match query.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_query) => {
            let terms: Vec<&str> = if raw_query.contains(',') {
                raw_query
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                vec![raw_query]
            };
            let min_win = u64::from(trace.window_ms).max(1);
            let pre_ms = opts.pre_ms.max(min_win);
            let post_ms = opts.post_ms.max(min_win.saturating_mul(2));
            let trials = extract_query_trials(transcript, &terms, pre_ms, post_ms);
            let plan = trace_id
                .as_deref()
                .filter(|sha| is_valid_sha256(sha))
                .map(|sha| {
                    build_differential_plan(trace, sha, transcript, &trials, pre_ms, post_ms)
                });
            (Some(trials), plan)
        }
        None => (None, None),
    };

    NarrationReport {
        schema: NARRATION_REPORT_SCHEMA.to_owned(),
        exe_sha256: trace.exe_sha256.clone(),
        trace_sha256: trace_id,
        source_format: transcript.source_format.clone(),
        audio_start_trace_ms: transcript.audio_start_trace_ms,
        offset_ms: transcript.offset_ms,
        window_ms: trace.window_ms,
        trace_duration_ms: trace.duration_ms(),
        options: *opts,
        segments,
        top_leaf,
        top_stack,
        query_trials,
        differential_plan,
    }
}

fn aggregate_peak_hits(
    segments: &[AlignedSegment],
    leaf: bool,
    limit: usize,
) -> Vec<NarrationFunctionHit> {
    if limit == 0 {
        return Vec::new();
    }
    let mut best_by_rva = BTreeMap::<u32, NarrationFunctionHit>::new();
    for seg in segments {
        let list = if leaf { &seg.top_leaf } else { &seg.top_stack };
        for hit in list {
            let replace = best_by_rva.get(&hit.rva).is_none_or(|prev| {
                hit.lift
                    .total_cmp(&prev.lift)
                    .then_with(|| hit.segment_rate.total_cmp(&prev.segment_rate))
                    .then_with(|| hit.in_segment_samples.cmp(&prev.in_segment_samples))
                    .is_gt()
            });
            if replace {
                best_by_rva.insert(hit.rva, hit.clone());
            }
        }
    }
    let mut out: Vec<NarrationFunctionHit> = best_by_rva.into_values().collect();
    out.sort_by(|a, b| {
        b.lift
            .total_cmp(&a.lift)
            .then_with(|| b.segment_rate.total_cmp(&a.segment_rate))
            .then_with(|| b.in_segment_samples.cmp(&a.in_segment_samples))
            .then_with(|| a.rva.cmp(&b.rva))
    });
    out.truncate(limit);
    out
}

fn build_differential_plan(
    trace: &Trace,
    trace_sha256: &str,
    transcript: &NarrationTranscript,
    trials: &NarrationTrialGroup,
    before_ms: u64,
    after_ms: u64,
) -> Value {
    let mut labels = Vec::new();
    for &idx in &trials.positive_segments {
        if let Some(seg) = transcript.segments.get(idx) {
            labels.push(json!({
                "trace": trace_sha256,
                "t_ms": seg.start_ms,
                "role": "positive",
                "cohort": "narration",
                "source": "independent_marker",
                "uncertainty_ms": 0,
            }));
        }
    }
    for (ctrl_pos, &idx) in trials.control_segments.iter().enumerate() {
        if let Some(seg) = transcript.segments.get(idx) {
            let role = if ctrl_pos % 2 == 0 {
                "matched_negative"
            } else {
                "confounder"
            };
            labels.push(json!({
                "trace": trace_sha256,
                "t_ms": seg.start_ms,
                "role": role,
                "cohort": "narration",
                "source": "independent_marker",
                "uncertainty_ms": 0,
            }));
        }
    }

    json!({
        "schema": 1,
        "exe_sha256": trace.exe_sha256.to_ascii_lowercase(),
        "criteria": {
            "before_ms": before_ms,
            "after_ms": after_ms,
            "min_per_role": 5,
            "min_score": 0.5,
            "min_margin": 0.2,
        },
        "train": [trace_sha256],
        "labels": labels,
    })
}

/// Strictly escapes HTML special characters so untrusted transcript/path strings cannot
/// inject markup or attributes.
fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes JSON text for safe embedding inside an inline `<script>` element (`</script>`-proof).
fn json_for_inline_script<T: Serialize>(value: &T) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_audio_src(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let normalized: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if normalized.starts_with("javascript:")
        || normalized.starts_with("vbscript:")
        || normalized.starts_with("data:")
    {
        return None;
    }
    Some(html_escape(trimmed))
}

fn format_ms_clock(ms: u64) -> String {
    let total_sec = ms / 1000;
    let rem_ms = ms % 1000;
    let mins = total_sec / 60;
    let secs = total_sec % 60;
    format!("{mins:02}:{secs:02}.{rem_ms:03}")
}

/// Renders a self-contained, zero-CDN, CSP-safe offline HTML playback and correlation
/// viewer for `report`.
///
/// When `wav_relative_path` is provided (and does not use a scriptable URI scheme),
/// includes `<audio id="player" controls src="...">`, clickable spoken segment seeking,
/// and live `timeupdate` synchronization highlighting active leaf/stack function RVAs
/// and lift percentages.
#[must_use]
pub fn render_narration_html(report: &NarrationReport, wav_relative_path: Option<&str>) -> String {
    let mut positive_set = BTreeSet::new();
    let mut control_set = BTreeSet::new();
    if let Some(ref qt) = report.query_trials {
        positive_set.extend(qt.positive_segments.iter().copied());
        control_set.extend(qt.control_segments.iter().copied());
    }

    let audio_tag = wav_relative_path
        .and_then(safe_audio_src)
        .map_or_else(String::new, |src| {
            format!("<audio id=\"player\" controls preload=\"metadata\" src=\"{src}\"></audio>")
        });

    let mut rows_html = String::new();
    for seg in &report.segments {
        let wav_start_ms = seg
            .audio_start_ms
            .saturating_sub(report.audio_start_trace_ms);
        let wav_end_ms = seg.audio_end_ms.saturating_sub(report.audio_start_trace_ms);
        let badge_html = if positive_set.contains(&seg.index) {
            "<span class=\"pill pos\">positive</span>"
        } else if control_set.contains(&seg.index) {
            "<span class=\"pill ctrl\">control</span>"
        } else {
            ""
        };
        let mut preview = String::new();
        for hit in seg.top_leaf.iter().take(4) {
            let _ = write!(
                preview,
                "<span class=\"fn-chip\">0x{:X} ({:+.1}%)</span>",
                hit.rva,
                hit.lift * 100.0
            );
        }
        let _ = writeln!(
            rows_html,
            "<div class=\"seg\" data-index=\"{}\" data-start-ms=\"{}\" data-end-ms=\"{}\" data-wav-start-ms=\"{}\" data-wav-end-ms=\"{}\">\
             <div class=\"seg-head\">\
             <span class=\"ts\">{} &ndash; {}</span>\
             <span class=\"win-meta\">{} windows</span>\
             {badge_html}\
             </div>\
             <div class=\"seg-text\">{}</div>\
             <div class=\"seg-chips\">{preview}</div>\
             </div>",
            seg.index,
            seg.audio_start_ms,
            seg.audio_end_ms,
            wav_start_ms,
            wav_end_ms,
            html_escape(&format_ms_clock(seg.audio_start_ms)),
            html_escape(&format_ms_clock(seg.audio_end_ms)),
            seg.matching_windows,
            html_escape(&seg.text),
        );
    }

    let query_banner = report.query_trials.as_ref().map_or_else(String::new, |qt| {
        format!(
            "<div class=\"meta-line\">Query <strong>{}</strong>: {} positive segment(s), {} control segment(s)</div>",
            html_escape(&qt.query),
            qt.positive_segments.len(),
            qt.control_segments.len()
        )
    });

    let script_payload = json_for_inline_script(report);

    format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; media-src 'self' blob: data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';\">\n\
         <title>Sledgehammer Narration Alignment Viewer</title>\n\
         <style>\n\
         body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}\n\
         header {{ padding: 16px 20px; background: #1e293b; border-bottom: 1px solid #334155; }}\n\
         h1 {{ margin: 0 0 6px 0; font-size: 18px; }}\n\
         .meta-line {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}\n\
         .player-bar {{ margin-top: 10px; }}\n\
         audio {{ width: 100%; max-width: 720px; }}\n\
         main {{ display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; padding: 16px 20px; }}\n\
         @media (max-width: 900px) {{ main {{ grid-template-columns: 1fr; }} }}\n\
         .panel {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }}\n\
         .timeline {{ max-height: 75vh; overflow-y: auto; }}\n\
         .seg {{ border: 1px solid #334155; border-radius: 6px; padding: 10px; margin-bottom: 10px; cursor: pointer; background: #0f172a; }}\n\
         .seg:hover {{ border-color: #60a5fa; }}\n\
         .seg.active {{ border-color: #38bdf8; background: #172554; }}\n\
         .seg-head {{ display: flex; gap: 10px; align-items: center; font-size: 12px; color: #94a3b8; margin-bottom: 4px; }}\n\
         .ts {{ font-family: ui-monospace, monospace; color: #7dd3fc; }}\n\
         .seg-text {{ font-size: 14px; color: #f8fafc; margin-bottom: 6px; }}\n\
         .seg-chips {{ display: flex; flex-wrap: wrap; gap: 6px; }}\n\
         .fn-chip {{ font-family: ui-monospace, monospace; font-size: 11px; background: #334155; color: #e2e8f0; padding: 2px 6px; border-radius: 4px; }}\n\
         .pill {{ font-size: 11px; font-weight: 600; padding: 1px 6px; border-radius: 999px; }}\n\
         .pill.pos {{ background: #14532d; color: #86efac; }}\n\
         .pill.ctrl {{ background: #3f3f46; color: #d4d4d8; }}\n\
         table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }}\n\
         th, td {{ text-align: left; padding: 5px 6px; border-bottom: 1px solid #334155; font-family: ui-monospace, monospace; }}\n\
         th {{ color: #94a3b8; font-family: ui-sans-serif, sans-serif; }}\n\
         .lift-pos {{ color: #4ade80; font-weight: 600; }}\n\
         </style>\n\
         </head>\n\
         <body>\n\
         <header>\n\
         <h1>Narration &amp; Trace Alignment</h1>\n\
         <div class=\"meta-line\">EXE: <code>{}</code> &middot; Format: <code>{}</code> &middot; Segments: {} &middot; Window: {} ms &middot; Audio origin: {} ms</div>\n\
         {query_banner}\n\
         <div class=\"player-bar\">{audio_tag}</div>\n\
         </header>\n\
         <main>\n\
         <section class=\"panel timeline\" id=\"timeline\">\n\
         {rows_html}\n\
         </section>\n\
         <section class=\"panel\" id=\"details\">\n\
         <h2>Active Window Functions</h2>\n\
         <div id=\"active-caption\" class=\"meta-line\">Click any narrated segment or play audio to highlight active leaf/stack RVAs.</div>\n\
         <h3>Top Leaf RVAs (by lift)</h3>\n\
         <table id=\"leaf-table\"><thead><tr><th>RVA</th><th>Win</th><th>Samples</th><th>Seg %</th><th>Base %</th><th>Lift</th></tr></thead><tbody></tbody></table>\n\
         <h3>Top Stack RVAs (by lift)</h3>\n\
         <table id=\"stack-table\"><thead><tr><th>RVA</th><th>Win</th><th>Samples</th><th>Seg %</th><th>Base %</th><th>Lift</th></tr></thead><tbody></table>\n\
         </section>\n\
         </main>\n\
         <script>\n\
         (function() {{\n\
         const report = {script_payload};\n\
         const player = document.getElementById('player');\n\
         const segEls = Array.from(document.querySelectorAll('.seg'));\n\
         const caption = document.getElementById('active-caption');\n\
         const leafBody = document.querySelector('#leaf-table tbody');\n\
         const stackBody = document.querySelector('#stack-table tbody');\n\
         let activeIndex = -1;\n\
         function fmtRva(r) {{ return '0x' + (r >>> 0).toString(16).toUpperCase(); }}\n\
         function fmtPct(v) {{ return (v * 100.0).toFixed(1) + '%'; }}\n\
         function fmtSignedPct(v) {{ const p = (v * 100.0).toFixed(1); return (v >= 0 ? '+' : '') + p + '%'; }}\n\
         function fillTable(tbody, rows) {{\n\
           tbody.textContent = '';\n\
           for (const row of rows || []) {{\n\
             const tr = document.createElement('tr');\n\
             const cells = [\n\
               fmtRva(row.rva),\n\
               String(row.in_segment_windows),\n\
               String(row.in_segment_samples),\n\
               fmtPct(row.segment_rate),\n\
               fmtPct(row.baseline_rate),\n\
               fmtSignedPct(row.lift)\n\
             ];\n\
             cells.forEach((txt, idx) => {{\n\
               const td = document.createElement('td');\n\
               td.textContent = txt;\n\
               if (idx === 5 && row.lift > 0) td.className = 'lift-pos';\n\
               tr.appendChild(td);\n\
             }});\n\
             tbody.appendChild(tr);\n\
           }}\n\
         }}\n\
         function selectSegment(index, shouldScroll) {{\n\
           if (index === activeIndex) return;\n\
           activeIndex = index;\n\
           segEls.forEach((el) => el.classList.toggle('active', Number(el.dataset.index) === index));\n\
           const seg = (report.segments || []).find((s) => s.index === index);\n\
           if (!seg) return;\n\
           caption.textContent = '[' + seg.audio_start_ms + ' ms .. ' + seg.audio_end_ms + ' ms] ' + seg.text;\n\
           fillTable(leafBody, seg.top_leaf);\n\
           fillTable(stackBody, seg.top_stack);\n\
           if (shouldScroll) {{\n\
             const el = segEls.find((e) => Number(e.dataset.index) === index);\n\
             if (el) el.scrollIntoView({{ block: 'nearest' }});\n\
           }}\n\
         }}\n\
         segEls.forEach((el) => {{\n\
           el.addEventListener('click', () => {{\n\
             const idx = Number(el.dataset.index);\n\
             selectSegment(idx, false);\n\
             if (player) {{\n\
               const rawStart = Number(el.dataset.wavStartMs);\n\
               player.currentTime = Math.max(0, rawStart / 1000.0);\n\
               player.play().catch(() => {{}});\n\
             }}\n\
           }});\n\
         }});\n\
         if (player) {{\n\
           player.addEventListener('timeupdate', () => {{\n\
             const traceMs = player.currentTime * 1000.0 + (report.audio_start_trace_ms || 0);\n\
             const seg = (report.segments || []).find((s) => s.audio_start_ms <= traceMs && traceMs <= s.audio_end_ms);\n\
             if (seg) selectSegment(seg.index, true);\n\
           }});\n\
         }}\n\
         if ((report.segments || []).length > 0) {{\n\
           selectSegment(report.segments[0].index, false);\n\
         }}\n\
         }})();\n\
         </script>\n\
         </body>\n\
         </html>\n",
        html_escape(&report.exe_sha256),
        html_escape(&report.source_format),
        report.segments.len(),
        report.window_ms,
        report.audio_start_trace_ms,
    )
}
