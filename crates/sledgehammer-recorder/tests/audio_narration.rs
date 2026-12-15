use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sledgehammer_recorder::audio::{
    parse_wav_header, AudioConfig, AudioSyncMetadata, WavWriter, AUDIO_SYNC_SCHEMA,
    DEFAULT_SAMPLE_RATE_HZ, RIFF_HEADER_BYTES,
};
use sledgehammer_trace::narration::{
    align_with_trace, extract_query_trials, parse_native_json, parse_srt, parse_transcript,
    parse_vtt, parse_whisper_json, NarrationCorrelateOptions, NarrationTranscript,
    NARRATION_SCHEMA,
};
use sledgehammer_trace::{Trace, Window};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("sledgehammer-{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp test directory");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(windows)]
#[test]
fn initial_sidecar_is_written_at_start() {
    use sledgehammer_recorder::{AudioError, AudioRecorder};
    let temp = TempDir::new("initial");
    let cfg = AudioConfig::default_for(temp.path().join("start.wav"), "deadbeef", 123);
    let rec = match AudioRecorder::start(cfg.clone(), None) {
        Ok(rec) => rec,
        Err(AudioError::NoInputDevice | AudioError::OpenFailed(_)) => return,
        Err(err) => panic!("{err}"),
    };
    let meta: AudioSyncMetadata =
        serde_json::from_slice(&fs::read(cfg.sync_path).unwrap()).unwrap();
    assert_eq!(meta.trace_start_ms, 123);
    assert_eq!(meta.wav_file, "start.wav");
    assert_eq!(
        (meta.pcm_bytes, meta.duration_ms, meta.dropped_buffers),
        (0, 0, 0)
    );
    rec.stop();
}

#[test]
fn checkpoint_header_patches_sizes_and_keeps_appending() {
    let temp = TempDir::new("checkpoint");
    let path = temp.path().join("test.wav");
    let mut wav = WavWriter::create_pcm16_mono(&path, 16_000).unwrap();
    wav.write_pcm_bytes(&[1, 2, 3, 4]).unwrap();
    wav.checkpoint_header().unwrap();
    let bytes = fs::read(&path).unwrap();
    assert_eq!(&bytes[4..8], &40u32.to_le_bytes());
    assert_eq!(parse_wav_header(&bytes).unwrap().data_bytes, 4);
    wav.write_pcm_bytes(&[5, 6]).unwrap();
    assert_eq!(wav.finish().unwrap(), 6);
    let bytes = fs::read(path).unwrap();
    assert_eq!(&bytes[4..8], &42u32.to_le_bytes());
    assert_eq!(parse_wav_header(&bytes).unwrap().data_bytes, 6);
    assert_eq!(&bytes[RIFF_HEADER_BYTES..], &[1, 2, 3, 4, 5, 6]);
}

#[test]
fn a_wav_left_after_a_checkpoint_is_readable() {
    let mut file = std::io::Cursor::new(Vec::new());
    let mut wav = WavWriter::new(&mut file, 16_000, 1, 16).unwrap();
    wav.write_pcm_bytes(&[1, 2, 3, 4]).unwrap();
    wav.checkpoint_header().unwrap();
    std::mem::forget(wav);
    let bytes = file.into_inner();
    assert_eq!(parse_wav_header(&bytes).unwrap().data_bytes, 4);
    assert_eq!(&bytes[RIFF_HEADER_BYTES..], &[1, 2, 3, 4]);
}

#[test]
fn wav_writer_produces_valid_riff_pcm16_mono_header_and_duration() {
    let temp = TempDir::new("wav-header");
    let wav_path = temp.path().join("narration.wav");

    let mut writer = WavWriter::create_pcm16_mono(&wav_path, DEFAULT_SAMPLE_RATE_HZ)
        .expect("create PCM16 mono WavWriter");

    // 16,000 samples at 16,000 Hz = exact 1.0 second (32,000 bytes).
    let mut samples = Vec::with_capacity(16_000);
    for i in 0..16_000 {
        let phase = (i as f64) * 2.0 * std::f64::consts::PI * 440.0 / 16_000.0;
        let sample = (phase.sin() * 12_000.0) as i16;
        samples.push(sample);
    }

    let written = writer
        .write_i16_samples(&samples)
        .expect("write 16000 PCM16 samples");
    assert_eq!(written, 16_000);
    assert_eq!(writer.pcm_bytes(), 32_000);
    assert_eq!(writer.duration_ms(), 1_000);

    let data_bytes = writer.finish().expect("finish WavWriter");
    assert_eq!(data_bytes, 32_000);

    let bytes = fs::read(&wav_path).expect("read written WAV file");
    assert_eq!(bytes.len(), RIFF_HEADER_BYTES + 32_000);

    let info = parse_wav_header(&bytes).expect("parse RIFF/WAVE header");
    assert_eq!(info.audio_format, 1);
    assert_eq!(info.sample_rate_hz, 16_000);
    assert_eq!(info.channels, 1);
    assert_eq!(info.bits_per_sample, 16);
    assert_eq!(info.block_align, 2);
    assert_eq!(info.byte_rate, 32_000);
    assert_eq!(info.data_bytes, 32_000);
    assert_eq!(info.riff_size, 36 + 32_000);
    assert_eq!(info.duration_ms, 1_000);
}

#[test]
fn wav_writer_drop_patches_header_and_metadata_denies_unknown_fields() {
    let temp = TempDir::new("wav-drop-meta");
    let wav_path = temp.path().join("drop_test.wav");

    {
        let mut writer = WavWriter::create(&wav_path, 16_000, 1, 16).expect("create WavWriter");
        let pcm = [0u8; 640];
        assert_eq!(writer.write_pcm_bytes(&pcm).expect("write bytes"), 640);
    }

    let bytes = fs::read(&wav_path).expect("read WAV written via Drop");
    assert_eq!(bytes.len(), 44 + 640);
    let info = parse_wav_header(&bytes).expect("parse Drop-finalized WAV header");
    assert_eq!(info.data_bytes, 640);
    assert_eq!(info.duration_ms, 20);

    let cfg = AudioConfig::default_for(&wav_path, "deadbeef", 1_250);
    assert_eq!(cfg.sample_rate_hz, 16_000);
    assert_eq!(cfg.trace_start_ms, 1_250);
    assert_eq!(
        cfg.sync_path.file_name().and_then(|s| s.to_str()),
        Some("drop_test.audio-sync.json")
    );

    let meta = AudioSyncMetadata {
        schema: AUDIO_SYNC_SCHEMA.to_owned(),
        wav_file: "drop_test.wav".to_owned(),
        exe_sha256: "deadbeef".to_owned(),
        trace_start_ms: 1_250,
        sample_rate_hz: 16_000,
        channels: 1,
        bits_per_sample: 16,
        pcm_bytes: 640,
        duration_ms: 20,
        dropped_buffers: 0,
    };
    let json = serde_json::to_string(&meta).expect("serialize AudioSyncMetadata");
    let parsed: AudioSyncMetadata =
        serde_json::from_str(&json).expect("deserialize AudioSyncMetadata");
    assert_eq!(parsed, meta);

    let with_unknown = json.trim_end_matches('}').to_owned() + ",\"unexpected\":1}";
    assert!(
        serde_json::from_str::<AudioSyncMetadata>(&with_unknown).is_err(),
        "AudioSyncMetadata must reject unknown fields"
    );
}

#[test]
fn narration_parses_srt_vtt_whisper_openai_and_whisper_cpp_json() {
    let srt = "\u{FEFF}1\r\n\
        00:00:01,250 --> 00:00:03,500\r\n\
        Opening\r\n\
        inventory now\r\n\
        \r\n\
        2\r\n\
        00:00:04,000 --> 00:00:05,000\r\n\
        \r\n\
        3\r\n\
        00:01:23,450 --> 00:01:26,100\r\n\
        Closing menu\r\n";

    let t_srt = parse_transcript(srt, 1_000, -250).expect("parse SRT via auto-detect");
    assert_eq!(t_srt.schema, NARRATION_SCHEMA);
    assert_eq!(t_srt.source_format, "srt");
    assert_eq!(t_srt.audio_start_trace_ms, 1_000);
    assert_eq!(t_srt.offset_ms, -250);
    assert_eq!(t_srt.segments.len(), 2);
    assert_eq!(t_srt.segments[0].start_ms, 2_000);
    assert_eq!(t_srt.segments[0].end_ms, 4_250);
    assert_eq!(t_srt.segments[0].text, "Opening inventory now");
    assert_eq!(t_srt.segments[1].start_ms, 84_200);
    assert_eq!(t_srt.segments[1].end_ms, 86_850);
    assert_eq!(t_srt.segments[1].text, "Closing menu");
    assert_eq!(
        parse_srt(srt, 1_000, -250).expect("direct parse_srt"),
        t_srt
    );

    let vtt = "WEBVTT - Session narration\n\
        Language: en\n\
        \n\
        NOTE ignore this comment block\n\
        00:00:00.000 --> 00:00:00.500\n\
        ignored\n\
        \n\
        cue-1\n\
        01:23.450 --> 01:26.100 align:start position:10%\n\
        Opening inventory now\n\
        \n\
        00:01:30.000 --> 00:01:32.250 line:0\n\
        Saving game\n";

    let t_vtt = parse_transcript(vtt, 500, 150).expect("parse WebVTT via auto-detect");
    assert_eq!(t_vtt.source_format, "vtt");
    assert_eq!(t_vtt.segments.len(), 2);
    assert_eq!(t_vtt.segments[0].start_ms, 84_100);
    assert_eq!(t_vtt.segments[0].end_ms, 86_750);
    assert_eq!(t_vtt.segments[0].text, "Opening inventory now");
    assert_eq!(t_vtt.segments[1].start_ms, 90_650);
    assert_eq!(t_vtt.segments[1].end_ms, 92_900);
    assert_eq!(t_vtt.segments[1].text, "Saving game");
    assert_eq!(parse_vtt(vtt, 500, 150).expect("direct parse_vtt"), t_vtt);

    let openai_whisper = r#"{
        "text": "Opening inventory now Closing menu",
        "segments": [
            {"id": 1, "start": 5.0, "end": 6.5, "text": "  Closing menu  "},
            {"id": 0, "start": 1.25, "end": 3.5, "text": " Opening inventory now ", "confidence": 0.94},
            {"id": 2, "start": 7.0, "end": 8.0, "text": "   "}
        ]
    }"#;
    let t_openai =
        parse_transcript(openai_whisper, 2_000, -3_500).expect("parse OpenAI Whisper JSON");
    assert_eq!(t_openai.source_format, "whisper_openai");
    assert_eq!(t_openai.segments.len(), 2);
    // 2000 + 1250 - 3500 = -250 -> clamped cleanly at 0; 2000 + 3500 - 3500 = 2000
    assert_eq!(t_openai.segments[0].start_ms, 0);
    assert_eq!(t_openai.segments[0].end_ms, 2_000);
    assert_eq!(t_openai.segments[0].text, "Opening inventory now");
    assert_eq!(t_openai.segments[0].confidence, Some(0.94));
    // 2000 + 5000 - 3500 = 3500; 2000 + 6500 - 3500 = 5000
    assert_eq!(t_openai.segments[1].start_ms, 3_500);
    assert_eq!(t_openai.segments[1].end_ms, 5_000);
    assert_eq!(t_openai.segments[1].text, "Closing menu");
    assert_eq!(
        parse_whisper_json(openai_whisper, 2_000, -3_500).expect("direct openai whisper"),
        t_openai
    );

    let whisper_cpp = r#"{
        "transcription": [
            {"offsets": {"from": 1250, "to": 3500}, "text": " Opening inventory now "},
            {"offsets": {"from": 3800, "to": 4100}, "text": "\n\t"},
            {"offsets": {"from": 5000, "to": 6500}, "text": "Equipping sword"}
        ]
    }"#;
    let t_cpp = parse_transcript(whisper_cpp, 10_000, 250).expect("parse whisper.cpp JSON");
    assert_eq!(t_cpp.source_format, "whisper_cpp");
    assert_eq!(t_cpp.segments.len(), 2);
    assert_eq!(t_cpp.segments[0].start_ms, 11_500);
    assert_eq!(t_cpp.segments[0].end_ms, 13_750);
    assert_eq!(t_cpp.segments[0].text, "Opening inventory now");
    assert_eq!(t_cpp.segments[1].start_ms, 15_250);
    assert_eq!(t_cpp.segments[1].end_ms, 16_750);
    assert_eq!(t_cpp.segments[1].text, "Equipping sword");
    assert_eq!(
        parse_whisper_json(whisper_cpp, 10_000, 250).expect("direct whisper.cpp"),
        t_cpp
    );

    // Native sledgehammer.narration/1 JSON round-trip.
    let native_json = serde_json::to_string_pretty(&t_cpp).expect("serialize native transcript");
    let t_native: NarrationTranscript =
        parse_transcript(&native_json, 0, 0).expect("auto-detect native narration JSON");
    assert_eq!(t_native, t_cpp);
    assert_eq!(
        parse_native_json(&native_json).expect("direct parse_native_json"),
        t_cpp
    );
}

#[test]
fn narration_aligns_with_trace_and_ranks_action_function_above_mainloop() {
    const MAIN_LOOP_RVA: u32 = 0x1000;
    const OPEN_INVENTORY_RVA: u32 = 0x2000;
    const COMBAT_TICK_RVA: u32 = 0x3000;

    let mut windows = Vec::new();
    for i in 0..100u64 {
        let t = i * 100;
        let mut hits = vec![(MAIN_LOOP_RVA, 10)];
        let mut leaf = vec![(MAIN_LOOP_RVA, 8)];

        // open_inventory runs ONLY around t = 5000..6500 ms.
        if (5_000..6_500).contains(&t) {
            hits.push((OPEN_INVENTORY_RVA, 6));
            leaf.push((OPEN_INVENTORY_RVA, 6));
        }

        // combat_tick runs ONLY around t = 1000..2000 ms.
        if (1_000..2_000).contains(&t) {
            hits.push((COMBAT_TICK_RVA, 4));
            leaf.push((COMBAT_TICK_RVA, 4));
        }

        windows.push(Window {
            t,
            samples: 10,
            hits,
            leaf,
        });
    }

    let trace = Trace {
        window_ms: 100,
        exe_sha256: "testsha256".to_owned(),
        windows,
        inputs: Vec::new(),
        events: Vec::new(),
        screenshots: Vec::new(),
        truncated: false,
    };

    let transcript_json = r#"{
        "segments": [
            {"start": 1.0, "end": 2.0, "text": "Fighting guard in courtyard"},
            {"start": 5.0, "end": 6.5, "text": "Opening inventory now"},
            {"start": 7.0, "end": 7.5, "text": "Checking items while menu fades"},
            {"start": 9.0, "end": 9.5, "text": "Walking down road"}
        ]
    }"#;
    let transcript = parse_transcript(transcript_json, 0, 0).expect("parse narration transcript");

    let aligned = align_with_trace(&trace, &transcript, &NarrationCorrelateOptions::default());
    assert_eq!(aligned.len(), 4);

    let inv_seg = &aligned[1];
    assert_eq!(inv_seg.index, 1);
    assert_eq!(inv_seg.audio_start_ms, 5_000);
    assert_eq!(inv_seg.audio_end_ms, 6_500);
    assert_eq!(inv_seg.trace_start_ms, 4_000);
    assert_eq!(inv_seg.trace_end_ms, 8_000);
    assert_eq!(inv_seg.text, "Opening inventory now");
    assert_eq!(inv_seg.matching_windows, 40);

    // OPEN_INVENTORY_RVA has 15/40 = 0.375 segment rate vs 15/100 = 0.15 baseline -> lift +0.225.
    // MAIN_LOOP_RVA has 40/40 = 1.0 segment rate vs 100/100 = 1.0 baseline -> lift 0.0.
    assert!(!inv_seg.top_leaf.is_empty());
    assert_eq!(inv_seg.top_leaf[0].rva, OPEN_INVENTORY_RVA);
    assert!(inv_seg.top_leaf[0].lift > 0.2);
    assert_eq!(inv_seg.top_leaf[0].in_segment_windows, 15);
    assert_eq!(inv_seg.top_leaf[0].in_segment_samples, 90);
    assert!(
        inv_seg
            .top_leaf
            .iter()
            .position(|h| h.rva == OPEN_INVENTORY_RVA)
            < inv_seg.top_leaf.iter().position(|h| h.rva == MAIN_LOOP_RVA),
        "open_inventory must rank above main_loop by lift"
    );

    assert!(!inv_seg.top_stack.is_empty());
    assert_eq!(inv_seg.top_stack[0].rva, OPEN_INVENTORY_RVA);
    assert!(inv_seg.top_stack[0].lift > 0.2);

    // Extract differential trials for "inventory":
    // - Segment 1 ("Opening inventory now") -> positive [4000, 8000)
    // - Segment 2 ("Checking items while menu fades", 7000..7500 -> [6000, 9000)) overlaps positive [4000, 8000) -> excluded!
    // - Segments 0 ([0, 3500)) and 3 ([8000, 11000)) do not overlap [4000, 8000) -> controls!
    let trials = extract_query_trials(&transcript, &["INVENTORY"], 1_000, 1_500);
    assert_eq!(trials.query, "INVENTORY");
    assert_eq!(trials.positive_segments, vec![1]);
    assert_eq!(trials.positive_windows, vec![(4_000, 8_000)]);
    assert_eq!(trials.control_segments, vec![0, 3]);
    assert_eq!(trials.control_windows, vec![(0, 3_500), (8_000, 11_000)]);
}

#[test]
fn wav_and_transcript_parsers_reject_invalid_inputs() {
    assert!(parse_wav_header(&[0u8; 10]).is_err());
    assert!(parse_wav_header(&[0u8; 44]).is_err());
    assert!(parse_transcript("   \n\t ", 0, 0).is_err());
    assert!(parse_transcript("plain prose without timestamps", 0, 0).is_err());
    assert!(parse_transcript("{\"foo\": 1}", 0, 0).is_err());
    assert!(parse_srt("1\nnot-a-timestamp\nhello\n", 0, 0).is_err());
    assert!(parse_vtt("NOT_VTT\n\n00:00:01.000 --> 00:00:02.000\nhi\n", 0, 0).is_err());
}

#[cfg(windows)]
#[test]
fn windows_audio_recorder_handles_invalid_device_and_optional_mic_cleanly() {
    use std::time::{Duration, Instant};

    use sledgehammer_recorder::{AudioError, AudioRecorder};

    let temp = TempDir::new("winmm-smoke");
    let bad_cfg = AudioConfig {
        device_id: Some(999_999),
        ..AudioConfig::default_for(temp.path().join("bad.wav"), "sha", 0)
    };
    match AudioRecorder::start(bad_cfg, None) {
        Err(AudioError::NoInputDevice | AudioError::OpenFailed(_)) => {}
        Err(other) => panic!("unexpected error for invalid device id: {other}"),
        Ok(rec) => {
            let _ = rec.stop();
            panic!("invalid device_id 999_999 must not succeed");
        }
    }
    assert!(
        !temp.path().join("bad.wav").exists(),
        "failed open must not leave dangling WAV file"
    );

    let origin = Instant::now();
    let cfg = AudioConfig::default_for(temp.path().join("mic_smoke.wav"), "deadbeef", 0);
    match AudioRecorder::start(cfg.clone(), Some(origin)) {
        Err(AudioError::NoInputDevice | AudioError::OpenFailed(_)) => {
            // Headless host or privacy-blocked mic: clean error without panic.
        }
        Err(other) => panic!("unexpected audio I/O error: {other}"),
        Ok(rec) => {
            assert!(rec.is_running());
            std::thread::sleep(Duration::from_millis(60));
            let meta = rec.stop();
            assert_eq!(meta.schema, AUDIO_SYNC_SCHEMA);
            assert_eq!(meta.wav_file, "mic_smoke.wav");
            assert_eq!(meta.exe_sha256, "deadbeef");
            assert_eq!(meta.sample_rate_hz, 16_000);
            assert_eq!(meta.channels, 1);
            assert_eq!(meta.bits_per_sample, 16);
            assert!(cfg.wav_path.exists());
            assert!(cfg.sync_path.exists());

            let wav_bytes = fs::read(&cfg.wav_path).expect("read smoke wav");
            let hdr = parse_wav_header(&wav_bytes).expect("parse smoke wav header");
            assert_eq!(u64::from(hdr.data_bytes), meta.pcm_bytes);

            let sidecar_bytes = fs::read_to_string(&cfg.sync_path).expect("read sync json");
            let sidecar: AudioSyncMetadata =
                serde_json::from_str(&sidecar_bytes).expect("parse sync json");
            assert_eq!(sidecar, meta);
        }
    }
}
