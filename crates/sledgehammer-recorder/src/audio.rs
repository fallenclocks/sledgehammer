//! Developer-only synchronized microphone capture and PCM WAV writer.
//!
//! Provides a cross-platform [`WavWriter`] and [`AudioSyncMetadata`] sidecar format for
//! 16 kHz mono 16-bit PCM narration audio, plus a Windows-only [`AudioRecorder`] backed
//! by WinMM (`winmm.dll`) using `CALLBACK_EVENT` and an auto-reset Win32 event so no
//! user callback ever executes on WinMM's audio thread.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Schema identifier for audio synchronization sidecar files.
pub const AUDIO_SYNC_SCHEMA: &str = "sledgehammer.audio-sync/1";

/// Default microphone capture sample rate in Hz (ideal for local speech-to-text).
pub const DEFAULT_SAMPLE_RATE_HZ: u32 = 16_000;

/// Default channel count (mono).
pub const DEFAULT_CHANNELS: u16 = 1;

/// Default sample depth in bits (signed little-endian 16-bit PCM).
pub const DEFAULT_BITS_PER_SAMPLE: u16 = 16;

/// Size in bytes of the canonical RIFF/WAVE PCM header.
pub const RIFF_HEADER_BYTES: usize = 44;

/// Maximum PCM data payload allowed inside a standard 32-bit RIFF/WAVE file.
pub const MAX_RIFF_DATA_BYTES: u64 = (u32::MAX - 44) as u64;

/// Configuration for synchronized microphone capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioConfig {
    /// Output `.wav` file path.
    pub wav_path: PathBuf,
    /// Output `.audio-sync.json` sidecar metadata path.
    pub sync_path: PathBuf,
    /// SHA-256 hex digest of the target game executable.
    pub exe_sha256: String,
    /// Capture sample rate in Hz (defaults to [`DEFAULT_SAMPLE_RATE_HZ`]).
    pub sample_rate_hz: u32,
    /// Fallback trace monotonic timestamp (ms) when `trace_origin` is not supplied.
    pub trace_start_ms: u64,
    /// Optional WinMM wave-in device index (`None` selects `WAVE_MAPPER`).
    pub device_id: Option<u32>,
}

impl AudioConfig {
    /// Builds a default 16 kHz mono PCM configuration deriving `sync_path` beside `wav_path`.
    #[must_use]
    pub fn default_for(
        wav_path: impl Into<PathBuf>,
        exe_sha256: impl Into<String>,
        trace_start_ms: u64,
    ) -> Self {
        let wav_path = wav_path.into();
        let sync_path = default_sync_path(&wav_path);
        Self {
            wav_path,
            sync_path,
            exe_sha256: exe_sha256.into(),
            sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
            trace_start_ms,
            device_id: None,
        }
    }
}

fn default_sync_path(wav_path: &Path) -> PathBuf {
    if wav_path.file_name().is_some() {
        wav_path.with_extension("audio-sync.json")
    } else {
        PathBuf::from("audio.audio-sync.json")
    }
}

/// Sidecar synchronization metadata tying a recorded WAV file to a `.shtrace` timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudioSyncMetadata {
    /// Schema identifier ([`AUDIO_SYNC_SCHEMA`]).
    pub schema: String,
    /// Basename of the WAV file so moving the recording folder preserves relative paths.
    pub wav_file: String,
    /// SHA-256 hex digest of the recorded game executable.
    pub exe_sha256: String,
    /// Exact monotonic trace timestamp (ms) when audio capture began.
    pub trace_start_ms: u64,
    /// Audio sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Channel count (1 for mono).
    pub channels: u16,
    /// Sample width in bits (16 for signed PCM16).
    pub bits_per_sample: u16,
    /// Total PCM payload bytes written to the WAV data chunk.
    pub pcm_bytes: u64,
    /// Audio duration in milliseconds derived from `pcm_bytes` and format parameters.
    pub duration_ms: u64,
    /// Number of input buffers dropped due to queue failure or RIFF size limit.
    pub dropped_buffers: u64,
}

/// Errors produced by audio capture or WAV writing.
#[derive(Debug)]
pub enum AudioError {
    /// No audio input device is available on the host.
    NoInputDevice,
    /// Opening or configuring the audio capture device failed.
    OpenFailed(String),
    /// Underlying filesystem or stream I/O failure.
    Io(io::Error),
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoInputDevice => write!(f, "no audio input device available"),
            Self::OpenFailed(msg) => write!(f, "audio capture open failed: {msg}"),
            Self::Io(err) => write!(f, "audio I/O error: {err}"),
        }
    }
}

impl std::error::Error for AudioError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::NoInputDevice | Self::OpenFailed(_) => None,
        }
    }
}

impl From<io::Error> for AudioError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parsed fields from a RIFF/WAVE PCM header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WavHeaderInfo {
    /// RIFF chunk payload size (`file_size - 8`, or `36 + data_bytes` for canonical PCM).
    pub riff_size: u32,
    /// Wave format tag (`1` for uncompressed PCM).
    pub audio_format: u16,
    /// Number of audio channels.
    pub channels: u16,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Average bytes per second.
    pub byte_rate: u32,
    /// Frame size in bytes (`channels * bits_per_sample / 8`).
    pub block_align: u16,
    /// Bits per sample.
    pub bits_per_sample: u16,
    /// Payload size of the `data` chunk in bytes.
    pub data_bytes: u32,
    /// Derived duration in milliseconds.
    pub duration_ms: u64,
}

/// Parses and validates a RIFF/WAVE PCM header from a byte slice.
///
/// Accepts either a complete WAV file or just its leading header chunk bytes through the
/// `data` chunk header (`>= 44` bytes).
///
/// # Errors
/// Returns an error if the buffer is not a valid PCM RIFF/WAVE header.
pub fn parse_wav_header(bytes: &[u8]) -> Result<WavHeaderInfo, String> {
    if bytes.len() < RIFF_HEADER_BYTES {
        return Err(format!(
            "WAV buffer too short: {} bytes (expected at least {RIFF_HEADER_BYTES})",
            bytes.len()
        ));
    }
    if &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("not a RIFF/WAVE file".to_owned());
    }
    let riff_size = read_u32_le(bytes, 4)?;

    let mut fmt_fields: Option<(u16, u16, u32, u32, u16, u16)> = None;
    let mut data_bytes: Option<u32> = None;
    let mut offset = 12usize;

    while offset + 8 <= bytes.len() {
        let id = &bytes[offset..offset + 4];
        let chunk_size = read_u32_le(bytes, offset + 4)?;
        let payload_start = offset + 8;

        if id == b"fmt " {
            if chunk_size < 16 || payload_start + 16 > bytes.len() {
                return Err("truncated WAV 'fmt ' chunk".to_owned());
            }
            let audio_format = read_u16_le(bytes, payload_start)?;
            let channels = read_u16_le(bytes, payload_start + 2)?;
            let sample_rate_hz = read_u32_le(bytes, payload_start + 4)?;
            let byte_rate = read_u32_le(bytes, payload_start + 8)?;
            let block_align = read_u16_le(bytes, payload_start + 12)?;
            let bits_per_sample = read_u16_le(bytes, payload_start + 14)?;
            fmt_fields = Some((
                audio_format,
                channels,
                sample_rate_hz,
                byte_rate,
                block_align,
                bits_per_sample,
            ));
        } else if id == b"data" {
            data_bytes = Some(chunk_size);
            break;
        }

        let padded = (chunk_size as usize).saturating_add(usize::from((chunk_size & 1) != 0));
        match payload_start.checked_add(padded) {
            Some(next) if next > offset => offset = next,
            _ => break,
        }
    }

    let (audio_format, channels, sample_rate_hz, byte_rate, block_align, bits_per_sample) =
        fmt_fields.ok_or_else(|| "missing WAV 'fmt ' chunk".to_owned())?;
    let data_bytes = data_bytes.ok_or_else(|| "missing WAV 'data' chunk".to_owned())?;

    if audio_format != 1 {
        return Err(format!(
            "unsupported WAV format {audio_format}: expected PCM (1)"
        ));
    }
    if channels == 0 || sample_rate_hz == 0 || bits_per_sample == 0 || bits_per_sample % 8 != 0 {
        return Err("invalid WAV stream parameters".to_owned());
    }

    let duration_ms = pcm_duration_ms(
        u64::from(data_bytes),
        sample_rate_hz,
        channels,
        bits_per_sample,
    );
    Ok(WavHeaderInfo {
        riff_size,
        audio_format,
        channels,
        sample_rate_hz,
        byte_rate,
        block_align,
        bits_per_sample,
        data_bytes,
        duration_ms,
    })
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, String> {
    bytes
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| format!("unexpected EOF reading u16 at offset {offset}"))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| format!("unexpected EOF reading u32 at offset {offset}"))
}

/// Computes PCM audio duration in milliseconds from byte count and format metadata.
#[must_use]
pub fn pcm_duration_ms(
    pcm_bytes: u64,
    sample_rate_hz: u32,
    channels: u16,
    bits_per_sample: u16,
) -> u64 {
    let bytes_per_sample = u128::from(bits_per_sample / 8);
    let bytes_per_sec = u128::from(sample_rate_hz) * u128::from(channels) * bytes_per_sample;
    if bytes_per_sec == 0 {
        return 0;
    }
    let ms = (u128::from(pcm_bytes) * 1000) / bytes_per_sec;
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// Streaming RIFF/WAVE PCM writer that patches chunk sizes on [`WavWriter::finish`] and
/// best-effort on [`Drop`].
#[derive(Debug)]
pub struct WavWriter<W: Write + Seek = BufWriter<File>> {
    out: W,
    header_offset: u64,
    sample_rate_hz: u32,
    channels: u16,
    bits_per_sample: u16,
    block_align: u16,
    data_bytes: u64,
    finished: bool,
}

impl WavWriter<BufWriter<File>> {
    /// Creates a new WAV file at `path` (creating parent directories if needed) and writes
    /// the 44-byte RIFF/WAVE header placeholder.
    ///
    /// # Errors
    /// Returns an I/O error if parameters are invalid or the file cannot be created/written.
    pub fn create(
        path: impl AsRef<Path>,
        sample_rate_hz: u32,
        channels: u16,
        bits_per_sample: u16,
    ) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let file = File::create(path)?;
        Self::new(
            BufWriter::new(file),
            sample_rate_hz,
            channels,
            bits_per_sample,
        )
    }

    /// Creates a 16-bit mono PCM WAV file at `path` with the given `sample_rate_hz`.
    ///
    /// # Errors
    /// Returns an I/O error if `sample_rate_hz` is zero or the file cannot be created.
    pub fn create_pcm16_mono(path: impl AsRef<Path>, sample_rate_hz: u32) -> io::Result<Self> {
        Self::create(
            path,
            sample_rate_hz,
            DEFAULT_CHANNELS,
            DEFAULT_BITS_PER_SAMPLE,
        )
    }
}

impl<W: Write + Seek> WavWriter<W> {
    /// Wraps any seekable writer and writes the 44-byte RIFF/WAVE header placeholder.
    ///
    /// # Errors
    /// Returns an error if the format parameters are invalid or writing the header fails.
    pub fn new(
        mut out: W,
        sample_rate_hz: u32,
        channels: u16,
        bits_per_sample: u16,
    ) -> io::Result<Self> {
        if sample_rate_hz == 0
            || channels == 0
            || bits_per_sample == 0
            || !bits_per_sample.is_multiple_of(8)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WAV sample_rate_hz, channels, and byte-aligned bits_per_sample must be non-zero",
            ));
        }
        let block_align = channels.checked_mul(bits_per_sample / 8).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "WAV block_align overflow")
        })?;
        let byte_rate = sample_rate_hz
            .checked_mul(u32::from(block_align))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WAV byte_rate overflow"))?;

        let header_offset = out.stream_position()?;
        let header = build_wav_header(
            sample_rate_hz,
            channels,
            bits_per_sample,
            block_align,
            byte_rate,
            0,
        );
        out.write_all(&header)?;

        Ok(Self {
            out,
            header_offset,
            sample_rate_hz,
            channels,
            bits_per_sample,
            block_align,
            data_bytes: 0,
            finished: false,
        })
    }

    /// Appends raw little-endian PCM bytes up to the 32-bit RIFF size cap (`u32::MAX - 44`),
    /// returning how many bytes were written.
    ///
    /// # Errors
    /// Returns an I/O error if writing fails.
    pub fn write_pcm_bytes(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = MAX_RIFF_DATA_BYTES.saturating_sub(self.data_bytes);
        let remaining_usize = usize::try_from(remaining).unwrap_or(usize::MAX);
        if remaining_usize == 0 || bytes.is_empty() {
            return Ok(0);
        }
        let to_write = if bytes.len() > remaining_usize {
            let align = usize::from(self.block_align.max(1));
            (remaining_usize / align) * align
        } else {
            bytes.len()
        };
        if to_write == 0 {
            return Ok(0);
        }
        self.out.write_all(&bytes[..to_write])?;
        self.data_bytes = self.data_bytes.saturating_add(to_write as u64);
        Ok(to_write)
    }

    /// Appends signed 16-bit PCM samples as little-endian frames up to the RIFF size cap,
    /// returning how many samples were written.
    ///
    /// # Errors
    /// Returns an error if `bits_per_sample != 16` or writing fails.
    pub fn write_i16_samples(&mut self, samples: &[i16]) -> io::Result<usize> {
        if self.bits_per_sample != 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_i16_samples requires 16-bit PCM",
            ));
        }
        let remaining_bytes = MAX_RIFF_DATA_BYTES.saturating_sub(self.data_bytes);
        let remaining_usize = usize::try_from(remaining_bytes).unwrap_or(usize::MAX);
        let writable = if samples.len().saturating_mul(2) > remaining_usize {
            let align = usize::from(self.block_align.max(2));
            ((remaining_usize / align) * align) / 2
        } else {
            samples.len()
        };
        if writable == 0 {
            return Ok(0);
        }

        let mut scratch = [0u8; 4096];
        let mut written = 0usize;
        for chunk in samples[..writable].chunks(scratch.len() / 2) {
            let byte_len = chunk.len() * 2;
            for (dst, &sample) in scratch[..byte_len]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .zip(chunk.iter())
            {
                dst.copy_from_slice(&sample.to_le_bytes());
            }
            self.out.write_all(&scratch[..byte_len])?;
            self.data_bytes = self.data_bytes.saturating_add(byte_len as u64);
            written += chunk.len();
        }
        Ok(written)
    }

    /// Total PCM payload bytes written so far.
    #[must_use]
    pub const fn pcm_bytes(&self) -> u64 {
        self.data_bytes
    }

    /// Duration in milliseconds of the PCM audio written so far.
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        pcm_duration_ms(
            self.data_bytes,
            self.sample_rate_hz,
            self.channels,
            self.bits_per_sample,
        )
    }

    /// `true` once further PCM writes would exceed the 32-bit RIFF container limit.
    #[must_use]
    pub const fn is_capped(&self) -> bool {
        self.data_bytes >= MAX_RIFF_DATA_BYTES
    }

    /// Configured sample rate in Hz.
    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Configured channel count.
    #[must_use]
    pub const fn channels(&self) -> u16 {
        self.channels
    }

    /// Configured sample width in bits.
    #[must_use]
    pub const fn bits_per_sample(&self) -> u16 {
        self.bits_per_sample
    }

    /// Patches the RIFF and `data` chunk sizes in the header, flushes, and returns total
    /// PCM payload bytes written.
    ///
    /// # Errors
    /// Returns an I/O error if seeking, patching the header, or flushing fails.
    pub fn finish(mut self) -> io::Result<u64> {
        self.finalize_header()?;
        Ok(self.data_bytes)
    }

    fn finalize_header(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.checkpoint_header()?;
        self.finished = true;
        Ok(())
    }

    /// Publishes the current PCM length and restores the append position.
    ///
    /// # Errors
    /// On seek, write or flush failure, stop appending to this writer.
    pub fn checkpoint_header(&mut self) -> io::Result<()> {
        let data_size = u32::try_from(self.data_bytes).unwrap_or(u32::MAX - 44);
        let riff_size = 36u32.saturating_add(data_size);
        self.out.flush()?;
        self.out.seek(SeekFrom::Start(self.header_offset + 4))?;
        self.out.write_all(&riff_size.to_le_bytes())?;
        self.out.seek(SeekFrom::Start(self.header_offset + 40))?;
        self.out.write_all(&data_size.to_le_bytes())?;
        self.out
            .seek(SeekFrom::Start(self.header_offset + 44 + self.data_bytes))?;
        self.out.flush()?;
        Ok(())
    }
}

impl<W: Write + Seek> Drop for WavWriter<W> {
    fn drop(&mut self) {
        let _ = self.finalize_header();
    }
}

fn build_wav_header(
    sample_rate_hz: u32,
    channels: u16,
    bits_per_sample: u16,
    block_align: u16,
    byte_rate: u32,
    data_bytes: u32,
) -> [u8; RIFF_HEADER_BYTES] {
    let riff_size = 36u32.saturating_add(data_bytes);
    let mut hdr = [0u8; RIFF_HEADER_BYTES];
    hdr[0..4].copy_from_slice(b"RIFF");
    hdr[4..8].copy_from_slice(&riff_size.to_le_bytes());
    hdr[8..12].copy_from_slice(b"WAVE");
    hdr[12..16].copy_from_slice(b"fmt ");
    hdr[16..20].copy_from_slice(&16u32.to_le_bytes());
    hdr[20..22].copy_from_slice(&1u16.to_le_bytes());
    hdr[22..24].copy_from_slice(&channels.to_le_bytes());
    hdr[24..28].copy_from_slice(&sample_rate_hz.to_le_bytes());
    hdr[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    hdr[32..34].copy_from_slice(&block_align.to_le_bytes());
    hdr[34..36].copy_from_slice(&bits_per_sample.to_le_bytes());
    hdr[36..40].copy_from_slice(b"data");
    hdr[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    hdr
}

#[cfg(windows)]
fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let mut tmp_name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing sync file name"))?;
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    let write_res = (|| -> io::Result<()> {
        let file = File::create(&tmp)?;
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, value).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        let inner = writer.into_inner().map_err(|e| e.into_error())?;
        inner.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(windows)]
fn wav_basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod winmm {
    use std::ffi::c_void;
    use std::io;
    use std::mem::ManuallyDrop;
    use std::ptr::{addr_of, addr_of_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

    pub type HWaveIn = *mut c_void;
    pub type MmResult = u32;

    pub const MMSYSERR_NOERROR: MmResult = 0;
    pub const WAVE_MAPPER: u32 = u32::MAX;
    pub const CALLBACK_EVENT: u32 = 0x0005_0000;
    pub const WAVE_FORMAT_PCM: u16 = 1;
    pub const WHDR_DONE: u32 = 0x0000_0001;

    #[repr(C, packed(1))]
    #[derive(Clone, Copy)]
    pub struct WaveFormatEx {
        pub w_format_tag: u16,
        pub n_channels: u16,
        pub n_samples_per_sec: u32,
        pub n_avg_bytes_per_sec: u32,
        pub n_block_align: u16,
        pub w_bits_per_sample: u16,
        pub cb_size: u16,
    }

    #[repr(C, packed(1))]
    #[derive(Clone, Copy)]
    pub struct WaveHdr {
        pub lp_data: *mut u8,
        pub dw_buffer_length: u32,
        pub dw_bytes_recorded: u32,
        pub dw_user: usize,
        pub dw_flags: u32,
        pub dw_loops: u32,
        pub lp_next: *mut WaveHdr,
        pub reserved: usize,
    }

    impl WaveHdr {
        fn zeroed() -> Self {
            Self {
                lp_data: std::ptr::null_mut(),
                dw_buffer_length: 0,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: std::ptr::null_mut(),
                reserved: 0,
            }
        }
    }

    #[link(name = "winmm")]
    extern "system" {
        pub fn waveInGetNumDevs() -> u32;
        pub fn waveInOpen(
            phwi: *mut HWaveIn,
            u_device_id: u32,
            pwfx: *const WaveFormatEx,
            dw_callback: usize,
            dw_instance: usize,
            fdw_open: u32,
        ) -> MmResult;
        pub fn waveInPrepareHeader(hwi: HWaveIn, pwh: *mut WaveHdr, cbwh: u32) -> MmResult;
        pub fn waveInAddBuffer(hwi: HWaveIn, pwh: *mut WaveHdr, cbwh: u32) -> MmResult;
        pub fn waveInStart(hwi: HWaveIn) -> MmResult;
        pub fn waveInStop(hwi: HWaveIn) -> MmResult;
        pub fn waveInReset(hwi: HWaveIn) -> MmResult;
        pub fn waveInUnprepareHeader(hwi: HWaveIn, pwh: *mut WaveHdr, cbwh: u32) -> MmResult;
        pub fn waveInClose(hwi: HWaveIn) -> MmResult;
    }

    pub const WAVE_HDR_SIZE: u32 = std::mem::size_of::<WaveHdr>() as u32;

    /// Owned Win32 auto-reset event handle closed on drop.
    pub struct EventHandle(HANDLE);

    // SAFETY: Win32 Event kernel handles may be waited on, signaled, and closed from any thread.
    unsafe impl Send for EventHandle {}
    // SAFETY: Win32 Event kernel handles are synchronized kernel objects safe to share via Arc.
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        pub fn create_auto_reset() -> io::Result<Self> {
            // SAFETY: Passing null security attributes and name creates an unnamed auto-reset
            // event initially unsignaled; the returned handle is checked for null.
            let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(handle))
        }

        pub fn raw_callback_arg(&self) -> usize {
            self.0 as usize
        }

        pub fn signal(&self) {
            // SAFETY: `self.0` is a valid event handle alive for the lifetime of `self`.
            let _ = unsafe { SetEvent(self.0) };
        }

        pub fn wait_ms(&self, timeout_ms: u32) {
            // SAFETY: `self.0` is a valid event handle alive for the lifetime of `self`.
            let _ = unsafe { WaitForSingleObject(self.0, timeout_ms) };
        }
    }

    impl Drop for EventHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is uniquely owned by `EventHandle` and closed once on drop.
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Heap-stable WinMM PCM capture buffer + header pair.
    pub struct CaptureBuffer {
        hdr: *mut WaveHdr,
        data: ManuallyDrop<Box<[u8]>>,
        prepared: bool,
        queued: bool,
    }

    // SAFETY: Each `CaptureBuffer` is exclusively owned by a single thread at a time;
    // its heap allocations (`hdr` and `data`) remain at fixed addresses across moves.
    unsafe impl Send for CaptureBuffer {}

    impl CaptureBuffer {
        pub fn new(bytes: usize) -> Self {
            let mut data = vec![0u8; bytes.max(2)].into_boxed_slice();
            let mut hdr = WaveHdr::zeroed();
            hdr.lp_data = data.as_mut_ptr();
            hdr.dw_buffer_length = u32::try_from(data.len()).unwrap_or(u32::MAX);
            Self {
                hdr: Box::into_raw(Box::new(hdr)),
                data: ManuallyDrop::new(data),
                prepared: false,
                queued: false,
            }
        }

        pub fn prepare(&mut self, hwi: HWaveIn) -> MmResult {
            // SAFETY: `self.hdr` points to a valid initialized `WaveHdr` whose `lp_data`
            // points into `self.data` for `dw_buffer_length` bytes; both outlive preparation.
            let mmr = unsafe { waveInPrepareHeader(hwi, self.hdr, WAVE_HDR_SIZE) };
            if mmr == MMSYSERR_NOERROR {
                self.prepared = true;
            }
            mmr
        }

        pub fn queue(&mut self, hwi: HWaveIn) -> MmResult {
            if !self.prepared || self.queued {
                return MMSYSERR_NOERROR;
            }
            // SAFETY: `self.hdr` is valid, prepared, and not currently queued in WinMM.
            // Unaligned field writes respect `packed(1)` layout without creating references.
            let mmr = unsafe {
                addr_of_mut!((*self.hdr).dw_bytes_recorded).write_unaligned(0);
                let flags = addr_of!((*self.hdr).dw_flags).read_unaligned() & !WHDR_DONE;
                addr_of_mut!((*self.hdr).dw_flags).write_unaligned(flags);
                waveInAddBuffer(hwi, self.hdr, WAVE_HDR_SIZE)
            };
            self.queued = mmr == MMSYSERR_NOERROR;
            mmr
        }

        pub fn is_done(&self) -> bool {
            // SAFETY: `self.hdr` is valid for the lifetime of `CaptureBuffer`; unaligned read
            // inspects `dw_flags` without taking a reference to a packed field.
            let flags = unsafe { addr_of!((*self.hdr).dw_flags).read_unaligned() };
            (flags & WHDR_DONE) != 0
        }

        pub fn recorded_bytes(&self) -> &[u8] {
            // SAFETY: Called only when buffer is completed (`WHDR_DONE` and no longer queued),
            // so WinMM is no longer writing into `self.data`.
            let n = unsafe { addr_of!((*self.hdr).dw_bytes_recorded).read_unaligned() } as usize;
            &self.data[..n.min(self.data.len())]
        }

        pub fn unprepare(&mut self, hwi: HWaveIn) -> MmResult {
            if !self.prepared {
                return MMSYSERR_NOERROR;
            }
            // SAFETY: `self.hdr` was prepared on `hwi` and all queued buffers were stopped/reset.
            let mmr = unsafe { waveInUnprepareHeader(hwi, self.hdr, WAVE_HDR_SIZE) };
            if mmr == MMSYSERR_NOERROR {
                self.prepared = false;
                self.queued = false;
            }
            mmr
        }
    }

    impl Drop for CaptureBuffer {
        fn drop(&mut self) {
            if self.prepared {
                // Intentionally leak `self.hdr` and `self.data` when unprepare failed so
                // WinMM / the audio driver can never suffer a use-after-free.
                self.hdr = std::ptr::null_mut();
                return;
            }
            if !self.hdr.is_null() {
                // SAFETY: `self.hdr` was allocated with `Box::into_raw` and `self.prepared`
                // is `false`, so WinMM no longer holds references to `hdr` or `data`.
                drop(unsafe { Box::from_raw(self.hdr) });
                self.hdr = std::ptr::null_mut();
            }
            // SAFETY: `self.prepared` is `false` and `self.data` is dropped once here.
            unsafe {
                ManuallyDrop::drop(&mut self.data);
            }
        }
    }

    /// Owned `HWAVEIN` session with RAII cleanup of device and buffers.
    pub struct WaveInSession {
        hwi: HWaveIn,
        buffers: Vec<CaptureBuffer>,
        started: bool,
    }

    // SAFETY: `WaveInSession` uniquely owns `hwi` and `buffers` and is moved once to the
    // dedicated capture worker thread.
    unsafe impl Send for WaveInSession {}

    impl WaveInSession {
        pub fn open(
            device_id: u32,
            sample_rate_hz: u32,
            channels: u16,
            bits_per_sample: u16,
            event: &EventHandle,
            buffer_count: usize,
            buffer_bytes: usize,
        ) -> Result<Self, super::AudioError> {
            // SAFETY: Pure WinMM query returning count of waveform-audio input devices.
            if unsafe { waveInGetNumDevs() } == 0 {
                return Err(super::AudioError::NoInputDevice);
            }
            let block_align = channels * (bits_per_sample / 8);
            let fmt = WaveFormatEx {
                w_format_tag: WAVE_FORMAT_PCM,
                n_channels: channels,
                n_samples_per_sec: sample_rate_hz,
                n_avg_bytes_per_sec: sample_rate_hz.saturating_mul(u32::from(block_align)),
                n_block_align: block_align,
                w_bits_per_sample: bits_per_sample,
                cb_size: 0,
            };
            let mut hwi: HWaveIn = std::ptr::null_mut();
            // SAFETY: `hwi` receives the opened handle, `fmt` is a valid initialized `WaveFormatEx`,
            // and `event.raw_callback_arg()` is a valid Win32 event handle kept alive across capture.
            let mmr = unsafe {
                waveInOpen(
                    &raw mut hwi,
                    device_id,
                    &raw const fmt,
                    event.raw_callback_arg(),
                    0,
                    CALLBACK_EVENT,
                )
            };
            if mmr != MMSYSERR_NOERROR || hwi.is_null() {
                return Err(super::AudioError::OpenFailed(format!(
                    "waveInOpen failed (MMRESULT {mmr})"
                )));
            }

            let mut session = Self {
                hwi,
                buffers: (0..buffer_count)
                    .map(|_| CaptureBuffer::new(buffer_bytes))
                    .collect(),
                started: false,
            };

            for (idx, buf) in session.buffers.iter_mut().enumerate() {
                let mmr = buf.prepare(session.hwi);
                if mmr != MMSYSERR_NOERROR {
                    return Err(super::AudioError::OpenFailed(format!(
                        "waveInPrepareHeader[{idx}] failed (MMRESULT {mmr})"
                    )));
                }
                let mmr = buf.queue(session.hwi);
                if mmr != MMSYSERR_NOERROR {
                    return Err(super::AudioError::OpenFailed(format!(
                        "waveInAddBuffer[{idx}] failed (MMRESULT {mmr})"
                    )));
                }
            }

            Ok(session)
        }

        pub fn start(&mut self) -> Result<(), super::AudioError> {
            // SAFETY: `self.hwi` is open with all buffers prepared and queued.
            let mmr = unsafe { waveInStart(self.hwi) };
            if mmr != MMSYSERR_NOERROR {
                return Err(super::AudioError::OpenFailed(format!(
                    "waveInStart failed (MMRESULT {mmr})"
                )));
            }
            self.started = true;
            Ok(())
        }

        pub fn drain_ready(
            &mut self,
            next_idx: &mut usize,
            mut on_bytes: impl FnMut(&[u8]),
        ) -> u64 {
            let mut dropped = 0u64;
            let len = self.buffers.len();
            if len == 0 {
                return 0;
            }

            let mut skipped = 0usize;
            while skipped < len && !self.buffers[*next_idx % len].queued {
                *next_idx = (*next_idx + 1) % len;
                skipped += 1;
            }

            let start = *next_idx % len;
            for offset in 0..len {
                let idx = (start + offset) % len;
                if !self.buffers[idx].queued || !self.buffers[idx].is_done() {
                    continue;
                }
                self.buffers[idx].queued = false;
                let data = self.buffers[idx].recorded_bytes();
                if !data.is_empty() {
                    on_bytes(data);
                }
                if self.buffers[idx].queue(self.hwi) != MMSYSERR_NOERROR {
                    dropped = dropped.saturating_add(1);
                }
                if idx == *next_idx % len {
                    *next_idx = (idx + 1) % len;
                }
            }

            let retry_start = *next_idx % len;
            for offset in 0..len {
                let idx = (retry_start + offset) % len;
                if self.buffers[idx].prepared && !self.buffers[idx].queued {
                    let _ = self.buffers[idx].queue(self.hwi);
                }
            }

            dropped
        }

        pub fn stop_and_drain_all(&mut self, next_idx: usize, mut on_bytes: impl FnMut(&[u8])) {
            if self.hwi.is_null() {
                return;
            }
            if self.started {
                // SAFETY: `self.hwi` is an open wave-in device.
                let _ = unsafe { waveInStop(self.hwi) };
                self.started = false;
            }
            // SAFETY: `waveInReset` marks all queued buffers as done and returns ownership to us.
            let reset_ok = unsafe { waveInReset(self.hwi) } == MMSYSERR_NOERROR;

            let len = self.buffers.len();
            for offset in 0..len {
                let idx = (next_idx + offset) % len;
                if self.buffers[idx].queued && self.buffers[idx].is_done() {
                    self.buffers[idx].queued = false;
                    let data = self.buffers[idx].recorded_bytes();
                    if !data.is_empty() {
                        on_bytes(data);
                    }
                } else if reset_ok && self.buffers[idx].queued {
                    self.buffers[idx].queued = false;
                }
            }

            let mut any_prepared = false;
            for buf in &mut self.buffers {
                if buf.unprepare(self.hwi) != MMSYSERR_NOERROR {
                    any_prepared = true;
                }
            }

            // SAFETY: All buffers were reset/unprepared; closing `self.hwi` releases the device.
            let close_mmr = unsafe { waveInClose(self.hwi) };
            if close_mmr != MMSYSERR_NOERROR && any_prepared {
                // SAFETY: `self.hwi` is still open after `waveInClose` returned an error.
                let _ = unsafe { waveInReset(self.hwi) };
                for buf in &mut self.buffers {
                    let _ = buf.unprepare(self.hwi);
                }
                // SAFETY: Final close attempt on `self.hwi`; any buffer still `prepared` is
                // intentionally leaked in `CaptureBuffer::drop`.
                let _ = unsafe { waveInClose(self.hwi) };
            }
            self.hwi = std::ptr::null_mut();
        }
    }

    impl Drop for WaveInSession {
        fn drop(&mut self) {
            if !self.hwi.is_null() {
                self.stop_and_drain_all(0, |_| {});
            }
        }
    }
}

/// A meter of *written* PCM. The monitor receives no samples and cannot open a microphone.
#[cfg(any(windows, test))]
#[derive(Default)]
struct Signal {
    latest: AtomicU32,
    peak: AtomicU32,
    last_buffer: AtomicU64,
    last_sound: AtomicU64,
    interrupted: AtomicBool,
    dropped: AtomicU64,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct MicReading {
    pub(crate) state: &'static str,
    db: i32,
    quiet_s: u64,
    pub(crate) heard: bool,
    pub(crate) interrupted: bool,
    dropped: u64,
}

#[cfg(any(windows, test))]
impl Signal {
    // About -51 dBFS. This indicates input energy and cannot identify speech.
    const AUDIBLE: u32 = 96;
    const STALL_MS: u64 = 3000;

    fn written(&self, pcm: &[u8], ms: u64) {
        if pcm.len() < 2 {
            return;
        }
        // Count a missing feed even when it resumes between display updates.
        // Receiving quiet PCM at the normal cadence is a healthy connection.
        if ms.saturating_sub(self.last_buffer.load(Ordering::Relaxed)) >= Self::STALL_MS {
            self.interrupted.store(true, Ordering::Relaxed);
        }
        let level = rms(pcm);
        self.latest.store(level, Ordering::Relaxed);
        self.peak.fetch_max(level, Ordering::Relaxed);
        if level >= Self::AUDIBLE {
            self.last_sound.store(ms.max(1), Ordering::Relaxed);
        }
        self.last_buffer.store(ms.max(1), Ordering::Release);
    }

    fn reading(&self, ms: u64, running: bool) -> MicReading {
        let last = self.last_buffer.load(Ordering::Acquire);
        let sound = self.last_sound.load(Ordering::Relaxed);
        let quiet_s = ms.saturating_sub(sound) / 1000;
        let peak = self.peak.swap(0, Ordering::Relaxed);
        let late = ms.saturating_sub(last) >= Self::STALL_MS;
        let state = if !running {
            "stopped"
        } else if late {
            "no_data"
        } else if last == 0 {
            "starting"
        } else if quiet_s >= 8 {
            "quiet"
        } else if peak >= Self::AUDIBLE {
            "signal"
        } else {
            "listening"
        };
        MicReading {
            state,
            db: if peak == 0 {
                -96
            } else {
                (20.0 * (f64::from(peak) / 32768.0).log10()).round() as i32
            },
            quiet_s,
            heard: sound != 0,
            interrupted: late || self.interrupted.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Synchronized Windows microphone recorder writing 16-bit PCM WAV audio and an atomic
/// `sledgehammer.audio-sync/1` JSON sidecar.
#[cfg(windows)]
pub struct AudioRecorder {
    cfg: AudioConfig,
    actual_trace_start_ms: u64,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    event: std::sync::Arc<winmm::EventHandle>,
    signal: std::sync::Arc<Signal>,
    meter_start: std::time::Instant,
    thread: Option<std::thread::JoinHandle<AudioSyncMetadata>>,
}

#[cfg(windows)]
impl AudioRecorder {
    /// Number of pre-allocated 100 ms PCM buffers queued on the WinMM capture device.
    const BUFFER_COUNT: usize = 4;

    /// Opens the configured Windows microphone input device, starts capture, and spawns a
    /// dedicated event-driven worker thread to write PCM frames to `cfg.wav_path`.
    ///
    /// If `trace_origin` is `Some(t0)`, the sidecar `trace_start_ms` is recorded at the
    /// exact instant `waveInStart` succeeds.
    ///
    /// # Errors
    /// Returns [`AudioError::NoInputDevice`] when no capture device exists,
    /// [`AudioError::OpenFailed`] if WinMM rejects the format/device, or
    /// [`AudioError::Io`] if creating the WAV file or worker thread fails.
    pub fn start(
        cfg: AudioConfig,
        trace_origin: Option<std::time::Instant>,
    ) -> Result<Self, AudioError> {
        if cfg.sample_rate_hz == 0 {
            return Err(AudioError::OpenFailed(
                "sample_rate_hz must be non-zero".to_owned(),
            ));
        }
        let event = std::sync::Arc::new(winmm::EventHandle::create_auto_reset()?);
        let device_id = cfg.device_id.unwrap_or(winmm::WAVE_MAPPER);
        let buffer_bytes = ((cfg.sample_rate_hz as usize / 10).max(1)) * 2;

        let mut session = winmm::WaveInSession::open(
            device_id,
            cfg.sample_rate_hz,
            DEFAULT_CHANNELS,
            DEFAULT_BITS_PER_SAMPLE,
            &event,
            Self::BUFFER_COUNT,
            buffer_bytes,
        )?;
        let wav = WavWriter::create_pcm16_mono(&cfg.wav_path, cfg.sample_rate_hz)?;

        if let Err(err) = session.start() {
            drop(wav);
            let _ = fs::remove_file(&cfg.wav_path);
            return Err(err);
        }
        let actual_trace_start_ms = trace_origin.map_or(cfg.trace_start_ms, |t0| {
            u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
        });

        write_json_atomic(
            &cfg.sync_path,
            &capture_metadata(&cfg, actual_trace_start_ms, 0, 0),
        )?;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::clone(&stop);
        let event_ref = std::sync::Arc::clone(&event);
        let worker_cfg = cfg.clone();
        let signal = std::sync::Arc::new(Signal::default());
        let meter_start = std::time::Instant::now();
        let meter = std::sync::Arc::clone(&signal);

        let thread = match std::thread::Builder::new()
            .name("sledgehammer-audio".into())
            .spawn(move || {
                capture_worker(
                    session,
                    wav,
                    worker_cfg,
                    actual_trace_start_ms,
                    stop_flag,
                    event_ref,
                    (&meter, meter_start),
                )
            }) {
            Ok(handle) => handle,
            Err(err) => {
                let _ = fs::remove_file(&cfg.wav_path);
                let _ = fs::remove_file(&cfg.sync_path);
                return Err(err.into());
            }
        };

        Ok(Self {
            cfg,
            actual_trace_start_ms,
            stop,
            event,
            signal,
            meter_start,
            thread: Some(thread),
        })
    }

    /// `true` while the background capture worker thread is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// How loud the last tenth of a second was, from 0 to 32767.
    #[must_use]
    pub fn loudness(&self) -> u32 {
        let latest = self.signal.last_buffer.load(Ordering::Acquire);
        if self.meter_start.elapsed().as_millis() > u128::from(latest) + 500 {
            return 0;
        }
        self.signal.latest.load(Ordering::Relaxed)
    }

    pub(crate) fn input_level(&self) -> MicReading {
        self.signal.reading(
            self.meter_start.elapsed().as_millis() as u64,
            self.is_running(),
        )
    }

    pub(crate) fn finish_narration(mut self) -> (AudioSyncMetadata, MicReading) {
        let running = self.is_running();
        let end_ms = self.meter_start.elapsed().as_millis() as u64;
        let meta = self.stop_inner();
        // Include the last drained buffers and any error while finalizing the WAV.
        let mut final_level = self.signal.reading(end_ms, running);
        final_level.dropped = meta.dropped_buffers;
        if meta.pcm_bytes == 0 {
            final_level.heard = false;
            final_level.state = "stopped";
        }
        (meta, final_level)
    }

    /// Exact monotonic trace timestamp (ms) recorded when `waveInStart` succeeded.
    #[must_use]
    pub const fn trace_start_ms(&self) -> u64 {
        self.actual_trace_start_ms
    }

    /// Stops capture cleanly, drains final audio buffers, patches the WAV header, writes
    /// the synchronization JSON sidecar atomically, and returns [`AudioSyncMetadata`].
    pub fn stop(mut self) -> AudioSyncMetadata {
        self.stop_inner()
    }

    /// Signals capture to drain without waiting for device cleanup.
    pub fn request_stop(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.event.signal();
    }

    fn stop_inner(&mut self) -> AudioSyncMetadata {
        self.request_stop();
        if let Some(handle) = self.thread.take() {
            if let Ok(meta) = handle.join() {
                return meta;
            }
        }
        AudioSyncMetadata {
            schema: AUDIO_SYNC_SCHEMA.to_owned(),
            wav_file: wav_basename(&self.cfg.wav_path),
            exe_sha256: self.cfg.exe_sha256.clone(),
            trace_start_ms: self.actual_trace_start_ms,
            sample_rate_hz: self.cfg.sample_rate_hz,
            channels: DEFAULT_CHANNELS,
            bits_per_sample: DEFAULT_BITS_PER_SAMPLE,
            pcm_bytes: 0,
            duration_ms: 0,
            dropped_buffers: 0,
        }
    }
}

#[cfg(windows)]
impl Drop for AudioRecorder {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.request_stop();
            // A driver can stall during teardown. The worker owns its resources.
            let start = std::time::Instant::now();
            while self.is_running() && start.elapsed() < std::time::Duration::from_secs(2) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// The effective loudness of 16-bit sound.
#[cfg(any(windows, test))]
fn rms(pcm: &[u8]) -> u32 {
    let samples = pcm.as_chunks::<2>().0;
    let sum: f64 = samples
        .iter()
        .map(|s| f64::from(i16::from_le_bytes(*s)).powi(2))
        .sum();
    (sum / samples.len().max(1) as f64).sqrt() as u32
}

#[cfg(test)]
#[test]
fn a_late_buffer_remains_reportable_after_recovery_but_quiet_pcm_is_healthy() {
    let signal = Signal::default();
    for ms in (100..=10_000).step_by(100) {
        signal.written(&[0, 0], ms);
    }
    let quiet = signal.reading(10_000, true);
    assert_eq!(quiet.state, "quiet");
    assert!(!quiet.interrupted);
    signal.written(&[0, 64], 10_100);
    assert!(!signal.reading(10_200, true).interrupted);
    // No meter poll during the interruption.
    signal.written(&[0, 64], 13_200);
    let recovered = signal.reading(13_300, true);
    assert_eq!(recovered.state, "signal");
    assert!(recovered.interrupted);
    assert!(recovered.heard);
}

#[cfg(test)]
#[test]
fn narration_meter_distinguishes_silence_from_a_stalled_device() {
    let input = Signal::default();
    assert_eq!(input.reading(500, true).state, "starting");
    input.written(&[], 2000);
    assert_eq!(input.reading(3000, true).state, "no_data");
    input.written(&[0; 3200], 8000);
    let silent = input.reading(8100, true);
    assert_eq!(silent.state, "quiet");
    assert!(!silent.heard);
    assert_eq!(silent.db, -96);
    input.written(&[0, 64, 0, 192], 8300);
    input.written(&[0; 3200], 8400);
    let audible = input.reading(8500, true);
    assert!(audible.heard);
    assert_eq!(audible.db, -6);
    assert_eq!(audible.state, "signal");
    assert_eq!(input.reading(8600, true).state, "listening");
    assert_eq!(input.reading(11400, true).state, "no_data");
    input.written(&[1, 0], 17200);
    let pause = input.reading(17300, true);
    assert_eq!(pause.state, "quiet");
    assert!(pause.heard);
    assert_eq!(input.reading(17400, false).state, "stopped");
}

#[cfg(windows)]
fn capture_worker(
    mut session: winmm::WaveInSession,
    mut wav: WavWriter<BufWriter<File>>,
    cfg: AudioConfig,
    actual_trace_start_ms: u64,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    event: std::sync::Arc<winmm::EventHandle>,
    (meter, start): (&Signal, std::time::Instant),
) -> AudioSyncMetadata {
    let mut last_checkpoint = std::time::Instant::now();
    let mut next_idx = 0usize;
    let mut dropped_buffers = 0u64;

    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        event.wait_ms(100);
        let mut write_dropped = 0u64;
        let queue_dropped =
            session.drain_ready(&mut next_idx, |data| match wav.write_pcm_bytes(data) {
                Ok(n) if n < data.len() => write_dropped = write_dropped.saturating_add(1),
                Err(_) => write_dropped = write_dropped.saturating_add(1),
                Ok(_) => meter.written(data, start.elapsed().as_millis() as u64),
            });
        dropped_buffers = dropped_buffers
            .saturating_add(queue_dropped)
            .saturating_add(write_dropped);
        meter.dropped.store(dropped_buffers, Ordering::Relaxed);
        if last_checkpoint.elapsed() >= std::time::Duration::from_secs(2) {
            if wav.checkpoint_header().is_err() {
                // The file cursor may still be inside the header.
                dropped_buffers = dropped_buffers.saturating_add(1);
                session.stop_and_drain_all(next_idx, |_| {
                    dropped_buffers = dropped_buffers.saturating_add(1);
                });
                return finish_capture(wav, &cfg, actual_trace_start_ms, dropped_buffers);
            }
            let meta = capture_metadata(
                &cfg,
                actual_trace_start_ms,
                wav.pcm_bytes(),
                dropped_buffers,
            );
            if write_json_atomic(&cfg.sync_path, &meta).is_err() {
                dropped_buffers = dropped_buffers.saturating_add(1);
            }
            last_checkpoint = std::time::Instant::now();
        }
    }

    let end_ms = start.elapsed().as_millis() as u64;
    session.stop_and_drain_all(next_idx, |data| match wav.write_pcm_bytes(data) {
        Ok(n) if n < data.len() => dropped_buffers = dropped_buffers.saturating_add(1),
        Err(_) => dropped_buffers = dropped_buffers.saturating_add(1),
        Ok(_) => meter.written(data, end_ms),
    });

    finish_capture(wav, &cfg, actual_trace_start_ms, dropped_buffers)
}

#[cfg(windows)]
fn finish_capture(
    wav: WavWriter<BufWriter<File>>,
    cfg: &AudioConfig,
    start_ms: u64,
    mut dropped_buffers: u64,
) -> AudioSyncMetadata {
    let pcm_bytes = wav.pcm_bytes();
    if wav.finish().is_err() {
        dropped_buffers = dropped_buffers.saturating_add(1);
    }
    let mut meta = capture_metadata(cfg, start_ms, pcm_bytes, dropped_buffers);
    if write_json_atomic(&cfg.sync_path, &meta).is_err() {
        meta.dropped_buffers = meta.dropped_buffers.saturating_add(1);
    }
    meta
}

#[cfg(windows)]
fn capture_metadata(
    cfg: &AudioConfig,
    actual_trace_start_ms: u64,
    pcm_bytes: u64,
    dropped_buffers: u64,
) -> AudioSyncMetadata {
    let duration_ms = pcm_duration_ms(
        pcm_bytes,
        cfg.sample_rate_hz,
        DEFAULT_CHANNELS,
        DEFAULT_BITS_PER_SAMPLE,
    );

    AudioSyncMetadata {
        schema: AUDIO_SYNC_SCHEMA.to_owned(),
        wav_file: wav_basename(&cfg.wav_path),
        exe_sha256: cfg.exe_sha256.clone(),
        trace_start_ms: actual_trace_start_ms,
        sample_rate_hz: cfg.sample_rate_hz,
        channels: DEFAULT_CHANNELS,
        bits_per_sample: DEFAULT_BITS_PER_SAMPLE,
        pcm_bytes,
        duration_ms,
        dropped_buffers,
    }
}
