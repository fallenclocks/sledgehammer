"""Transcribe a Sledgehammer session WAV to SRT, locally (faster-whisper, offline after the first model download).

Usage: whisper-venv\\Scripts\\python transcribe.py <session.wav> [--model small.en] [--out <file.srt>]

One SRT cue per spoken phrase, with timestamps relative to the start of the WAV, which is
what narration-align expects. Repairs a WAV whose header sizes were left at zero by a crash.
"""
import argparse
import pathlib
import struct
import sys

import numpy as np
from faster_whisper import WhisperModel

SR = 16000  # the recorder writes 16 kHz mono PCM16


def load_wav(path: pathlib.Path):
    data = path.read_bytes()
    i = data.find(b"data")
    if data[:4] != b"RIFF" or i < 0:
        raise SystemExit(f"{path}: not a RIFF WAV")
    declared = struct.unpack_from("<I", data, i + 4)[0]
    actual = (len(data) - i - 8) // 2 * 2
    if declared != actual:
        print(f"header says {declared} bytes of PCM, file has {actual}: using the file", file=sys.stderr)
        data = bytearray(data[: i + 8 + actual])
        struct.pack_into("<I", data, 4, len(data) - 8)
        struct.pack_into("<I", data, i + 4, actual)
    pcm = np.frombuffer(bytes(data[i + 8 : i + 8 + actual]), dtype="<i2")
    return pcm.astype(np.float32) / 32768.0  # the recorder writes 16 kHz mono PCM16


def ts(seconds: float) -> str:
    ms = int(round(seconds * 1000))
    h, ms = divmod(ms, 3_600_000)
    m, ms = divmod(ms, 60_000)
    s, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{s:02},{ms:03}"


def phrases(audio, gap_s):
    """Speech spans from Silero VAD (bundled with faster-whisper), merged across short gaps."""
    from faster_whisper.vad import VadOptions, get_speech_timestamps

    spans = get_speech_timestamps(audio, VadOptions(min_silence_duration_ms=300, speech_pad_ms=150))
    merged = []
    for sp in spans:
        s, e = sp["start"] / SR, sp["end"] / SR
        if merged and s - merged[-1][1] <= gap_s:
            merged[-1][1] = e
        else:
            merged.append([s, e])
    return merged


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("wav", type=pathlib.Path)
    ap.add_argument("--model", default="small.en")
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--gap", type=float, default=0.8, help="seconds of silence that end a phrase")
    a = ap.parse_args()
    out = a.out or a.wav.with_suffix(".srt")
    audio = load_wav(a.wav)
    model = WhisperModel(a.model, device="cpu", compute_type="int8")
    # Timing comes from the VAD span, the label from Whisper run on that span alone. Whisper's
    # own word times drift by a second or more on sparse narration, and on long silences it
    # invents text; a span-by-span pass avoids both.
    cues = []
    for s, e in phrases(audio, a.gap):
        clip = audio[int(s * SR) : int(e * SR)]
        segs, _ = model.transcribe(clip, language="en", beam_size=5, condition_on_previous_text=False)
        text = " ".join(x.text.strip() for x in segs).strip().strip(".,!?").strip()
        if text:
            cues.append((s, e, text))
    with out.open("w", encoding="utf-8") as f:
        for n, (s, e, t) in enumerate(cues, 1):
            f.write(f"{n}\n{ts(s)} --> {ts(e)}\n{t}\n\n")
    for s, e, t in cues:
        print(f"{ts(s)}  {t}")
    print(f"{len(cues)} cues -> {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
