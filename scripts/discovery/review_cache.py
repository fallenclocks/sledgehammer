"""Reusable private OCR results. The timeline is always rebuilt in capture order."""
import hashlib
import json
from pathlib import Path
import tempfile

from bridge import fingerprint, read

LIMIT = 1 << 20


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def analysis_inputs(review):
    """Check the local review before using its output as a previous launch."""
    folder = review.parent
    source = read(review / "sources.json")
    for label, path in (("session", folder / "session.json"), ("visual", folder / "visual.jsonl"),
                        ("notes", review / "notes.jsonl"), ("timeline", review / "timeline.jsonl")):
        if source.get(label + "_sha256") != fingerprint(path):
            raise ValueError(f"stale {label}")
    return dict(sources=fingerprint(review / "sources.json"),
                memory=fingerprint(folder / "memory.bin"), changes=fingerprint(folder / "changes.bin"))


def valid(passes):
    return (isinstance(passes, list) and len(passes) == 2
            and all(isinstance(rows, list) and all(
                isinstance(r, dict) and isinstance(r.get("text"), str)
                and all(type(r.get(k)) is int and 0 <= r[k] <= 1000 for k in ("x", "y"))
                and all(k not in r or type(r[k]) is int and 0 <= r[k] <= 1000 for k in ("right", "bottom"))
                for r in rows) for rows in passes))


class Frames:
    """One atomically replaced cache entry per timestamp. Never store raw pixels."""
    def __init__(self, folder, engine):
        folder = folder.resolve(strict=True)
        self.root = folder / ".ocr-cache"
        self.root.mkdir(exist_ok=True)
        if self.root.resolve() != self.root or not self.root.is_dir():
            raise ValueError("OCR cache must be inside the recording")
        settings = [engine, "dual-scale/1", fingerprint(Path(__file__).with_name("ocr.ps1")),
                    fingerprint(folder / "session.json"), fingerprint(folder / "visual.jsonl")]
        self.context = digest(encode(settings))
        self.hits = 0
        self.misses = 0

    def read(self, t, data, recognize):
        key = digest(encode([self.context, t, digest(data)]))
        target = self.root / f"{t}.json"
        if target.is_file() and target.resolve().parent == self.root and target.stat().st_size <= LIMIT:
            try:
                cached = json.loads(target.read_bytes())
                if (isinstance(cached, dict) and cached.get("key") == key
                        and valid(cached.get("passes"))
                        and digest(encode(cached["passes"])) == cached.get("checksum")):
                    self.hits += 1
                    return cached["passes"]
            except (ValueError, TypeError, RecursionError, OSError):
                pass
        rows = recognize(data)
        if not valid(rows):
            raise ValueError("expected two complete OCR passes with normalized coordinates")
        self.misses += 1
        payload = encode(dict(key=key, passes=rows, checksum=digest(encode(rows))))
        if len(payload) <= LIMIT:
            tmp = None
            try:
                with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as temp:
                    tmp = Path(temp.name)
                    temp.write(payload)
                tmp.replace(target)
            finally:
                if tmp:
                    tmp.unlink(missing_ok=True)
        return rows
