"""Offline, bounded screen review for completed play recordings."""
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from html import escape
import json
import re
import subprocess
from urllib.parse import quote

from bridge import fingerprint, frames, powershell, read, write
from review_cache import Frames, digest
from roles import paired_position, unit_of

AMOUNT = r"(?:\d{1,3}(?:,\d{3}){1,3}|\d{1,10})(?:\.\d{1,2})?"
# Preserve short localized labels verbatim in observations. Matching a requested
# English role still needs explicit evidence. Never guess the decimal separator.
LABEL = re.compile(rf"([^\W\d_]{{2,24}}(?: [^\W\d_]{{2,16}})?)(?:\s*:\s*|\s+|(?=[$€£]))"
                   rf"[$€£]?\s*((?a:{AMOUNT}))(%)?")
MONEY = re.compile(rf"[$€£]\s*({AMOUNT})", re.ASCII)
CLOCK = re.compile(r"([01]?\d|2[0-3]):([0-5]\d)(?:\s*([ap])\.?m\.?)?", re.I | re.ASCII)
PAIR = re.compile(r"(?:(\w{2,18})\s+)?([0-9]{1,5})\s*/\s*([0-9]{1,5})", re.ASCII)
COUNTER = re.compile(r"(?:(?:player|npc) (?:health|hp|vitality|gold|cash|money|coins|currency)|price):?", re.I)
DETACHED = re.compile(rf"[$€£]?\s*{AMOUNT}%?", re.ASCII)
SCENES = {
    "map": ("index", "marker", "zoom", "waypoint", "legend"),
    "inventory": ("satchel", "provisions", "tonics", "inventory", "discard", "ingredients"),
    "shop": ("buy", "sell", "price", "purchase", "stock"),
    "pause": ("resume", "settings", "progress", "player", "story"),
    "controls": ("key mapping", "mouse mode", "sensitivity", "keyboard", "bindings"),
    "saves": ("empty slot", "manual save", "save game", "load game", "autosave", "overwrite"),
    "character": ("attributes", "skill points", "abilities", "perks", "resistance"),
}


def clues(rows):
    """Phrases must occur on one line. Repetition of a term is still one clue."""
    hits = defaultdict(lambda: defaultdict(list))
    for row in rows:
        words = " " + re.sub("[^a-z0-9]+", " ", row["text"].lower()) + " "
        for name, terms in SCENES.items():
            for term in terms:
                if f" {term} " in words:
                    hits[name][term].append(row)
    return hits


def leaders(hits):
    best = max(map(len, hits.values()), default=0)
    return {name for name, terms in hits.items() if len(terms) == best and best >= 2}


def scene(rows):
    winners = leaders(clues(rows))
    return winners.pop() if len(winners) == 1 else "unknown"


def paired_scene(passes):
    """Break a tie on one scale only with two independent, co-located clues on both."""
    a, b = map(clues, passes)
    first, second = leaders(a), leaders(b)
    if not first and not second:
        return "unknown", True
    common = first & second
    if len(common) == 1 and min(len(first), len(second)) == 1:
        winner = common.pop()
        stable = sum(any(paired_position(l, r) for l in left for r in b[winner].get(term, ()))
                     for term, left in a[winner].items())
        if stable >= 2:
            return winner, True
    return "unknown", False


def readings(row, context):
    """Return literal observations. A pair is not necessarily ammo or a maximum."""
    line = " ".join(row["text"].split())
    # Windows can split a punctuation mark into its own word. Never join bare
    # digit runs or infer digits that the recognizer didn't see.
    line = re.sub(r"(?<=\d)\s*([,.:])\s*(?=\d)", r"\1", line)
    line = re.sub(r"(?<=\d) %$", "%", line)
    x, y = row["x"], row["y"]
    corner = ("left" if x < 350 else "right" if x > 650 else "middle")
    band = "top" if y < 350 else "bottom" if y > 650 else "center"
    zone = band + "_" + corner
    prefix = "hud" if context == "unknown" else context
    if m := CLOCK.fullmatch(line):
        h, minute, ampm = m.groups()
        hour = int(h)
        if ampm:
            if not 1 <= hour <= 12:
                return {}
            hour = hour % 12 + (12 if ampm.lower() == "p" else 0)
        return {f"{prefix}.clock_{zone}": f"{hour:02}:{minute}"}
    if m := MONEY.fullmatch(line):
        return {f"{prefix}.currency_{zone}": m[1].replace(",", "")}
    if m := PAIR.fullmatch(line):
        name = (m[1] or "pair").lower()
        if not name[0].isalpha():
            return {}
        return {f"{prefix}.{name}_{zone}.first": m[2], f"{prefix}.{name}_{zone}.second": m[3]}
    if m := LABEL.fullmatch(line):
        name = m[1].lower().replace(" ", "_")
        suffix = "_percent" if m[3] else ""
        if name in {"press", "hold", "tap", "use", "button", "key", "chapter", "page", "slot"}:
            return {}
        return {f"{prefix}.{name}{suffix}": m[2].replace(",", "")}
    return {}


def aligned(rows):
    """Link a whole, explicit label to a single nearby numeric block on the same line."""
    # Never concatenate digit runs, invent owners, or use row order to break a tie.
    candidates = {}
    uses = Counter()
    for i, label in enumerate(rows):
        if not COUNTER.fullmatch(label["text"].strip()):
            continue
        end = label.get("right", 0)
        height = label.get("bottom", 0) - label["y"]
        if end <= label["x"] or height <= 0:
            continue
        neighbors = []
        for j, other in enumerate(rows):
            if (i != j and 0 <= other["x"] - end <= 160
                    and abs(other["y"] - label["y"]) <= min(12, height // 2)):
                neighbors.append(j)
                uses[j] += 1
        if len(neighbors) == 1:
            candidates[i] = neighbors[0]
    joined = {}
    for i, j in candidates.items():
        value = rows[j]
        # A digit or decimal fragment just across the label's distance cut-off
        # can still be part of this amount. Never accept the truncated prefix.
        end = value.get("right", value["x"])
        split = any(k != j and value["x"] <= token["x"] <= end + 40
                    and abs(token["y"] - value["y"]) <= 12
                    and re.match(r"[\d.,%/]", token["text"].strip())
                    for k, token in enumerate(rows))
        if not split and uses[j] == 1 and DETACHED.fullmatch(value["text"].strip()):
            joined[i] = dict(rows[i], text=rows[i]["text"].strip() + " " + value["text"].strip(),
                             amount=dict(x=value["x"], y=value["y"]))
    used = {candidates[i] for i in joined}
    return [joined.get(i, row) for i, row in enumerate(rows) if i not in used]


def disagreement(key, copies, same_scene):
    """First reason a proposed label cannot become a note. Each label counts once."""
    if not same_scene:
        return "different_scenes"
    if len(copies) > 2 or len(copies) == 2 and copies[0][0] == copies[1][0]:
        return "duplicate_label"
    if len(copies) != 2:
        return "one_scale_only"
    (_, value, left), (_, second, right) = copies
    if value != second:
        return "different_values"
    if unit_of(key, left["text"]) != unit_of(key, right["text"]):
        return "different_units"
    if not paired_position(left, right):
        return "different_positions"
    return None


def interpret(passes, details=None, issues=None):
    """Require the same label and value in both scales, and no duplicate on either."""
    if len(passes) != 2:
        raise ValueError("expected two OCR scales")
    context, consistent = paired_scene(passes)
    seen = defaultdict(list)
    for i, rows in enumerate(passes):
        for row in aligned(rows):
            for key, value in readings(row, context).items():
                seen[key].append((i, value, row))
    agreed = {}
    for key, copies in seen.items():
        reason = disagreement(key, copies, consistent)
        if reason is None:
            agreed[key] = copies[0][1]
        elif issues is not None:
            issues[key] = reason
    if details is not None:
        for key, instances in seen.items():
            # Keep both scales for audit. The pair is one observation.
            details[key] = [dict(scale=i, x=row["x"], y=row["y"], raw=row["text"][:160], value=value,
                                 **({"amount": row["amount"]} if "amount" in row else {}))
                            for i, value, row in instances]
    return context, agreed, sorted(seen.keys() - agreed.keys())


def phrases(passes):
    """Keep new on-screen text such as objectives separate from numeric evidence."""
    def lines(rows):
        result = {}
        for row in rows:
            text = " ".join(row["text"].split())
            if (5 <= len(text) <= 120 and len(text.split()) >= 2
                    and not any(c.isdigit() for c in text) and sum(c.isalpha() for c in text) >= 5):
                result[text.casefold()] = text
        return result
    first, second = map(lines, passes)
    return {key: text for key, text in first.items() if key in second}


def scan(pictures, *, cache_folder=None, stats=None, hashes=None):
    # Keep only one image in flight. OCR starts once and returns text, never image data.
    with subprocess.Popen([*powershell("ocr.ps1"), "-Timeline", "-StreamInput", "-Identify"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc, \
            ThreadPoolExecutor(max_workers=1) as io:
        def exchange(data):
            proc.stdin.write(base64.b64encode(data) + b"\n")
            proc.stdin.flush()
            return proc.stdout.readline()

        def receive(operation, *args):
            try:
                return io.submit(operation, *args).result(timeout=120)
            except FutureTimeout as exc:
                proc.kill()
                raise RuntimeError("OCR timed out") from exc

        def recognize(data):
            reply = receive(exchange, data)
            if not reply:
                raise RuntimeError("OCR stopped before completing the recording")
            return json.loads(base64.b64decode(reply, validate=False))

        engine = receive(proc.stdout.readline).decode("ascii").strip()
        if not engine.startswith("ocr/1 "):
            raise RuntimeError("Could not identify the Windows OCR engine. Check the installed OCR language.")
        cache = Frames(cache_folder, engine) if cache_folder else None
        for t, path in pictures:
            if not path.is_file() or path.stat().st_size > 8 << 20:
                raise ValueError("invalid or oversized image")
            data = path.read_bytes()
            if not data.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n")):
                raise ValueError("invalid image header")
            if hashes is not None:
                hashes[t] = digest(data)
            yield t, path, cache.read(t, data, recognize) if cache else recognize(data)
        if cache and stats is not None:
            stats.update(reused_frames=cache.hits, recognized_frames=cache.misses)
        proc.stdin.close()
        try:
            if proc.wait(timeout=10) != 0:
                raise RuntimeError("OCR failed")
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            raise RuntimeError("OCR did not exit") from exc


def page(out, rows, totals, session, *, analysis=None):
    path = out / ("index.part" if analysis else "index.html")
    with path.open("x", encoding="utf-8") as f:
        print("""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Play review</title><style>
body{max-width:1050px;margin:4vw auto;padding:0 20px;background:#101921;color:#eff4fa;font:16px/1.5 system-ui}
h1{font-size:36px;letter-spacing:-1px}strong,a{color:#98ecd9}small{color:#b2c5d7}
article{display:flex;gap:24px;padding:20px 0;border-top:1px solid #344453;overflow-wrap:anywhere}
article a{width:36%;flex:none}img{width:100%;border-radius:8px}p{max-width:70ch}
input,select{font:inherit;color:inherit;background:#142a36;padding:8px;border:1px solid #567686;max-width:95%}
[hidden]{display:none!important}
@media(max-width:640px){article{display:block}article a{width:100%}}
</style><small>SLEDGEHAMMER &nbsp; / &nbsp; PRIVATE RECORDING</small><h1>Play review</h1>""", file=f)
        print(f"<p>{totals['frames']} screenshots · {totals['highlights']} highlights · "
              f"{totals['notes']} numeric observations · {totals['uncertain']} uncertain readings</p>", file=f)
        if ocr := totals.get("ocr"):
            print(f"<p>OCR found no text in {int(ocr['no_text'])} of {int(totals['frames'])} saved pictures. "
                  f"Both scales saw digits in {int(ocr['digits_on_both'])} of {int(totals['frames'])}.</p>", file=f)
            if ocr["withheld"]:
                counts = ", ".join(f"{int(n)} {key.replace('_', ' ')}" for key, n in sorted(ocr["withheld"].items()))
                print(f"<p>Withheld readings include {escape(counts)}.</p>", file=f)
        if "capture" in totals:
            capture = totals["capture"]
            print(f"<p>Skipped {capture['duplicates']} duplicate and {capture['blank']} blank frames. "
                  f"The game window was unavailable on {capture['unavailable']} attempts. "
                  f"{capture['marks']} moments were marked.</p>", file=f)
            if capture.get("missed_heartbeats"):
                print(f"<p>Missed monitor updates · {int(capture['missed_heartbeats'])}. "
                      "Picture and memory losses are counted separately.</p>", file=f)
            for message in capture["trouble"]:
                print(f"<p>{escape(message)}</p>", file=f)
        if analysis:
            match = (f'{analysis["unique_held"]} had a single matching location and route across starts.'
                     if analysis["earlier"] else "No earlier recording was compared.")
            print(f'<p><strong>Memory comparison</strong> · {len(analysis["labels"])} labels checked. '
                  f'{match} A match does not establish meaning. '
                  '<a href="../learned.md">Findings</a> · <a href="questions.json">Open questions</a></p>', file=f)
        if session["schema"] == "sledgehammer.screens/1":
            print("<p>Pictures only. No game memory was recorded.</p>", file=f)
        else:
            print(f"<p>Only readings between {session['from_ms']/1000:.1f} and "
                  f"{session['memory_ms']/1000:.1f} seconds enter the memory comparison.</p>", file=f)
        if totals["omitted_labels"]:
            print(f"<p>{totals['omitted_labels']} low-priority labels were left out of automatic analysis. "
                  "All observations remain in the timeline.</p>", file=f)
        print("<p>Labels describe what appeared on screen. A visible number can be a price, a copy "
              "or a different character’s stat. Open a picture to check it.</p>", file=f)
        if session["dropped"] or session["left_out"]:
            print(f"<p>Incomplete coverage. {int(session['dropped'])} changes dropped, "
                  f"{int(session['left_out'])} bytes omitted.</p>", file=f)
        print("""<p><a href="timeline.jsonl">Full timeline</a> · <a href="notes.jsonl">Reading notes</a></p>
<p><input type=search placeholder="Search highlights" aria-label="Search highlights">
<select aria-label="Show highlights"><option value="">All highlights</option><option value="mark">Marks</option>
<option value="changed">Changed values</option><option value="text">New text</option>
<option value="scene">Scene changes</option><option value="check OCR">Check OCR</option></select>
<small id="count"></small></p>""", file=f)
        for r in rows:
            if not r["reasons"]:
                continue
            when = r["t_ms"] // 1000
            file = quote("../" + r["file"], safe="/")
            values = ", ".join(f"{k} " + (f"{r['previous'][k]} → " if k in r["previous"] else "") + v
                               for k, v in r["values"].items())
            issues = r.get("ocr", {}).get("withheld", {})
            check = " · ".join(f"{k} ({issues[k].replace('_', ' ')})" if k in issues else k for k in r["uncertain"])
            check = f'<p>Check reading for {escape(check)}</p>' if check else ""
            tags = escape("|".join(r["reasons"]))
            lines = list(dict.fromkeys(r["new_text"] + r["text"][:6]))
            print(f'<article data-tags="{tags}"><a href="{file}"><img loading="lazy" alt="Frame" src="{file}"></a>'
                  f'<div><strong>{when//60:02}:{when%60:02} &nbsp; {escape(r["scene"])}</strong>'
                  f'<br><small>{escape(", ".join(r["reasons"]))}</small><p>{escape(values)}</p>{check}'
                  f'<small>{escape(" · ".join(lines))}</small></div></article>', file=f)
        print("""<script>
const query = document.querySelector('input'), kind = document.querySelector('select');
const rows = Array.from(document.querySelectorAll('article'), el =>
    [el,el.textContent.toLowerCase(),el.dataset.tags.split('|')]);
function filter() {
  const term = query.value.trim().toLowerCase();
  let hits = 0;
  for (const [el,text,tags] of rows) {
    el.hidden = !text.includes(term) || (kind.value && !tags.includes(kind.value));
    if (!el.hidden) hits++;
  }
  document.querySelector('#count').textContent = hits + ' shown';
}
query.addEventListener('input',filter);
kind.addEventListener('change',filter);
filter();
</script>""", file=f)
    if analysis:
        path.replace(out / "index.html")


def events(pictures, scanner):
    last = {}
    recent_text = {}
    last_scene = None
    last_feature = -30000
    for t, path, passes in scanner(pictures):
        details = {}
        issues = {}
        context, values, uncertain = interpret(passes, details, issues)
        ocr = dict(no_text=not any(passes),
                   digits_on_both=all(any(re.search(r"[0-9]", r["text"]) for r in rows) for rows in passes),
                   withheld=issues)
        reasons = []
        previous = {}
        recent_text = {k: when for k, when in recent_text.items() if t - when < 30000}
        current = phrases(passes)
        new_text = [v for k, v in current.items() if k not in recent_text][:6]
        recent_text.update(dict.fromkeys(current, t))
        suffix = path.stem.rsplit("-", 1)[-1]
        if suffix in ("mark", "after", "transition"):
            reasons.append(suffix)
        if context != last_scene:
            reasons.append("scene" if last_scene is not None else "start")
        last_scene = context
        if new_text:
            reasons.append("text")
        for k, v in values.items():
            if last.get(k) != v:
                reasons.append("changed" if k in last else "new reading")
                if k in last:
                    previous[k] = last[k]
            last[k] = v
        if uncertain:
            reasons.append("check OCR")
        if t - last_feature >= 30000 and not reasons:
            reasons.append("sample")
        if reasons:
            last_feature = t
        yield path, dict(t_ms=t, scene=context, values=values, previous=previous, uncertain=uncertain,
                         new_text=new_text, observations=details, ocr=ocr,
                         reasons=list(dict.fromkeys(reasons)), text=[r["text"][:160] for r in passes[0][:12]])


def entries(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


class ReadingCoverage:
    """Count why a frame or label was unavailable without retaining any text."""
    def __init__(self):
        self.measured = self.no_text = self.digits = 0
        self.withheld = Counter()

    def add(self, row):
        if "ocr" not in row:
            return  # Earlier reviews did not record OCR coverage.
        ocr = row["ocr"]
        if (set(ocr["withheld"]) != set(row["uncertain"])
                or any(type(ocr[k]) is not bool for k in ("no_text", "digits_on_both"))
                or any(reason not in {"different_scenes", "duplicate_label", "one_scale_only", "different_values",
                                      "different_units", "different_positions"} for reason in ocr["withheld"].values())):
            raise ValueError("inconsistent_ocr")
        self.measured += 1
        self.no_text += ocr["no_text"]
        self.digits += ocr["digits_on_both"]
        self.withheld.update(ocr["withheld"].values())

    def summary(self, frames):
        if self.measured != frames:
            return None
        return dict(no_text=self.no_text, digits_on_both=self.digits, withheld=dict(self.withheld))


def review(folder, output, scanner=None):
    folder = folder.resolve()
    session = read(folder / "session.json")
    screens = session["schema"] == "sledgehammer.screens/1"
    if not (screens and session["ms"] > 0 or
            session["schema"] == "sledgehammer.play/1" and session.get("memory_ms") is not None):
        raise ValueError("use a completed play session")
    if output.resolve().parent != folder:
        raise ValueError("review must be a new directory inside the recording")
    pictures = sorted(frames(folder, session))
    output.mkdir()
    cache_stats, hashes = {}, {}
    camera = "injected" if scanner else "windows-ocr/1"
    inputs = {name: fingerprint(folder / name) for name in ("session.json", "visual.jsonl")}
    if scanner is None:
        def scanner(items):
            return scan(items, cache_folder=folder, stats=cache_stats, hashes=hashes)
    timeline = output / "timeline.jsonl"
    scenes, seen, changes = Counter(), Counter(), Counter()
    highlights = unsure = notes = 0
    coverage = ReadingCoverage()
    start, end = (0, session["ms"]) if screens else (session["from_ms"], session["memory_ms"])
    # Images and per-frame text are streamed. Only per-label statistics survive a frame.
    with timeline.open("x", encoding="utf-8") as stream:
        for index, (path, r) in enumerate(events(pictures, scanner)):
            if index >= len(pictures) or pictures[index] != (r["t_ms"], path):
                raise ValueError("review order differs from the recording")
            r["image_sha256"] = hashes.pop(r["t_ms"], None) or fingerprint(path)
            r["file"] = path.relative_to(folder).as_posix()
            scenes[r["scene"]] += 1
            highlights += bool(r["reasons"])
            unsure += len(r["uncertain"])
            coverage.add(r)
            if start <= r["t_ms"] <= end:
                for key, value in r["values"].items():
                    seen[key] += 1
                    if key in r["previous"]:
                        changes[key] += 1
            print(json.dumps(r), file=stream)
    if sum(scenes.values()) != len(pictures) or any(fingerprint(folder / k) != v for k, v in inputs.items()):
        raise ValueError("incomplete review or changed recording")
    # A menu with hundreds of different prices can overwhelm the memory matcher.
    # Prefer repeated, changing labels. The complete set stays in the timeline.
    ranked = sorted(seen, key=lambda k: (-(seen[k] > 1 and changes[k] > 0), -seen[k], k))
    selected = set(ranked if screens else ranked[:32])
    with (output / "notes.jsonl").open("x", encoding="utf-8") as stream:
        for r in entries(timeline):
            if start <= r["t_ms"] <= end:
                for key, value in r["values"].items():
                    if key in selected:
                        print(json.dumps(dict(t_ms=r["t_ms"], id=key, shows=value)), file=stream)
                        notes += 1
    totals = dict(frames=sum(scenes.values()), highlights=highlights, notes=notes, uncertain=unsure,
                  ocr=coverage.summary(len(pictures)),
                  scenes=dict(scenes), omitted_labels=len(seen) - len(selected), **cache_stats)
    if (folder / "capture.json").is_file():
        capture = read(folder / "capture.json")
        if capture.get("schema") == "sledgehammer.capture/1":
            coverage = {k: int(capture.get(k, 0)) for k in ("marks", "duplicates", "unavailable", "blank")}
            coverage["missed_heartbeats"] = capture.get("missed_heartbeats")
            coverage["trouble"] = capture.get("trouble", [])
            totals["capture"] = coverage
    write(output / "summary.json", totals)
    write(output / "sources.json", dict(
        schema="sledgehammer.passive-sources/1", reader=camera, build=session.get("build"), start=session.get("start"),
        from_ms=start, until_ms=end, screens_only=screens, frames=totals["frames"],
        session_sha256=inputs["session.json"], visual_sha256=inputs["visual.jsonl"],
        timeline_sha256=fingerprint(timeline), notes_sha256=fingerprint(output / "notes.jsonl")))
    page(output, entries(timeline), totals, session)
    return totals
