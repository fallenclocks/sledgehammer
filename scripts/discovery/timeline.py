"""Offline, bounded screen review for completed play recordings."""
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from html import escape
import json
import re
import subprocess
from urllib.parse import quote

from bridge import frames, powershell, read, write

AMOUNT = r"(?:\d{1,3}(?:,\d{3}){1,3}|\d{1,10})(?:\.\d{1,2})?"
LABEL = re.compile(rf"([a-zA-Z]{{2,24}}(?: [a-zA-Z]{{2,16}})?)(?:\s*:\s*|\s+|(?=[$€£]))"
                   rf"[$€£]?\s*({AMOUNT})(%)?", re.ASCII)
MONEY = re.compile(rf"[$€£]\s*({AMOUNT})", re.ASCII)
CLOCK = re.compile(r"([01]?\d|2[0-3]):([0-5]\d)(?:\s*([ap])\.?m\.?)?", re.I | re.ASCII)
PAIR = re.compile(r"(?:(\w{2,18})\s+)?([0-9]{1,5})\s*/\s*([0-9]{1,5})", re.ASCII)
SCENES = {
    "map": ("index", "marker", "zoom", "waypoint", "legend"),
    "inventory": ("satchel", "provisions", "tonics", "inventory", "discard", "ingredients"),
    "shop": ("buy", "sell", "price", "purchase", "stock"),
    "pause": ("resume", "settings", "progress", "player", "story"),
    "controls": ("key mapping", "mouse mode", "sensitivity", "keyboard", "bindings"),
}


def scene(rows):
    words = " " + re.sub("[^a-z0-9]+", " ", " ".join(r["text"] for r in rows).lower()) + " "
    scores = {name: sum(f" {term} " in words for term in terms) for name, terms in SCENES.items()}
    best = max(scores.values())
    winners = [name for name, n in scores.items() if n == best]
    return winners[0] if best >= 2 and len(winners) == 1 else "unknown"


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


def interpret(passes):
    """Require the same label and value in both scales, and no duplicate on either."""
    if len(passes) != 2:
        raise ValueError("expected two OCR scales")
    scenes = [scene(rows) for rows in passes]
    context = scenes[0] if scenes[0] == scenes[1] else "unknown"
    seen = defaultdict(list)
    for i, rows in enumerate(passes):
        for row in rows:
            for key, value in readings(row, context).items():
                seen[key].append((i, value))
    agreed = {k: v[0][1] for k, v in seen.items()
              if scenes[0] == scenes[1] and len(v) == 2 and v[0][0] != v[1][0] and v[0][1] == v[1][1]}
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


def scan(pictures):
    # Keep only one image in flight. OCR starts once and returns text, never image data.
    with subprocess.Popen([*powershell("ocr.ps1"), "-Timeline", "-StreamInput"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc, \
            ThreadPoolExecutor(max_workers=1) as io:
        def recognize(data):
            proc.stdin.write(base64.b64encode(data) + b"\n")
            proc.stdin.flush()
            return proc.stdout.readline()

        for t, path in pictures:
            if not path.is_file() or path.stat().st_size > 8 << 20:
                raise ValueError("invalid or oversized image")
            data = path.read_bytes()
            if not data.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n")):
                raise ValueError("invalid image header")
            try:
                reply = io.submit(recognize, data).result(timeout=120)
            except FutureTimeout as exc:
                proc.kill()
                raise RuntimeError(f"OCR timed out at {t} ms") from exc
            if not reply:
                raise RuntimeError("OCR stopped before completing the recording")
            yield t, path, json.loads(base64.b64decode(reply, validate=False))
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
        if "capture" in totals:
            capture = totals["capture"]
            print(f"<p>Skipped {capture['duplicates']} duplicate and {capture['blank']} blank frames. "
                  f"The game window was unavailable on {capture['unavailable']} attempts. "
                  f"{capture['marks']} moments were marked.</p>", file=f)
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
            check = " · ".join(r["uncertain"])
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
        context, values, uncertain = interpret(passes)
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
                         new_text=new_text,
                         reasons=list(dict.fromkeys(reasons)), text=[r["text"][:160] for r in passes[0][:12]])


def entries(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def review(folder, output, scanner=scan):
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
    timeline = output / "timeline.jsonl"
    scenes, seen, changes = Counter(), Counter(), Counter()
    highlights = unsure = notes = 0
    start, end = (0, session["ms"]) if screens else (session["from_ms"], session["memory_ms"])
    # Images and per-frame text are streamed. Only per-label statistics survive a frame.
    with timeline.open("x", encoding="utf-8") as stream:
        for path, r in events(pictures, scanner):
            r["file"] = path.relative_to(folder).as_posix()
            scenes[r["scene"]] += 1
            highlights += bool(r["reasons"])
            unsure += len(r["uncertain"])
            if start <= r["t_ms"] <= end:
                for key, value in r["values"].items():
                    seen[key] += 1
                    if key in r["previous"]:
                        changes[key] += 1
            print(json.dumps(r), file=stream)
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
                  scenes=dict(scenes), omitted_labels=len(seen) - len(selected))
    if (folder / "capture.json").is_file():
        capture = read(folder / "capture.json")
        if capture.get("schema") == "sledgehammer.capture/1":
            coverage = {k: int(capture.get(k, 0)) for k in ("marks", "duplicates", "unavailable", "blank")}
            coverage["trouble"] = capture.get("trouble", [])
            totals["capture"] = coverage
    write(output / "summary.json", totals)
    page(output, entries(timeline), totals, session)
    return totals
