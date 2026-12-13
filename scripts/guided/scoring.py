"""Freeze guided trials once, then evaluate the same predictions on fresh trials."""

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from html import escape
from pathlib import Path


def _parse(data):
    def unique(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError("duplicate JSON key")
        return obj

    return json.loads(data, object_pairs_hook=unique)


def _encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def _digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def _stage(root, split, folder, actions):
    data = (root / f"{split}.json").read_bytes()
    session = _parse(data)
    for key in ("build", "digest"):
        if not re.fullmatch("[0-9a-f]{64}", session[key]):
            raise ValueError(f"invalid {split} {key}")
    if session.get("source", "manual") != "manual":
        raise ValueError(f"expected manual {split} confirmations")
    previous = -1
    for trial in session["trials"]:
        time, confirmed = trial["t_ms"], trial["confirm_ms"]
        if (trial["action"] not in actions or type(time) is not int
                or type(confirmed) is not int or not previous < time < confirmed):
            raise ValueError(f"invalid {split} manual trial")
        previous = confirmed

    # Copy only the selected trace, without harvests, sidecars or abandoned runs.
    target = folder / f"{split}.shtrace"
    for path in (root / "recordings" / split).glob("*/record/*.shtrace"):
        if _digest(path) == session["digest"]:
            shutil.copyfile(path, target)
            if _digest(target) == session["digest"]:
                break
    else:
        raise ValueError(f"missing or changed {split} trace")
    # Check even when every case abstained and no compare invocation is needed.
    with target.open("rb") as stream:
        header = stream.read(80)
    if not re.match(rb"SHTRACE1[\x01\x02][\x80-\xff]{0,4}[\x00-\x7f]\x40"
                    + session["build"].encode(), header, re.I):
        raise ValueError(f"wrong {split} trace build or format")
    return session, hashlib.sha256(data).hexdigest()


def _labels(session, case):
    roles = {case["action"]: "positive", case["negative"]: "matched_negative",
             case["confounder"]: "confounder"}
    if len(roles) != 3:
        raise ValueError("need three distinct actions per case")
    return [dict(trace=session["digest"], t_ms=row["t_ms"], role=roles[row["action"]],
                 cohort=row["action"], source="manual")
            for row in session["trials"] if row["action"] in roles]


def _select(run, session, criteria, case):
    action = case["action"]
    training = dict(schema=1, exe_sha256=session["build"], train=[session["digest"]],
                    criteria=criteria, labels=_labels(session, case))
    ranking = run("differential", training)
    result = dict(action=action, training=training, ranking=ranking,
                  selection=ranking["verdict"], experiment=None)
    rows = ranking["candidates"]
    if not rows:
        return result
    first = rows[0]
    selection = "runner_up"
    if len(rows) == 1:
        # Even the smallest possible positive difference with <=4096 labels
        # exceeds 1e-9. This search affects the rival only, never qualification.
        search = dict(training, criteria=dict(criteria, min_score=1e-9))
        rows = run("differential", search)["candidates"]
        selection = "below_threshold_runner_up"
        if len(rows) == 1:
            reverse = dict(case, action=case["confounder"], confounder=action)
            search["labels"] = _labels(session, reverse)
            rows = run("differential", search)["candidates"]
            selection = "confounder_leader"
        result["rival_search"] = search
    rival = next((r for r in rows if r["rva"] != first["rva"]), None)
    if rival is None:
        result["selection"] = "no_distinct_rival"
        return result
    if selection == "runner_up" and first["score"] == rival["score"]:
        selection = "tied_leaders"
    result.update(selection=selection, rival=rival)
    result["experiment"] = run("freeze", dict(
        training=training, candidate_rva=first["rva"], rival_rva=rival["rva"],
        hypothesis=f"The candidate is selectively associated with {action}.",
        alternative="The rival explains the association equally well.",
        falsifier=f"Reject if either split scores below {criteria['min_score']} "
                  f"or the margin is below {criteria['min_margin']}."))
    return result


def _seal(path, obj):
    with path.open("xb") as stream:
        stream.write(_encode(obj))
    with path.with_suffix(".sha256").open("x", encoding="ascii") as stream:
        stream.write(_digest(path) + "\n")


def _read_sealed(path):
    data = path.read_bytes()
    saved = path.with_suffix(".sha256").read_text(encoding="ascii").strip()
    if hashlib.sha256(data).hexdigest() != saved:
        raise ValueError(f"changed {path.name}")
    return _parse(data)


def score(root: Path, tool: Path, config: dict) -> Path:
    """Keep the first training choice and first held-out result, including failures."""
    lock, results = root / "frozen.json", root / "results.json"
    design = {key: config[key] for key in ("actions", "cases", "criteria")}
    if not design["cases"] or any(case[k] not in design["actions"]
                                  for case in design["cases"]
                                  for k in ("action", "negative", "confounder")):
        raise ValueError("missing cases or unknown actions")
    with tempfile.TemporaryDirectory(dir=root) as work:
        folder = Path(work) / "selected"
        folder.mkdir()

        def run(command, obj):
            plan = folder.parent / "plan.json"
            plan.write_bytes(_encode(obj))
            output = subprocess.run([tool, command, "--recordings", folder, "--plan", plan],
                                    capture_output=True)
            if output.returncode:
                raise ValueError(f"{command} failed: {output.stderr.decode(errors='replace')}")
            return _parse(output.stdout)

        train, identity = _stage(root, "train", folder, design["actions"])
        if config.get("build", train["build"]) != train["build"]:
            raise ValueError("training trace does not match configured build")
        testing = (root / "test.json").exists()
        if not lock.exists():
            if (testing or lock.with_suffix(".sha256").exists() or results.exists()
                    or any((root / "recordings/test").rglob("*.shtrace"))):
                raise ValueError("cannot select again or after test recording")
            cases = [_select(run, train, design["criteria"], case) for case in design["cases"]]
            _seal(lock, dict(schema=1, design=design, train_sha256=identity, cases=cases))
        frozen = _read_sealed(lock)
        if frozen["train_sha256"] != identity or _encode(frozen["design"]) != _encode(design):
            raise ValueError("changed training session or design")

        comparisons = None
        if testing:
            test, test_hash = _stage(root, "test", folder, design["actions"])
            if test["build"] != train["build"] or test["digest"] == train["digest"]:
                raise ValueError("need a fresh trace of the same build")
            if not results.exists() and not results.with_suffix(".sha256").exists():
                comparisons = []
                for case, row in zip(design["cases"], frozen["cases"], strict=True):
                    template = row["experiment"]
                    if template is None:
                        comparisons.append(None)
                        continue
                    plan = dict(template, test=[test["digest"]], labels=_labels(test, case))
                    comparisons.append(run("compare", plan))
                _seal(results, dict(schema=1, frozen_sha256=_digest(lock),
                                    test_sha256=test_hash, comparisons=comparisons))
            previous = _read_sealed(results)
            if previous["test_sha256"] != test_hash or previous["frozen_sha256"] != _digest(lock):
                raise ValueError("changed test session or frozen predictions")
            comparisons = previous["comparisons"]
        elif results.exists() or results.with_suffix(".sha256").exists():
            raise ValueError("missing test session")
        report = root / "report.html"
        page = folder.parent / "report.html"
        page.write_text(_report(frozen, comparisons, train, test if testing else None),
                        encoding="utf-8")
        page.replace(report)
        return report


def _summary(name, split, candidate, rival=None):
    def counts(items):
        return escape(", ".join(f"{k} {v}" for k, v in items.items() if v) or "none")

    details = [f"<h3>{name}</h3>Trials · {counts(split['trials'])}<br>"
               f"Excluded · {counts(split['dropped'])}"]
    for label, row in (("Candidate", candidate), ("Rival", rival)):
        if row:
            controls = {key: f"{a}/{b}" for key, (a, b) in row["controls"].items()}
            value = "unavailable" if row["score"] is None else f"{row['score']:.3f}"
            details.append(f"<p>{label} <code>0x{row['rva']:X}</code> · "
                           f"score {value} · positive "
                           f"{row['positive']}/{row['positive_trials']} · "
                           f"{counts(controls)}</p>")
        elif "margin" in split:
            details.append(f"<p>{label} had no scored positive hits.</p>")
    if split.get("margin") is not None:
        bound = "≥" if split["margin_is_lower_bound"] else "="
        details.append(f"Margin {bound} {split['margin']:.3f}")
    return "".join(details)


def _timeline(session, actions):
    rows = []
    for trial in sorted(session["trials"] + session.get("rejected", []), key=lambda t: t["t_ms"]):
        moment = trial["t_ms"]
        delta = (f'{(trial["confirm_ms"] - moment) / 1000:.2f} s'
                 if "confirm_ms" in trial else escape(trial["reason"]))
        rows.append(f'<tr><td>{moment // 60000:02}:{moment % 60000 / 1000:06.3f}</td>'
                    f'<td>{escape(actions[trial["action"]])}</td><td>{delta}</td></tr>')
    return (f'<details><summary>Inspect recording and marker times</summary>'
            f'<code>{escape(session["digest"])}</code>'
            '<table><tr><th>Trigger</th><th>Task</th><th>Time to confirmation or exclusion reason</th></tr>'
            + "".join(rows) + "</table></details>")


def _ranking(ranking):
    rows = ranking["candidates"]
    if not rows:
        return ""
    best = rows[0]["score"]
    ties = sum(row["score"] == best for row in rows)
    more = "+" if ranking["truncated"] else ""
    note = ""
    if ties > 1:
        at_least = "+" if ties == len(rows) else ""
        note = (f"<p><b>{ties}{at_least} locations tied for the highest score.</b> "
                "The training evidence cannot distinguish them.</p>")
    table = []
    for r in rows:
        before = "—" if r["preceding"] is None else f'{r["preceding"]:.3f}'
        table.append(f'<tr><td><code>0x{r["rva"]:X}</code></td>'
                     f'<td>{r["positive"]}/{r["positive_trials"]}</td>'
                     f'<td>{before}</td><td>{r["score"]:.3f}</td>'
                     f'<td>{r["median_lag_ms"]} ms</td></tr>')
    return (note + f"<details><summary>Training ranking · {len(rows)}{more} candidates</summary>"
            "<p>Compare activity before and after the ready marker. A similar score before "
            "the cue can indicate a difference in starting conditions.</p>"
            "<table><tr><th>RVA</th><th>Hits</th><th>Before</th><th>After</th>"
            "<th>Median lag</th></tr>" + "".join(table) + "</table></details>")


def _report(frozen, comparisons, train, test):
    design = frozen["design"]
    actions, criteria = design["actions"], design["criteria"]
    cards = []
    paired = sum(r["experiment"] is not None for r in frozen["cases"])
    overview = f"{paired} of {len(design['cases'])} cases have a frozen pair."
    if comparisons is not None:
        supported = sum(bool(c) and c["verdict"] == "supported" for c in comparisons)
        overview += f" {supported} met the thresholds on both recordings."
    for title, session in (("Training", train), ("Held out", test)):
        if session:
            overview += (f"<p>{title} · {len(session['trials'])} confirmed · "
                         f"{len(session.get('rejected', []))} discarded before scoring</p>"
                         + _timeline(session, actions))
    for i, case in enumerate(design["cases"]):
        row = frozen["cases"][i]
        ranking, experiment = row["ranking"], row["experiment"]
        result = comparisons[i] if comparisons else None
        status = "frozen" if experiment else row["selection"]
        reasons = ranking["reasons"]
        if result:
            status, reasons = result["verdict"], result["reasons"]
            details = "".join(_summary(title, part, part["candidate"], part["rival"])
                              for title, part in (("Training", result["train"]),
                                                  ("Held out", result["test"])))
        else:
            rows = ranking["candidates"]
            details = _summary("Training", ranking, rows[0] if rows else None,
                               rows[1] if len(rows) > 1 else None)
            if row["selection"] == "below_threshold_runner_up":
                details = _summary("Training", ranking, rows[0], row["rival"])
            elif row["selection"] == "confounder_leader":
                details += (f"<p>The rival scored {row['rival']['score']:.3f} "
                            "with the confounder as the target.</p>")
            if not experiment:
                details += "<p>No pair frozen. This case has no held-out comparison.</p>"
        details += _ranking(ranking)
        if experiment:
            p = experiment["frozen"]["prediction"]
            details += (f"<p>Fixed pair · <code>0x{p['candidate_rva']:X}</code> vs "
                        f"<code>0x{p['rival_rva']:X}</code> · "
                        f"{escape(row['selection'].replace('_', ' '))}</p>"
                        f"<details><summary>Prediction and commitment</summary>"
                        f"{escape(p['hypothesis'])} {escape(p['alternative'])} "
                        f"{escape(p['falsifier'])}<br><code>{escape(experiment['commitment'])}"
                        "</code></details>")
        cards.append(f"""<article><strong>{escape(status.replace('_', ' '))}</strong>
            <h2>{escape(actions[case['action']])}</h2>
            Matched negative · {escape(actions[case['negative']])}<br>
            Confounder · {escape(actions[case['confounder']])}
            <p>{escape(', '.join(reasons).replace('_', ' '))}</p>{details}</article>""")
    phase = "Held-out results" if comparisons is not None else "Training results"
    return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{phase} · Guided trials</title>
<style>
body{{max-width:58rem;margin:auto;padding:2rem 5%;background:#eff4f5;color:#183346;
font:16px/1.55 system-ui;overflow-wrap:anywhere}}article,input{{border:1px solid #cadae0;
border-radius:.7rem;padding:1rem 1.4rem;background:white;margin:1rem 0}}
strong{{float:right;color:#006355}}h2,p{{margin:.5rem 0}}input{{font:inherit;
width:100%;box-sizing:border-box}}summary{{cursor:pointer}}code{{color:#205674}}
table{{width:100%;border-collapse:collapse;margin:1em 0;text-align:left}}
td,th{{padding:.4em;border-bottom:1px solid #cadae0}}details{{overflow:auto;margin:.5rem 0}}
summary{{font-weight:600;color:#205674}}tr:hover{{background:#eef7fa}}
</style><h1>{phase}</h1><div>{overview}</div><code>Build {escape(train['build'])}</code>
<p>Manual triggers · {criteria['before_ms']} ms before · {criteria['after_ms']} ms after ·
at least {criteria['min_per_role']} trials per role. Score is the positive hit rate
minus the highest control rate. Both splits need score ≥ {criteria['min_score']}
and margin over the rival ≥ {criteria['min_margin']}.</p>
<p>The top training candidate faces the next strongest positive association, or the
confounder leader if none exists. Ties cannot pass the margin requirement.
Sampling can miss brief activity. An association cannot establish function purpose,
call count or causation. Keep this report private.</p>
<label>Filter {len(cards)} cases by behavior, verdict or RVA
<input type=search id=query placeholder="Search cases"></label>
{''.join(cards)}<p id=empty hidden>No matching cases</p>
<script>
document.querySelector('#query').oninput = e => {{
  for (const card of document.querySelectorAll('article'))
    card.hidden = !card.textContent.toLowerCase().includes(e.target.value.trim().toLowerCase());
  document.querySelector('#empty').hidden = !!document.querySelector('article:not([hidden])');
}};
</script></html>"""
