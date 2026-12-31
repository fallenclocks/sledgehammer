"""Build-local summaries of Sledgehammer's structured type reports."""
from collections import Counter, defaultdict
from html import escape
from itertools import combinations

from bridge import read, write
from reconstruction import inventory, named


def load(path):
    report = read(path)
    if report.get("schema") != "sledgehammer.frozen-types/1" or not report.get("build"):
        raise ValueError("expected a type report with a build identity")
    return report


def counts(report):
    types = report["types"]
    fields = [f for t in types for f in t.get("fields", [])]
    partial = sum(not named(t["name"]) and any(named(f["name"]) for f in t.get("fields", []))
                  for t in types)
    return dict(types=len(types), named_types=sum(named(t["name"]) for t in types),
                unnamed_types_with_named_fields=partial,
                fields=len(fields), named_fields=sum(named(f["name"]) for f in fields),
                named_sure_fields=sum(named(f["name"]) and f.get("grade") == "sure"
                                      and f.get("offset") is not None for f in fields),
                functions=len(report.get("functions", [])) + sum(len(t.get("functions", [])) for t in types),
                choices=sum(len(group["values"]) for group in report.get("values", [])))


def related(report):
    """Record overlap without assigning types a name, a role or a common parent."""
    types = report["types"]
    owners = defaultdict(set)
    for i, t in enumerate(types):
        for f in t.get("fields", []):
            if f["name"]:
                owners[f["name"]].add(i)
    # Ignore common members. A pair is counted at most once per field identifier.
    overlaps = Counter(pair for ids in owners.values() if 2 <= len(ids) <= 12
                       for pair in combinations(sorted(ids), 2))
    for (a, b), count in overlaps.most_common():
        if count < 3:
            break
        left = {f["name"] for f in types[a]["fields"]}
        shared = sorted({f["name"] for f in types[b]["fields"]
                         if f["name"] in left and f["name"] and len(owners[f["name"]]) <= 12})
        yield dict(rows=[a, b], types=[types[a]["name"], types[b]["name"]], shared=shared)


def compare(current, earlier):
    return compare_reports(load(current), load(earlier))


def compare_reports(a, b):
    if a["build"] != b["build"]:
        raise ValueError("select type reports from the same build")

    def members(report):
        # A name used by two types can't resolve which one the new field belongs to.
        freq = Counter(t["name"] for t in report["types"] if named(t["name"]))
        return {t["name"]: {(f["name"], f.get("offset")) for f in t.get("fields", [])
                            if named(f["name"])}
                for t in report["types"] if freq[t["name"]] == 1}, set(freq)

    left, new = members(a)
    right, old = members(b)
    changed = []
    for key in sorted(left.keys() & right.keys()):
        if left[key] != right[key]:
            order = lambda pair: (pair[0], str(pair[1]))
            changed.append(dict(type=key, added=sorted(left[key] - right[key], key=order),
                                absent=sorted(right[key] - left[key], key=order)))
    def vocabulary(report):
        return {f["name"] for t in report["types"] for f in t.get("fields", []) if named(f["name"])}
    words, previous = vocabulary(a), vocabulary(b)
    return dict(build=a["build"], shared=len(new & old), added=sorted(new - old),
                absent=sorted(old - new), field_changes=changed,
                new_field_names=sorted(words - previous), absent_field_names=sorted(previous - words),
                comparable_types=len(left.keys() & right.keys()))


def baseline(root, build, *, reports=None):
    # Only select a completed, same-build file scan from this private workspace.
    for parent in sorted(root.glob("passive-files-*"), key=lambda p: p.stat().st_mtime, reverse=True):
        path = parent / "data.json"
        if not path.is_file():
            continue
        try:
            if read(parent / "status.json")["status"] != "finished":
                continue
            candidate = load(path)
            if candidate["build"] == build:
                if reports is not None:
                    reports[path] = candidate
                return path
        except (OSError, KeyError, TypeError, ValueError):
            continue
    return None


def catalog(folder, sources, summary, earlier=None, *, parsed=None):
    """Keep the full source reports intact. Include only readable names in the index."""
    parsed = parsed or {}
    reports = {name: parsed[path] if path in parsed else load(path) for name, path in sources.items()}
    builds = {r["build"] for r in reports.values()}
    if len(builds) > 1:
        raise ValueError("the game changed during the scan")
    summary["build"] = next(iter(builds), None)
    neighbors = defaultdict(list)
    for name, report in reports.items():
        summary[name] = counts(report)
        links = list(related(report))
        if links:
            write(folder / f"{name}-related.json", dict(build=report["build"], pairs=links))
            summary[name]["related_pairs"] = len(links)
            for link in links:
                a, b = link["rows"]
                for i, j in [(a, b), (b, a)]:
                    other = report["types"][j]["name"] or f"row {j}"
                    neighbors[name, i].append(f'{other} ({len(link["shared"])})')
    difference = None
    if earlier:
        difference = compare_reports(reports["snapshot"], parsed[earlier] if earlier in parsed else load(earlier))
        write(folder / "difference.json", difference)
        summary["comparison"] = dict(baseline=str(earlier), shared=difference["shared"],
                                     added=len(difference["added"]), absent=len(difference["absent"]),
                                     field_changes=len(difference["field_changes"]),
                                     comparable_types=difference["comparable_types"],
                                     new_field_names=len(difference["new_field_names"]))
    gaps = {s: "unsupported" for s in ("program", "data", "snapshot") if summary.get(s) == "no list detected"}
    audit = inventory(folder, reports, gaps=gaps)
    if reports:
        summary["reconstruction"] = {k: audit[k] for k in ("records", "aliases", "verified_roles")}
    write(folder / "summary.json", summary)
    with (folder / "index.html").open("x", encoding="utf-8") as page:
        def emit(line):
            print(line, file=page)
        emit("""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1">
<title>Discovery inventory</title><style>
body{max-width:1000px;margin:4vw auto;padding:0 22px;background:#101921;color:#eff4fa;font:16px/1.55 system-ui}
small,a,strong{color:#98ecd9}h1{font-size:36px;letter-spacing:-1px}p{max-width:78ch}
article{padding:7px 0;border-top:1px solid #344453;overflow-wrap:anywhere}
input{border:1px solid #567686;background:#142a36;color:white;padding:12px;font-size:16px;max-width:90%}
</style><small>SLEDGEHAMMER &nbsp; / &nbsp; PRIVATE INVENTORY</small><h1>Discovery inventory</h1>
<p>These are names and structural leads. A readable name or a matching layout alone cannot establish
what changes during play. The source reports retain unnamed records and the evidence for each field.</p>""")
        emit(f'<p><a href="reconstruction.json">Coverage</a> · '
             f'<a href="records.jsonl">{audit["records"]:,} observed records</a> · '
             f'<a href="aliases.jsonl">{audit["aliases"]:,} unverified suggestions</a>. '
             'The total number of records in the game is unknown.</p>')
        if not reports:
            emit("<p>No type list detected in the selected source. See the local logs for coverage.</p>")
        if "copy_mib" in summary:
            emit(f'<p>The snapshot covered {summary["copy_mib"]:,} MiB, including '
                 f'{summary["unread_mib"]:,} MiB that could not be read. Sizes are rounded down.</p>')
        if "offline_steps" in summary:
            emit('<p><a href="first-look.json">Installation inventory</a></p>')
            if "home_inventory" in summary:
                emit('<p><a href="home/index.html">Separate inventory for the game library</a></p>')
            for step in summary["offline_steps"]:
                emit(f"<p>{escape(step)}</p>")
        for name in reports:
            c = summary[name]
            emit(f'<h2>{escape(name.title())}</h2><p><a href="{escape(sources[name].name)}">Source report</a> · '
                 f'{c["named_types"]:,} of {c["types"]:,} types and {c["named_fields"]:,} '
                 f'of {c["fields"]:,} fields have readable names. The reader marks '
                 f'{c["named_sure_fields"]:,} named field locations as sure. '
                 f'{c["functions"]:,} functions and {c["choices"]:,} listed choices.</p>')
            if c["unnamed_types_with_named_fields"]:
                emit(f'<p>{c["unnamed_types_with_named_fields"]:,} unnamed types still have readable fields. '
                     'Identifiers beginning with # have no resolved name.</p>')
            if c.get("related_pairs"):
                emit(f'<p><a href="{name}-related.json">{c["related_pairs"]:,} pairs</a> share at least three '
                     'field identifiers that each appear in at most twelve types. The number in parentheses '
                     'counts shared identifiers. This similarity does not establish a common purpose.</p>')
        if difference:
            d = summary["comparison"]
            emit(f'<h2>Compared with the earlier report</h2><p>{d["shared"]:,} shared type names, '
                 f'{d["added"]:,} newly seen and {d["absent"]:,} missing. Named field or offset differences '
                 f'in {d["field_changes"]:,} of {d["comparable_types"]:,} unambiguous types. '
                 f'{d["new_field_names"]:,} new field names across all types. '
                 'A missing entry may reflect incomplete coverage. <a href="difference.json">Details</a></p>')
        emit("""<h2>Readable names</h2><p><input type=search placeholder="Filter names" aria-label="Filter names">
 <span id="count"></span></p>""")
        def entry(source, label, detail):
            emit(f"<article><small>{escape(source)}</small> &nbsp; <strong>{escape(label)}</strong> "
                 f"{escape(detail)}</article>")
        for name, report in reports.items():
            for i, t in enumerate(report["types"]):
                fields = [f["name"] for f in t.get("fields", []) if named(f["name"])]
                functions = [f["name"] for f in t.get("functions", []) if named(f["name"])]
                links = neighbors.get((name, i), [])[:3]
                if named(t["name"]) or fields or functions or links:
                    detail = " · ".join(fields + functions)
                    if links:
                        detail += "  |  Shared fields with " + ", ".join(links)
                    entry(name, t["name"] or f"Unnamed type at row {i}", detail)
            for f in report.get("functions", []):
                if named(f["name"]):
                    entry(name, f["name"], "Function")
            for group in report.get("values", []):
                entry(name, group.get("name") or "Choices", " · ".join(str(k) for k, _ in group["values"]))
        emit("""<script>
const rows = Array.from(document.querySelectorAll('article'), el => [el,el.textContent.toLowerCase()]);
const query = document.querySelector('input');
function filter() {
  const term = query.value.trim().toLowerCase();
  let hits = 0;
  for (const [el,text] of rows) {
    el.hidden = !text.includes(term);
    if (!el.hidden) hits++;
  }
  document.querySelector('#count').textContent = hits + ' entries';
}
query.addEventListener('input',filter);
filter();
</script>""")
    return summary
