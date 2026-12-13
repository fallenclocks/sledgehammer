"""Convert private call and field annotations between tabular and structural JSON."""
import argparse
import csv
import io
import json
import re
from pathlib import Path

HEADER = ("build", "provider", "version", "kind", "subject", "target")
SCHEMA = "sledgehammer.structure/1"


def digest_and_source(identity):
    build, provider, version = identity
    if not re.fullmatch("[0-9a-f]{64}", build) or any(
            not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}", x)
            for x in (provider, version)):
        raise ValueError("invalid build, provider or version")
    return identity


def rva(value):
    if isinstance(value, str) and re.fullmatch("0x[0-9a-fA-F]{1,8}", value):
        value = int(value, 16)
    if type(value) is not int or not 0 < value <= 0xffffffff:
        raise ValueError("expected a nonzero 32-bit RVA")
    return value


def field(value):
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}\+0x(0|[1-9A-F][0-9A-F]{0,7}):u(8|16|32|64)", value):
        raise ValueError("invalid canonical field")
    return value


def from_csv(data):
    rows = csv.reader(io.StringIO(data), strict=True)
    if tuple(next(rows, [])) != HEADER:
        raise ValueError("wrong CSV header")
    identity = None
    notes = []
    for row in rows:
        build, provider, version, kind, subject, target = row
        current = digest_and_source((build, provider, version))
        if identity is not None and current != identity:
            raise ValueError("mixed provenance or builds")
        identity = current
        if kind == "call":
            notes.append(dict(kind=kind, caller=rva(subject), callee=rva(target)))
        elif kind in ("read", "write"):
            notes.append(dict(kind=kind, function=rva(subject), field=field(target)))
        else:
            raise ValueError("unknown relation")
    if not notes or len(notes) > 100_000:
        raise ValueError("expected 1 to 100000 notes")
    return dict(zip(HEADER[:3], identity), schema=SCHEMA, notes=notes)


def to_csv(doc):
    if doc.get("schema") == "sledgehammer.context/1":
        doc = doc["neighborhood"]["exchange"]
    if doc["schema"] != SCHEMA or set(doc) != {"schema", "build", "provider", "version", "notes"}:
        raise ValueError("unknown exchange")
    identity = digest_and_source(tuple(doc[k] for k in HEADER[:3]))
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(HEADER)
    if not 1 <= len(doc["notes"]) <= 100_000:
        raise ValueError("CSV needs at least one note to preserve provenance")
    for note in doc["notes"]:
        kind = note["kind"]
        if kind == "call" and set(note) == {"kind", "caller", "callee"}:
            subject, target = rva(note["caller"]), f'0x{rva(note["callee"]):X}'
        elif kind in ("read", "write") and set(note) == {"kind", "function", "field"}:
            subject, target = rva(note["function"]), field(note["field"])
        else:
            raise ValueError("invalid relation")
        writer.writerow((*identity, kind, f"0x{subject:X}", target))
    return buf.getvalue()


def unique(pairs):
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("duplicate JSON field")
    return doc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("from-csv", "to-csv"))
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        with args.source.open("rb") as source:
            data = source.read((16 << 20) + 1)
        if len(data) > 16 << 20:
            raise ValueError("input exceeds 16 MiB")
        text = data.decode("utf-8-sig")
        output = (json.dumps(from_csv(text), indent=2) + "\n" if args.action == "from-csv"
                  else to_csv(json.loads(text, object_pairs_hook=unique)))
        if len(output.encode()) > 16 << 20:
            raise ValueError("output exceeds 16 MiB")
        with args.output.open("x", encoding="utf-8", newline="") as dest:
            dest.write(output)
    except (OSError, csv.Error, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        parser.error(str(exc))
