"""Stage data-only framework profiles and check a trusted extracted Windows bundle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import tomllib

MANIFEST = "sledgehammer.toml"
MIB = 1024 * 1024
LICENSES = {"license", "license-mit", "license-apache", "license-apache-2.0",
            "license-mpl-2.0", "copying", "notice"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unlinked(path):
    for part in reversed((path, *path.parents)):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and
                not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                f"Linked input {part.name}")
    return path


def regular(path):
    require(unlinked(path).is_file(), f"Expected regular file {path.name}")
    return path


def bounded(path, limit):
    with regular(path).open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, f"Empty or oversized file {path.name}")
    return data


def component(name):
    require(isinstance(name, str) and name and len(name) <= 128 and name == name.strip()
            and not name.startswith(".") and not name.endswith(".")
            and not re.search(r'[<>:"/\\|?*\x00-\x1f\x7f]', name)
            and not re.fullmatch(r"con|prn|aux|nul|clock\$|conin\$|conout\$|(?:com|lpt)[0-9¹²³]",
                                 name.partition(".")[0].rstrip().lower()),
            f"Unsafe filename {name!r}")


def slug(value):
    component(value)
    require(value != "custom" and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value),
            f"Invalid or reserved ID {value!r}")
    return value


def relative(name, license_file=False):
    require(isinstance(name, str) and len(name.split("/")) <= 12, "Expected a relative file")
    for part in name.split("/"):
        component(part)
    leaf = name.split("/")[-1].lower()
    if license_file:
        require(leaf in LICENSES or leaf.endswith((".txt", ".md")), "Expected a license text file")
    else:
        require(leaf.endswith(".json"), "Expected a JSON file")
    return name


def items(table, key):
    values = table.get(key, [])
    require(isinstance(values, list) and len(values) <= 32, f"Invalid {key} list")
    return values


def framework(source):
    """Read only explicitly named files. Never discover a binary in a framework."""
    raw = bounded(source / MANIFEST, 65536)
    text = raw.decode("utf-8-sig")
    require(not text.lstrip().startswith(("#!", "MZ")), "Expected a data-only TOML manifest")
    doc = tomllib.loads(text)
    require("id" in doc and isinstance(doc.get("name"), str), "Missing framework ID or name")
    if "notice" in doc:
        notice = doc["notice"]
        require(isinstance(notice, str) and notice.isprintable() and 0 < len(notice.encode()) <= 256,
                "Expected a short single-line notice")
    require(type(doc.get("schema")) is int and doc["schema"] == 1, "Unknown manifest schema")
    require(not set(doc) - {"schema", "id", "name", "notice", "licenses", "profiles"},
            "Unexpected framework setting")
    slug(doc["id"])
    profiles = items(doc, "profiles")
    require(profiles, "Missing profiles")
    files = {MANIFEST: raw}
    names = {MANIFEST.casefold(): MANIFEST}
    keys = {"id", "title", "mode", "theme", "exe", "provisional", "steam_folder",
            "directions", "engine_pack", "diagnostics", "check", "required_checks", "exclude_exes",
            "sync"}
    sync_keys = {"protocol", "library", "table_path", "requirements", "branch_prefix"}

    def include(name, license_file=False):
        relative(name, license_file)
        prefix = []
        for part in name.split("/"):
            prefix.append(part)
            path = "/".join(prefix)
            require(names.setdefault(path.casefold(), path) == path, f"Case collision in {name}")
        if name in files:
            require(not license_file, "Duplicate license")
            return  # Profiles can share a single engine pack.
        data = bounded(source / name, MIB)
        text = data.decode("utf-8")
        require("\0" not in text and not text.lstrip("\ufeff \r\n\t").startswith(("MZ", "\x7fELF", "#!")),
                "Expected a data-only framework file")
        if not license_file:
            require(isinstance(json.loads(text), dict), "Expected a JSON object")
        files[name] = data

    for name in items(doc, "licenses"):
        include(name, True)
    for profile in profiles:
        require(isinstance(profile, dict) and not set(profile) - keys, "Unexpected profile setting")
        require({"id", "title", "exe"} <= profile.keys(), "Missing profile ID, title or executable")
        slug(profile["id"])
        for name in [profile["exe"], *items(profile, "exclude_exes")]:
            component(name)
            require(name.lower().endswith(".exe"), "Expected an executable basename")
        if "steam_folder" in profile:
            component(profile["steam_folder"])
        require(("directions" in profile) == ("engine_pack" in profile), "Unpaired framework files")
        if "check" in profile:
            require(profile["check"] == "project-check-v1" and "directions" in profile,
                    "Unsupported project checker")
        if "sync" in profile:
            sync = profile["sync"]
            require(isinstance(sync, dict) and not set(sync) - sync_keys,
                    "Unexpected sync setting")
            require(sync.get("protocol") == "package-sync-v1", "Unsupported sync protocol")
            lib = sync.get("library")
            require(isinstance(lib, str) and 0 < len(lib) <= 128
                    and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", seg) for seg in lib.split(".")),
                    "Invalid sync library identifier")
            relative(sync.get("table_path"))
            if "requirements" in sync:
                relative(sync["requirements"])
            if "branch_prefix" in sync:
                prefix = sync["branch_prefix"]
                require(isinstance(prefix, str) and 0 < len(prefix) <= 64
                        and ".." not in prefix and "@{" not in prefix
                        and prefix.lower() not in {"main", "master", "head", "origin"}
                        and 1 <= len(prefix.split("/")) <= 4
                        and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", seg)
                                and not seg.endswith(".") and not seg.lower().endswith(".lock")
                                for seg in prefix.split("/")),
                        "Invalid sync branch_prefix")
        if "directions" in profile:
            include(profile["directions"])
            include(profile["engine_pack"])
    return doc, files


def checkers(entries, docs):
    allowed = {doc["id"] for doc in docs if any("check" in p or "sync" in p for p in doc["profiles"])}
    mapped = {}
    for entry in entries:
        key, _, value = entry.partition("=")
        require(key in allowed and key not in mapped, f"Unexpected or duplicate checker {key}")
        path = Path(value)
        require(path.is_absolute() and path.suffix.lower() == ".exe", "Supply a full checker .exe path")
        data = bounded(path, 128 * MIB)
        require(data.startswith(b"MZ"), "Expected a Windows checker binary")
        mapped[key] = data
    return mapped


def write_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
    require(regular(path).read_bytes() == data, f"Copy mismatch for {path.name}")


def verify_layout(root, payloads, trusted):
    """Check exact portable names before entering any declared subdirectory."""
    folder = root / "profiles"
    names = set()
    dirs = set()
    notices = []
    checkers_allowed = set()
    for doc, files in payloads:
        key = doc["id"]
        if any("check" in p or "sync" in p for p in doc["profiles"]):
            checkers_allowed.add(f"{key}.exe")
        if "notice" in doc:
            notices.append(f'{key}: {doc["notice"]}')
        for name in files:
            path = Path(key) / name
            names.add(path.as_posix())
            dirs.update(parent.as_posix() for parent in path.parents if parent != Path("."))
    if notices:
        names.add("NOTICE.txt")
    pending = [folder]
    while pending:
        parent = pending.pop()
        for item in unlinked(parent).iterdir():
            name = item.relative_to(folder).as_posix()
            if unlinked(item).is_dir():
                require(name in dirs, f"Undeclared profile directory {name}")
                pending.append(item)
            else:
                require(name in names and item.is_file(), f"Undeclared profile file {name}")
                names.remove(name)
                if name == "NOTICE.txt":
                    text = bounded(item, 65536)
                    require(sorted(text.splitlines()) == sorted(line.encode() for line in notices), "Unexpected attribution notice")
    require(not names, f"Missing profile files or incorrect casing: {sorted(names)}")
    helpers = root / "checkers"
    if os.path.lexists(helpers):
        for path in unlinked(helpers).iterdir():
            require(path.name in checkers_allowed, f"Unexpected checker {path.name}")
            data = bounded(path, 128 * MIB)
            require(data.startswith(b"MZ"), f"Invalid checker {path.name}")
            if path.stem in trusted:
                require(data == trusted[path.stem], "Packaged checker differs from trusted binary")
            checkers_allowed.remove(path.name)
    for key in trusted:
        require(f"{key}.exe" not in checkers_allowed, f"Missing trusted checker {key}")


def prepare(root, sources, entries):
    """With no sources, verify an existing bundle without changing it."""
    unlinked(root)
    folder = root / "profiles"
    for child in root.iterdir():
        if child.name.casefold() in ("profiles", "checkers"):
            require(child.name == child.name.casefold(), f"Wrong bundle directory casing {child.name}")
    if sources:
        require(not os.path.lexists(folder) and not os.path.lexists(root / "checkers"),
                "Stage into a fresh bundle")
        roots = [s.absolute() for s in sources]
    else:
        roots = sorted(p for p in unlinked(folder).iterdir() if unlinked(p).is_dir())
    require(0 < len(roots) <= 64, "Supply 1 to 64 framework roots")
    payloads = [framework(p) for p in roots]
    docs = [doc for doc, _ in payloads]
    ids = [doc["id"] for doc in docs]
    slugs = [p["id"] for doc in docs for p in doc["profiles"]]
    require(len(set(ids)) == len(ids), "Duplicate framework")
    require(len(set(slugs)) == len(slugs), "Duplicate profile")
    trusted = checkers(entries, docs)
    if sources:
        notices = []
        for doc, files in payloads:
            for name, data in files.items():
                write_file(folder / doc["id"] / name, data)
            if "notice" in doc:
                notices.append(f'{doc["id"]}: {doc["notice"]}')
        if notices:
            write_file(folder / "NOTICE.txt", ("\n".join(notices) + "\n").encode())
        for key, data in trusted.items():
            write_file(root / "checkers" / f"{key}.exe", data)
    else:
        require([p.name for p in roots] == ids, "Installed framework folder does not match ID")
    verify_layout(root, payloads, trusted)
    return payloads, trusted


def synthetic_image():
    """A small x64 PE parser fixture with a data section, no code and no entry point."""
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<HH", data, 68, 0x8664, 1)
    struct.pack_into("<HHH", data, 84, 240, 0x22, 0x20B)
    struct.pack_into("<QII", data, 112, 0x140000000, 4096, 512)
    struct.pack_into("<II", data, 144, 8192, 512)
    struct.pack_into("<I", data, 196, 16)
    struct.pack_into("<8sIIII", data, 328, b".rdata", 512, 4096, 512, 512)
    struct.pack_into("<I", data, 364, 0x40000040)
    return bytes(data)


def verify_activity(smoke, opened, temp):
    require(smoke(*opened, "--activity") == {"sessions": []}, "Unexpected initial activity")
    preview = smoke(*opened, "--assistant", "codex", "--desktop-activity")
    require("--desktop-activity" in json.dumps(preview["rows"]), "Activity missing from preview")
    for flags in [(), ("--desktop-activity",)]:
        preview = smoke(*opened, "--assistant", "antigravity", *flags)
        entry = json.loads(preview["rows"][0][1])["mcpServers"]["sledgehammer_research"]
        require(set(entry) == {"command", "args"} and len(entry["args"]) == (6 if flags else 4)
                and (not flags or entry["args"][-2:] == ["--desktop-activity", "antigravity"]),
                "Unexpected Antigravity preview")
    require(smoke(*opened, "--activity") == {"sessions": []}
            and not (temp / "Sledgehammer/Activity").exists(), "Preview wrote activity")
    diagnostic = smoke(*opened, "--assistant", "local-check", "--desktop-activity")
    require(diagnostic["headline"] == "Local check passed", "Local MCP check failed")
    session, = smoke(*opened, "--activity")["sessions"]
    require(session["client"] == "LocalCheck" and session["closed"] is True and session["active"] is None
            and any(event["tool"] == "ExplainEvidence" and event["outcome"] == "Succeeded"
                    for event in session["recent"]), "Missing completed local evidence check")


def verify_doctor(smoke, opened, temp):
    doctor = temp / "doctor.json"
    report = {"schema_version": 1, "ok": True,
              "summary": {"ok": 1, "fail": 0, "warn": 0, "info": 0},
              "checks": [{"id": "sample", "status": "ok", "title": "Synthetic check"}]}
    doctor.write_text(json.dumps(report), encoding="utf-8")
    require(smoke(*opened, "--doctor", doctor)["total"] == 1, "Missing diagnostic")
    report["ok"] = False
    doctor.write_text(json.dumps(report), encoding="utf-8")
    smoke(*opened, "--doctor", doctor, reject=True)


def routes(page):
    return page["profiles"] if page["kind"] == "choices" else [page]


def verify_launcher(smoke, launcher, excluded, targets):
    # An excluded launcher for one profile may be another game's main executable.
    expected = targets.get(launcher.name.lower(), set())
    if not expected:
        smoke("--inspect", launcher, reject=True)
        return
    pages = routes(smoke("--inspect", launcher))
    actual = {page["slug"] for page in pages}
    require(excluded not in actual and actual == expected and len(pages) == len(expected),
            f"Incorrect launcher routing for {launcher.name} in {excluded}")


def exercise(root, temp, payloads, authorized):
    desktop, discover, _ = [regular(root / f"sledgehammer-{tool}.exe") for tool in ("desktop", "discover", "mcp")]
    env = {**os.environ, **{key: str(temp) for key in (
        "LOCALAPPDATA", "APPDATA", "USERPROFILE", "HOME", "XDG_STATE_HOME", "ProgramFiles(x86)")}}
    env.pop("SLEDGEHAMMER_FRAMEWORKS", None)

    def call(*args, reject=False):
        result = subprocess.run(args, cwd=temp, env=env, capture_output=True, timeout=180)
        if reject:
            require(result.returncode in (1, 2), "Expected an explicit refusal")
            return
        require(result.returncode == 0, result.stderr.decode(errors="replace")[:500])
        return json.loads(result.stdout)

    def smoke(*args, **kwargs):
        return call(desktop, "--smoke", *args, **kwargs)

    cards = smoke("--profiles")
    expected = {p["id"] for doc, _ in payloads for p in doc["profiles"]}
    require(len(cards) == len(expected) and {c.get("slug") for c in cards} == expected,
            f"Invalid or ambiguous profile catalog: {[c.get('error') for c in cards if 'error' in c]}")
    require(smoke("--preset", "custom")["scope"] == "folder", "Wrong custom scope")
    targets = {}
    for doc, _ in payloads:
        for profile in doc["profiles"]:
            targets.setdefault(profile["exe"].lower(), set()).add(profile["id"])
    first = True
    for doc, files in payloads:
        key = doc["id"]
        folder = root / "profiles" / key
        checkout = temp / "source" / key
        for name, data in files.items():
            write_file(checkout / name, data)
        foreign = checkout / "project.json"
        original = b'{"name":"unrelated framework project"}'
        write_file(foreign, original)
        slugs = {p["id"] for p in doc["profiles"]}
        for source in (folder, checkout, checkout / MANIFEST):
            pages = routes(smoke("--inspect", source))
            require({p["slug"] for p in pages} == slugs and all(p["kind"] == "framework" for p in pages),
                    "Framework choices do not match the manifest")
        smoke("--inspect", foreign, reject=True)
        require(foreign.read_bytes() == original, "Foreign manifest changed")
        for p in doc["profiles"]:
            label = p["id"]
            card = smoke("--preset", label)
            require(card in cards and card["installed"] and card["framework_id"] == key and
                    card["exe"] == p["exe"] and card["scope"] == "exe-only" and
                    card["context"] is ("directions" in p) and card["provisional"] is p.get("provisional", False)
                    and card["check"] is ("check" in p) and card["diagnostics"] is ("diagnostics" in p),
                    f"Incorrect preset {label}")
            install = temp / "install" / label
            game = install / p["exe"]
            write_file(game, synthetic_image())
            write_file(install / "broken.dll", b"broken")
            for name in p.get("exclude_exes", []):
                write_file(install / name, synthetic_image())
                verify_launcher(smoke, install / name, label, targets)
            for source in (game, install):
                pages = routes(smoke("--inspect", source))
                require(any(page["slug"] == label and page["ready"] and page["scope"] == "exe-only"
                            for page in pages), f"Wrong game routing for {label}")
            project = temp / "projects" / label
            args = [discover, "run", install, "--exe", game.name, "--exe-only", "--out", project, "--json"]
            pins = {}
            if "directions" in p:
                directions, pack = folder / p["directions"], folder / p["engine_pack"]
                row, = call(discover, "directions", "check", directions, "--pack", pack, "--json")
                require(row["ok"], "Invalid directions")
                args.extend(["--engine-pack", pack, "--directions", directions])
                pins = {k: hashlib.sha256(files[p[k]]).hexdigest() for k in ("engine_pack", "directions")}
            report = call(*args)
            require(not report["partial"] and report["index"]["examined"] == 1, "Incomplete disk run")
            manifest = json.loads(Path(report["report"]["manifest"]).read_bytes())
            saved = manifest["offline_run"]["inputs_sha256"]
            require(all(saved.get(k) == pins.get(k) for k in ("engine_pack", "directions")), "Wrong profile pins")
            for source in (project, project / "project.json"):
                require(smoke("--inspect", source)["kind"] == "project", "Project routing failed")
            pointers = (project / "project.json", project / "report.html")
            before = [path.read_bytes() for path in pointers]
            opened = ("--project", project)
            if first:
                verify_activity(smoke, opened, temp)
                first = False
            if "diagnostics" in p:
                verify_doctor(smoke, opened, temp)
            if key in authorized and "check" in p:
                require(regular(root / "checkers" / f"{key}.exe").read_bytes() == authorized[key],
                        "Trusted checker changed")
                require(smoke(*opened).get("profile") == label,
                        f"Cannot exercise {key} for {label}. This synthetic report does not identify "
                        "one profile. Multiple modes may share the same executable and profile pins.")
                verify = (*opened, "--framework-check")
                result = smoke(*verify, game)
                require(result["total"] == 6 + len(p.get("required_checks", [])), "Incomplete checker result")
                require(smoke(*verify, f'"{game}"')["headline"] == result["headline"], "Quoted path failed")
                game.write_bytes(synthetic_image() + b"changed")
                smoke(*verify, game, reject=True)
            require([path.read_bytes() for path in pointers] == before, "Verification changed project or report")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--framework", action="append", type=Path, default=[], help="Stage a framework root")
    parser.add_argument("--checker", action="append", default=[], help="Explicitly trusted ID=FULL_PATH_TO.exe")
    parser.add_argument("--exercise-checkers", action="store_true",
                        help="Run mapped checkers on synthetic builds in an existing bundle")
    args = parser.parse_args()
    if args.exercise_checkers and (not args.checker or args.framework):
        parser.error("--exercise-checkers requires --checker mappings and an existing bundle without --framework")
    root = args.bundle.absolute()
    payloads, trusted = prepare(root, args.framework, args.checker)
    with tempfile.TemporaryDirectory() as temp:
        exercise(root, Path(temp), payloads, trusted if args.exercise_checkers else {})
    print("Profile checks passed")


if __name__ == "__main__":
    main()
