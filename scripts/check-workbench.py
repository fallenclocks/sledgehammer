"""Run the generated patch drill locally. Python 3.11+ and the locked Rust toolchain."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
LIBRARY = "demo.health"
FEATURES = (("health.get", 90, "function", "health"),
            ("health.set", 91, "function", "health"),
            ("health.value", 75, "field_offset", "stats"))
RELEASES = "ABCD"
TOOLS = {"explain_evidence", "next_experiment"}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, cwd=ROOT, env=None, stdin=None, code=0):
    proc = subprocess.run(args, cwd=cwd, env=env, input=stdin, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE if code == 1 else None,
                          text=True, encoding="utf-8", timeout=1800)
    check(proc.returncode == code, f"{Path(args[0]).name} returned {proc.returncode}, expected {code}")
    if code == 1:
        check("wrong library, build" in proc.stderr, "unexpected refusal reason")
    return proc.stdout


def requirements():
    features = []
    for name, number, kind, domain in FEATURES:
        dep = dict(id=number, kind=kind, domain=domain, contract_revision=1)
        features.append(dict(name=name, dependencies=[dep]))
    features[0]["dependencies"].append(dict(features[1]["dependencies"][0], optional=True))
    return dict(library=LIBRARY, features=features)


def verify_numeric(report, truth, held):
    check(report["compatible"] is not held and report["trust"] == "unsigned", "unexpected trust or compatibility")
    for feature, spec in zip(report["features"], FEATURES, strict=True):
        name, number, _, _ = spec
        disabled = held and number == 91
        check(feature["name"] == name and feature["enabled"] is not disabled, "feature isolation failed")
        deps = feature["dependencies"]
        check(len(deps) == (2 if number == 90 else 1), "missing dependency")
        for i, dep in enumerate(deps):
            expected = 91 if i else number
            check(dep["id"] == expected and dep["optional"] is bool(i), "selector changed")
            if held and expected == 91:
                check(dep["reason"] == "held" and "location" not in dep, "held ID exposed")
            else:
                key = "health.set" if i else name
                check(dep["reason"] is None and dep["location"] == truth[key], "wrong numeric binding")


def assistant(binary, project, build):
    cmd = [binary, "--assistant-project", project]
    desc = json.loads(run(*cmd, "--describe"))
    check(desc["mode"] == "assistant-read-only" and desc["build"] == build
          and set(desc["allowedTools"]) == TOOLS, "unexpected assistant permissions")
    pin = desc["pin"]
    codex = tomllib.loads(run(*cmd, "--client-config", "codex"))["mcp_servers"]["sledgehammer_research"]
    claude = json.loads(run(*cmd, "--client-config", "claude"))["mcpServers"]["sledgehammer_research"]
    antigravity = json.loads(run(*cmd, "--client-config", "antigravity"))["mcpServers"]["sledgehammer_research"]
    expected = dict(command=str(binary), args=["--assistant-project", str(project), "--pin", pin])
    check(codex == antigravity == expected and claude == dict(expected, type="stdio"),
          "unexpected client configuration")
    requests = [("initialize", {}), ("tools/list", {})]
    requests += [("tools/call", dict(name=name, arguments={})) for name in sorted(TOOLS) + ["approve"]]
    stream = "".join(json.dumps(dict(jsonrpc="2.0", id=i, method=m, params=p)) + "\n"
                     for i, (m, p) in enumerate(requests))
    replies = [json.loads(line) for line in run(*cmd, "--pin", pin, stdin=stream).splitlines()]
    check([r["id"] for r in replies] == list(range(len(requests))), "missing MCP reply")
    info, listing, facts, test, denied = [r["result"] for r in replies]
    check(info["serverInfo"] == desc and {t["name"] for t in listing["tools"]} == TOOLS,
          "MCP description differs from server")
    check(all(r["structuredContent"]["pin"] == pin for r in (facts, test))
          and denied["isError"] is True, "unverified response or approval allowed")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolved(path):
    # Rust canonical paths on Windows may use the verbatim drive or UNC prefix.
    value = str(path.resolve())
    if os.name == "nt" and value.startswith("\\\\?\\"):
        value = value[4:]
        if value.startswith("UNC\\"):
            value = "\\\\" + value[4:]
    return Path(value)


def check_brief_args(argv, discover, project, exe):
    check(isinstance(argv, list) and len(argv) == 11 and all(isinstance(arg, str) for arg in argv)
          and argv[1:4] == ["goals", "brief", "--project"] and argv[5] == "--exe"
          and argv[7] == "--goal" and argv[8] and not argv[8].startswith("-")
          and argv[9:] == ["--redact", "--json"], "unexpected game brief command")
    for index, expected in ((0, discover), (4, project), (6, exe)):
        actual = Path(argv[index])
        check(actual.is_absolute() and resolved(actual) == resolved(expected), "unexpected game brief path")


def game_folder(tmp, source, discover, desktop):
    cwd = tmp / "Game check"
    install = cwd / "Synthetic Game"
    workspace = cwd / "Private workspace"
    exe = install / "Sample" / "Binaries" / "Win64" / "Sample-Win64-Shipping.exe"
    exe.parent.mkdir(parents=True)
    companion = exe.with_name("PrivateLogic.dll")
    unsupported = exe.with_name("PrivateGame.dll")
    unsupported.write_bytes(b"unsupported synthetic companion")
    for path in (exe, install / "Launcher.exe", companion):
        path.write_bytes(source.read_bytes())

    def snapshot():
        return {p.relative_to(install): (p.stat().st_mtime_ns, digest(p) if p.is_file() else None)
                for p in [install, *install.rglob("*")]}

    before = snapshot()
    setup = json.loads(run(desktop, "--smoke", "--inspect", install, cwd=cwd))
    check(setup["exe"] == exe.name and setup["scope"] == "exe-only", "wrong Desktop game selection")
    question = "PrivateCanary save investigation"
    output = run(discover, "game", install, "--workspace", workspace, "--question", question, cwd=cwd)
    result = json.loads(output)
    check(result["focus"]["goal_id"] == "core.save_load", "wrong game question focus")
    build = digest(source)
    check(result["schema"] == "sledgehammer.game/1" and result["status"] == "ready"
          and Path(result["selected"]) == exe.relative_to(install) and result["build"] == build,
          "wrong game selection or build")
    local = result["local"]
    project, report = Path(local["project"]), Path(local["report"])
    check(Path(local["exe"]).is_absolute() and resolved(Path(local["exe"])) == resolved(exe),
          "wrong game executable")
    inventory = Path(local["inventory"])
    for path in (project, report, inventory):
        check(path.is_absolute() and resolved(path).is_relative_to(resolved(workspace))
              and not resolved(path).is_relative_to(resolved(install)), "game output outside private workspace")
    check(project.is_dir() and report.is_file() and report.stat().st_size > 0, "missing game project or report")
    saved = inventory.read_text(encoding="utf-8")
    for marker in ("PrivateCanary", companion.stem, unsupported.stem):
        check(marker.lower() not in (output + saved).lower(), "private question or companion leaked")
    pin = result["installation_digest"]
    check(len(pin) == 64 and pin != build and all(c in "0123456789abcdef" for c in pin),
          "missing companion-aware installation digest")
    check(result["focus"]["installation_digest"] == pin and result["focus"]["build"] == build,
          "wrong game focus identity")
    modules = result["companions"]["modules"]
    check(any(m["sha256"] == build and m["status"] == "indexed" for m in modules)
          and any(m["sha256"] == digest(unsupported) and m["status"] == "invalid_or_unsupported_pe"
                  for m in modules), "wrong companion handling")
    capabilities = json.loads(saved)
    rows = capabilities.pop("rows")
    check(capabilities == result["inventory"] and capabilities["schema"] == "sledgehammer.capabilities/1"
          and capabilities["build"] == build and capabilities["installation_digest"] == pin,
          "wrong saved game inventory")
    preview = capabilities["package_preview"]
    check(preview["eligible"] == 0 and preview["activated"] is False and capabilities["activated"] == 0
          and any(row["goal_id"] == "core.save_load" for row in rows)
          and all(row["installation_digest"] == pin and row["package_preview_eligible"] is False
                  and row["activated"] is False for row in rows), "unsafe or stale fresh game inventory")
    argv = result["next_argv"]
    check_brief_args(argv, discover, project, exe)
    check(argv[8] == result["focus"]["goal_id"], "wrong game brief goal")
    brief = json.loads(run(discover, *argv[1:], cwd=cwd))
    check(brief["goal"]["id"] == argv[8], "brief does not match focus")
    check(brief["redacted"] is True and brief["build"] == build, "wrong or unredacted game brief")
    page = json.loads(run(desktop, "--smoke", "--project", project, cwd=cwd))
    check(page["build"] == build and page["indexed"] > 0, "wrong Desktop game project")
    check(snapshot() == before, "game installation changed")
    print("Game folder passed", flush=True)


def build_folder(folder):
    # D is a reviewed successor on the unchanged C executable.
    return folder.with_name("C") if folder.name == "D" else folder


def verify_impact(impact, version, build, parent):
    held = version == "C"
    check(impact["schema"] == "sledgehammer.package-impact/1"
          and impact["library"] == LIBRARY and impact["build"] == build
          and impact["release"] == RELEASES.index(version) + 1
          and impact["parent_sha256"] == digest(parent / "manifest.json")
          and impact["previous_build"] == digest(parent.parent / "sample.exe"),
          "wrong comparison history")
    check(impact["totals"] == dict(required=3, available=2 if held else 3, optional=1,
                                   optional_available=0 if held else 1, held=2 if held else 0,
                                   missing=0, unscored=4), "wrong impact totals")
    changes = {
        "B": ("moved", "moved", "moved", "unchanged"),
        "C": ("unchanged", "held", "held", "moved"),
        "D": ("unchanged", "restored", "restored", "unchanged"),
    }[version]
    if version == "D":
        check(impact["previous_build"] == build, "restoration changed build")
    for i, (row, change) in enumerate(zip(impact["rows"], changes, strict=True)):
        check(row["feature"] == ("health.get", "health.get", "health.set", "health.value")[i]
              and row["id"] == ("90", "91", "91", "75")[i]
              and row["optional"] is (i == 1) and row["enabled"] is not (held and i == 2)
              and row["reason"] == ("held" if change == "held" else None)
              and row["change"] == change and row["address_reused"] is (version == "B" and i == 0),
              "wrong dependency impact")


def verify_page(page, version, build):
    count = 2 if version == "C" else 3
    check(page["build"] == build and page["total"] == 4 and len(page["rows"]) == 4
          and f"release {RELEASES.index(version) + 1}" in page["headline"]
          and LIBRARY in page["headline"] and f"{count} of 3 features enabled" in page["headline"]
          and "Unsigned" in page["note"], "wrong compatibility page")
    if version != "A":
        check("Parent digest checked" in page["note"], "parent not verified")
    rows = page["rows"]
    if version == "D":
        check(all("Enabled" in title and "Available" in title for title, _ in rows),
              "Desktop did not restore all dependencies")
    if version == "B":
        check("Address reused" in rows[0][1], "missed address reuse")
    if version == "C":
        check("Enabled" in rows[1][0] and "held (optional" in rows[1][0]
              and "Withheld" in rows[2][0] and "held (required" in rows[2][0]
              and "Field offset changed" in rows[3][1], "incorrect Desktop hold or movement")


def refused(*args):
    proc = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=60)
    check(proc.returncode == 1 and not proc.stdout, "invalid history or summary was accepted")


def preview(desktop, folder, req, parent=None):
    cmd = [desktop, "--smoke", "--project", build_folder(folder) / "project",
           "--package", folder / "package",
           "--requirements", req]
    if parent:
        cmd.extend(["--parent", parent])
    return cmd


def compatibility(discover, desktop, folder, req, build, summaries):
    version = folder.name
    parent = {"B": "A", "C": "B", "D": "C"}.get(version)
    prior = folder.parent / parent / "package" if parent else None
    cli = [discover, "check-package", "--package", folder / "package", "--exe",
           build_folder(folder) / "sample.exe", "--requirements", req]
    options = ["--compare-parent", prior] if prior else []
    report = json.loads(run(*cli, *options, code=2 if version == "C" else 0))
    trust = report["trust"]
    check(trust["mode"] == "unsigned" and trust["build"] == build and trust["library"] == LIBRARY
          and trust["release"] == RELEASES.index(version) + 1
          and trust["parent_sha256"] == (digest(prior / "manifest.json") if prior else None)
          and trust["manifest_sha256"] == digest(folder / "package/manifest.json")
          and trust["payload_sha256"] == digest(folder / "package/table.shrt")
          and report["compatible"] is (version != "C"), "incorrect package identity")
    if prior:
        verify_impact(report["impact"], version, build, prior)
    (folder / "compatibility.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    cmd = preview(desktop, folder, req, prior)
    verify_page(json.loads(run(*cmd)), version, build)
    if summaries:
        args = [*cmd, "--framework-report"]
        page = json.loads(run(*args, summaries / f"{version}.json"))
        verify_page(page, version, build)
        framework = json.loads((summaries / f"{version}.json").read_bytes())["framework"]
        check(framework and framework in page["note"] and "Advisory only" in page["note"]
              and all(("Held" if version == "C" and i in (1, 2) else "Included") in detail
                      for i, (_, detail) in enumerate(page["rows"])), "wrong framework preview")
        refused(*args, summaries / ("B.json" if version == "A" else "A.json"))
        if version in "CD":
            refused(*args, summaries / ("D.json" if version == "C" else "C.json"))
    if version in "CD":
        changed = folder.parent / f"Changed parent for {version}"
        changed.mkdir()
        (changed / "manifest.json").write_bytes((prior / "manifest.json").read_bytes() + b" ")
        (changed / "table.shrt").write_bytes((prior / "table.shrt").read_bytes())
        for invalid in (folder.parent / "A/package", changed):
            refused(*cli, "--compare-parent", invalid)
            refused(*preview(desktop, folder, req, invalid))


def save_example(dest, fixtures, req, summaries):
    """Only export project metadata, observations, stripped packages and reports."""
    dest.mkdir(parents=True)
    (dest / "requirements.json").write_bytes(req.read_bytes())
    for version in RELEASES:
        folder = fixtures / version
        paths = ["package/manifest.json", "package/table.shrt", "compatibility.json"]
        if version != "D":
            project = folder / "project/project.json"
            revision = json.loads(project.read_bytes())["revision"]
            check(len(revision) == 64 and all(c in "0123456789abcdef" for c in revision),
                  "invalid project revision")
            paths.append("project/project.json")
            paths.extend(f"project/revisions/{revision}/{name}" for name in
                         ("sources.jsonl", "observations.json", "summary.json"))
        for name in paths:
            output = dest / version / name
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as stream:
                stream.write((folder / name).read_bytes())
        if summaries:
            (dest / version / "framework.json").write_bytes((summaries / f"{version}.json").read_bytes())
    index = """# Synthetic patch example

Open A/project, B/project or C/project in Desktop. In the package view use
the matching package folder and the shared requirements.json. Use A/package
as the parent of B and B/package as the parent of C. Each compatibility.json
contains the unsigned check and, after A, the comparison with the prior release.
B reuses an address. C holds the setter and moves the field. A separate review
restores the setter in D on the same build. Keep C/project open, select D/package
and use C/package as its parent. Use the summary for the selected release.
These projects include inventory and observations only. Full analysis caches are omitted.

From this directory with the trusted Desktop executable on PATH run

    sledgehammer-desktop --smoke --project C/project --package D/package --requirements requirements.json --parent C/package"""
    if summaries:
        index += " --framework-report D/framework.json\n\nEach framework.json is a local Fable-EXT summary."
    (dest / "README.md").write_text(index + "\n", encoding="utf-8")


def resolve_tools(target, bin_dir=None, ext=None):
    """Return paths to (desktop, discover, mcp) binaries, verifying prebuilt ones exist."""
    if ext is None:
        ext = ".exe" if os.name == "nt" else ""
    tool_dir = bin_dir if bin_dir is not None else target
    tools = tuple(tool_dir / (name + ext) for name in
                  ("sledgehammer-desktop", "sledgehammer-discover", "sledgehammer-mcp"))
    if bin_dir is not None:
        for path in tools:
            check(path.is_file(), f"missing prebuilt tool: {path}")
    return tools


def drill(tmp, target, fable, example, *, release=False, bin_dir=None):
    fixtures = tmp / "Patch Fixtures"
    env = dict(os.environ, SLEDGEHAMMER_PATCH_FIXTURES=str(fixtures))
    env.pop("SLEDGEHAMMER_FRAMEWORK_REPORTS", None)
    profile = ("--release",) if release else ()
    test = "address_reuse_and_field_movement_require_fresh_evidence"
    run("cargo", "test", *profile, "--locked", "-p", "sledgehammer-discover", "--test",
        "patch_review", test, "--", "--exact", env=env)
    run("cargo", "build", *profile, "--locked", "-p", "sledgehammer-scan", "--example",
        "numeric_client", "--features", "address-package")
    if bin_dir is None:
        run("cargo", "build", *profile, "--locked", "-p", "sledgehammer-mcp", "-p",
            "sledgehammer-discover", "-p", "sledgehammer-autopilot")
        # The Desktop is a workspace of its own; share this workspace's target directory.
        run("cargo", "build", *profile, "--locked", "--manifest-path",
            "crates/sledgehammer-desktop/Cargo.toml", "--target-dir", str(target.parent))
    ext = ".exe" if os.name == "nt" else ""
    client = target / "examples" / ("numeric_client" + ext)
    req = tmp / "requirements.json"
    req.write_text(json.dumps(requirements()), encoding="utf-8")
    summaries = None
    if fable:
        summaries = tmp / "Framework Reports"
        summaries.mkdir()
        env["SLEDGEHAMMER_FRAMEWORK_REPORTS"] = str(summaries)
        result = run("cargo", "test", "--locked", "-p", "fablex-cli", "--test", "package_cli",
                     "reviewed_package_drill", "--", "--exact", "--ignored", env=env, cwd=fable)
        check("1 passed" in result, "framework drill did not run")
        print("Fable-EXT passed")
    desktop, discover, mcp = resolve_tools(target, bin_dir=bin_dir, ext=ext)
    game_folder(tmp, fixtures / "A" / "sample.exe", discover, desktop)
    for version in RELEASES:
        folder = fixtures / version
        package = folder / "package"
        source = build_folder(folder)
        project = source / "project"
        build = digest(source / "sample.exe")
        truth = json.loads((source / "truth.json").read_bytes())
        held = version == "C"
        report = json.loads(run(client, package, LIBRARY, build, req, code=2 if held else 0))
        verify_numeric(report, truth, held)
        for library, requested_build in (("other", build), (LIBRARY, "0" * 64)):
            check(not run(client, package, library, requested_build, req, code=1), "negative returned locations")
        page = json.loads(run(desktop, "--project", project, "--smoke"))
        check(page["build"] == build and page["indexed"] > 0, "wrong Desktop project")
        compatibility(discover, desktop, folder, req, build, summaries)
        if version != "D":
            assistant(mcp, project, build)
        print(f"{version} passed package checks", flush=True)
    if example:
        save_example(example, fixtures, req, summaries)
        for version, parent in zip(RELEASES, (None, "A", "B", "C"), strict=True):
            prior = example / parent / "package" if parent else None
            cmd = preview(desktop, example / version, example / "requirements.json", prior)
            if summaries:
                cmd.extend(["--framework-report", example / version / "framework.json"])
            verify_page(json.loads(run(*cmd)), version, digest(build_folder(fixtures / version) / "sample.exe"))
        print(f"Open {example / 'README.md'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fable-ext", type=Path, help="trusted Fable-EXT checkout")
    parser.add_argument("--example-out", type=Path, help="new local folder for the synthetic example")
    parser.add_argument("--release", action="store_true", help="build fixture helpers in release profile")
    parser.add_argument("--bin-dir", type=Path, help="reuse already-built desktop/discover/mcp binaries from this folder")
    args = parser.parse_args()
    if args.example_out:
        args.example_out = args.example_out.absolute()
        if os.path.lexists(args.example_out):
            parser.error("choose a new example directory")
    if args.bin_dir:
        args.bin_dir = args.bin_dir.resolve()
    metadata = json.loads(run("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
    profile_dir = "release" if args.release else "debug"
    with tempfile.TemporaryDirectory(prefix="workbench ") as tmp:
        drill(Path(tmp).resolve(), Path(metadata["target_directory"]) / profile_dir,
              args.fable_ext, args.example_out, release=args.release, bin_dir=args.bin_dir)


if __name__ == "__main__":
    main()
