//! `sledgehammer-discover`: try the discovery and patch-day tools on any game's EXE.
//!
//! Commands read local files and run no game code; `frozen`, `types --process` and
//! `living-world` alone read a running game, the first two run its code in an interpreter, on
//! a copy. `survey`, `self-check`
//! and `drill` print counts only, safe to paste into an issue or a chat.
//! Keep all game strings, names and key matching reports on your PC.

mod approvals_cli;
mod carry_cli;
mod classes_cli;
mod directions_cli;
mod first_look_cli;
mod frozen_cli;
mod guide_stream;
mod library_cli;
mod living_cli;
mod marked_cli;
mod pack_cli;
mod pieces_cli;
mod play_cli;
mod saves_cli;
mod self_names_cli;
mod trace_cli;
mod trials_cli;
mod type_names_cli;
mod types_cli;
mod watch_cli;

use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use sledgehammer_discover::bindings::{self, BindOptions};
use sledgehammer_discover::live::Harvest;
use sledgehammer_discover::naming::{file_sha256, Evidence, NameBook, NameRecord};
use sledgehammer_discover::{catalog, discover, drill, DrillScore};
use sledgehammer_scan::{enumerate_classes, PeImage};

const USAGE: &str = "\
usage: sledgehammer-discover <command> [args]

A game that nobody has mapped (reads files only; start here):
  first-look <game folder> [--exe <path>] [--save <path>] [--no-save] [--minutes N]
        [--pack <pack.json>]... [--counts] [--out <report.json>] [--json]
                                        what the game's files offer (readable code, database,
                                        list of types, names, scripts, save) and what to try
                                        first (sledgehammer.first-look/1); --counts prints
                                        no names

From an install folder to a table of IDs (starts no game; run it again and again):
  library <game folder> --want <wanted.json> [--work <folder>] [--loaded] [--pid <N>]
        [--shown <id=number>]... [--again <step>]... [--json]
                                        does every step it can do now, and says what comes
                                        next: load a save, decide what a value is, ...
  play <session folder> [--notes <notes.jsonl>] [--earlier <learned.json>] [--exe <path>]
                                        what changed while somebody played, put beside notes on
                                        what the screen showed (sledgehammer.learned/1). The
                                        session comes from sledgehammer-play

Private offline projects (share only the report's counts.json):
  guide-stream <exe_sha256>             summarize framed recorder bytes on stdin
  pilot-prepare --project <project> --recordings <folder> [--per-group N]
                                        print blinded naming packets for both arms
  read-metadata <root> --project <project> --source <relative.jsonl> --domain <domain> [--reader jsonl]
  read-reflection <root> --project <project> --source <relative.jsonl> --domain <domain>
        [--reader reflection-jsonl] [--out <reflection.json>] [--json]
                                        read fingerprinted reflection metadata JSONL
  investigate --project <project> [--function <sha256+0xRVA> | --cursor <cursor>] [--limit N]
  structure --project <project> --function <sha256+0xRVA> [--depth 1|2] [--exe <path>] [--annotations <json>]
  rtti-trust --exe <game.exe> [--against <other.exe>] [--out <trust.json>] [--json]
                                        classify RTTI type-name trust (sledgehammer.rtti-trust/1)
  fog --exe <game.exe> [--seeds <0xRVA,...>] [--out <fog.json>] [--json]
                                        list computed transfers, unresolved indirect calls, and
                                        undecodable ranges (sledgehammer.fog/1)
  rtti-targets (--exe <game.exe> | --harvest <harvest.json>) [--max-functions N]
        [--out <targets.json>] [--json]
                                        extract deterministic RTTI virtual-method seeds
                                        and direct callers as TargetRequests
  decompile --exe <path> [--project <dir>] [--rvas <0x1000,0x2000> | --targets <json>]
        [--out <file.json>] [--timeout-secs N] [--batch-timeout-secs N]
        [--max-functions N] [--analysis-mode targeted|auto] [--no-cache]
        [--tools-dir <dir>] [--json]
                                        extract P-Code structure/2 hypotheses via Ghidra
                                        headless (no C output; resumable project cache)
  object-graph --structure <structure_v2.json> [--exe <game.exe>] [--harvest <harvest.json>]
        [--reflection <reflection.json>] [--max-hops N] [--out <graph.json>] [--json]
                                        recover RTTI struct layouts, pointer/singleton
                                        propagation, and ABI drafts (unverified only)
  lifecycle <os-events.json> [--kind save|load] [--test <os-events.json>]
        [--min-event-bps N] [--max-other-bps N] [--json]
                                        rank the functions that stand for a save or a
                                        load from operating-system labels (record
                                        scenario), and check the choice on a fresh session
  struct-diff --baseline <baseline.json> --current <current.json>
        [--baseline-exe <old.exe>] [--current-exe <new.exe>]
        [--baseline-review <rev.json>] [--current-review <rev.json>]
        [--out <diff.json>] [--json]
                                        compare two builds cleanly across the five
                                        epistemic diff buckets without carrying forward
                                        prior review approvals
  synth-locators --exe <game.exe> (--function <0xRVA> | --name <registered name>
        | --field <0xOFFSET> --sites <fn:site,...>) [--json]
                                        synthesize orthogonal, check_locators-validated
                                        multi-locators for a function or field offset;
                                        --name takes the name the game itself registers
                                        the function under (a hash as 0x...)
  patch-diff --table <anchors.json> --new-exe <new.exe> [--old-exe <old.exe>]
        [--struct-diff <diff.json>] [--apply none|high] [--out-table <updated.json>]
        [--out-report <report.json>] [--json]
        [--match-report <match.json> [--calibration <cal.json>]] [--claims <claims.json>]
                                        run patch-day regeneration and fail-closed repair
                                        using optional two-build structural diff; with
                                        roads (match-builds, its calibration, or other
                                        tools' claims) count the roads to every ID and
                                        hold an ID whose roads disagree
  compile-runtime --table <anchors.json> --exe <game.exe> --out <runtime.json>
        [--prologue-len N] [--json]
                                        compile a stripped O(1) runtime lookup table
                                        (sledgehammer.runtime-table/1) for one exact build
  registries --exe <game.exe> --out <registries.json> [--all-functions]
        [--min-callers N] [--json]
                                        registries from static initializers: registrars,
                                        registered functions and builder chains
                                        (--all-functions evaluates every function, for
                                        engines that register outside initializers)
  shrt-pack --table <runtime.json> --out <table.shrt> [--json]
                                        pack a runtime table into the binary form
                                        (.shrt) and check it reads back the same
  shrt-dump --shrt <table.shrt> [--out <dump.json>] [--json]
                                        show a .shrt table as JSON for review and diffs
                                        (invariants appear as hashes)
  classes <game.exe> [--find <text>] [--no-names] [--out <report.json>] [--json]
                                        the classes of a program without type names:
                                        parents, sizes, members and who uses them
  who-uses <game.exe> (--at <rva> | --function <rva> --offset <offset>)
        [--out <report.json>] [--json]
                                        every function that reads or writes the same
                                        member as one instruction
  sqlite <game.exe> [--json]            SQLite inside a game: its version and where its
                                        functions are, from the list it carries
  self-names <game.exe> [--find <text>] [--out <self-names.json>] [--book <names.json>]
        [--json]                        function names, source files and lines from the
                                        program's own assertions and logs
                                        (sledgehammer.self-names/1); --book offers the
                                        sure ones to the game's name book
  address-db --exe <game.exe> --out <db.json> [--runtime-out <rt.json>]
        [--domain <name>] [--json]
                                        build a clean-room universal address database
                                        (sledgehammer.address-db/1) and optional runtime table
  match-builds --old-exe <old.exe> --new-exe <new.exe> [--old-db <db.json>]
        [--out-db <new_db.json>] [--out-report <report.json>]
        [--runtime-out <rt.json> [--domain <name>]] [--carry-registries <carry.json>] [--json]
        [--calibrate [--out-calibration <cal.json>] [--folds <n>] [--gate-ppm <x>]]
        [--held-out <passes|default> [--out-held-out <held.json>]]
                                        match all functions across two builds or migrate
                                        an existing AddressDb preserving stable IDs;
                                        --calibrate also scores every road (exact passes
                                        against each other, the call graph by hold-out)
                                        and writes sledgehammer.match-calibration/1;
                                        --carry-registries also carries every registry
                                        by key, or by handler when keys rotate (crossmap);
                                        --held-out runs again without those exact passes
                                        (default: rtti_slot,registry,unique_strings) and
                                        reports where the two runs differ (N8 stage D)
  subtract-library --exe <game.exe> --lib-exe <ours.exe> --lib-names <names.json>
        --out <library-match.json> [--book <names.json>] [--max-gap <bytes>]
        [--min-block <n>] [--json]
                                        name a public library the game links in from our
                                        own build of it (sledgehammer.library-names/1):
                                        exact matches in one block, at archive_matched;
                                        --book offers them to the game's name book
  scan-reflection --exe <game.exe> --out <reflection.json> [--observations <obs.json>] [--predicate <name>] [--json]
                                        detect custom reflection call-site clusters and
                                        static descriptor tables (sledgehammer.reflection-scan/1)
  propagate --project <dir> --exe <game.exe> [--package <pkg.json>] [--max-hops N] [--out <report.json>] [--json]
                                        propagate typed seeds from approved/live goals, packages,
                                        and vtables through call flows and virtual calls, writing
                                        StaticAnchor leads into goals.json (never approving)
  import-marks --marks <session.jsonl> --directions <dir.json> --trace <trace.shtrace>
        --action <action_id> --out <plan.json> [--before-ms N] [--after-ms N]
        [--min-per-role N] [--qpc-start N] [--json]
                                        import sledgehammer.action-marks/1 JSONL marks onto a
                                        trace's QPC clock and emit a differential Plan JSON
  unreal-scan (--exe <game.exe> | --harvest <harvest.json>) [--out <unreal.json>] [--json]
                                        clean-room UE4/UE5 RTTI family counts and static
                                        FNamePool/GUObjectArray/GWorld candidate anchors
                                        (prints counts only; private RVAs go to --out)
  read-il2cpp --metadata <global-metadata.dat> [--assembly <GameAssembly.dll>]
        [--out <il2cpp.json>] [--out-observations <obs.json> [--build-exe <game.exe>]
        [--locator <rel/path>] [--max-records N]] [--json]
                                        clean-room offline Unity IL2CPP metadata parser
                                        (v24..=v31, fails closed on corrupt/obfuscated files;
                                        prints counts only; names/RVAs go to --out)
  auto-bind --exe <game.exe> [--reflection <refl.json>] [--observations <obs.json>]
        --out <dir> [--compile-runtime] [--prologue-len N] [--json]
        [--min-label-evidence <grade>] [--include-unverified-reflection]
        [--reconciliation <object-graph.json>] [--emit-build-rvas]
                                        deterministically bind registries, RTTI slots,
                                        observed watchpoints whose label evidence is not a
                                        suggestion, and sdk.rs; says what it left out
  narration-align --trace <session.shtrace> --transcript <file.srt|.vtt|.json>
        [--audio-sync <sync.json>] [--audio-wav <session.wav>] [--offset-ms N]
        [--pre-ms N] [--post-ms N] [--query <phrase>] [--out-json <out.json>]
        [--out-html <player.html>] [--out-plan <diff_plan.json>] [--json]
                                        align spoken narration with trace windows, rank
                                        lift, generate differential plan and HTML player
  trials <calibrate|discover|confirm> --plan <plan.json> (--trace <t> --transcript <s>)...
        [--shortlist <shortlist.json>] [--out <file.json>]
                                        narration trials timed by markers: a plan fixed
                                        in advance, a frozen short list, a verdict on
                                        fresh sessions (`trials help`)
  differential --recordings <folder> --plan <json> [--limit N]
  freeze --recordings <folder> --plan <proposal.json>
  compare [--project <project>] --recordings <folder> --plan <json>
  run <root> --out <project> [--exe <path>] [--exe-only] [--workers N] [--max-bytes N]
        [--reserve-bytes N] [--observations <verified-input.json>] [--resume] [--json]
        [--harvest <harvest.json>] [--live-registries <live-registries.json>]
        [--recordings <path> [--pilot-results <json>] [--differential <plan.json>] [--comparison <plan.json>]
         [--investigator <loopback-config.json>]] [--local-model <path>]
        [--selection <entries.json> --review <review.json> [--names <book>]]
        [--baseline <baseline_project> [--baseline-structure <baseline_v2.json>]]
        [--structure <current_v2.json>]
        [--engine-pack <pack.json> [--title <id>]] [--directions <directions.json>]
        [--library-refs <dir>]          run disk or dump-first hybrid harvest indexing
                                        (strictly gated by engine-pack hazards), optional
                                        disk pack recipes, middleware subtraction, recordings
                                        import, and publish report.html (partial or pending,
                                        exit 2; Ctrl-C keeps checkpoints, exit 3)
  analyze [--project <project>] --recordings <path> [--exe <game.exe>] [--json]
                                        import existing traces and harvests without
                                        a game: check each against the build, store
                                        sessions privately in the project, and count
                                        what each source adds (no project: list only)
  review [--project <project> | --exe <game.exe>] --recordings <path>
        (--trace <N|digest> [--at-ms T] [--span-ms S] | --labels <labels.json>
        | --groups)
                                        moments where distinct activity changes in
                                        one session (no keys needed); with --at-ms,
                                        that moment beside its neighbors; with
                                        --labels, brief actions scored by occurrence;
                                        with --groups, repeated moments grouped
                                        across all sessions of the build
  index <root> --out <project> [--exe <path>] [--exe-only] [--workers N] [--max-bytes N]
        [--reserve-bytes N] [--observations <verified-input.json>] [--harvest <harvest.json>]
                                        index modules on disk (or main EXE from a verified
                                        in-memory harvest), reusing cached results
                                        (select --exe if multiple EXEs are present)
  survey <game.exe>                     image, function, string, import, RTTI and registry
                                        counts, plus a discovery self-check (exit 2
                                        if it fails)
  api-anchors (--exe <game.exe> | --harvest <harvest.json>) [--hops N]
        [--max-callers N] [--max-hop-fanin N] [--max-nodes N] [--include-other]
        [--out <file.json>] [--json]
                                        anchor-outward map walking caller hops from imported
                                        OS/graphics API boundaries; prints counts only and
                                        writes private RVAs/paths to --out when given
  anchor-queue --project <dir> [--include-middleware] [--include-unanchored]
        [--max N] [--out <file.json>] [--json]
                                        query a published project's anchor-outward queue
                                        (hides library::* middleware and unanchored starts
                                        by default); prints counts only and writes private
                                        items to --out when given
  goals <subcommand> --project <dir> [...] [--json]
                                        manage a project's private Goal Catalog
                                        (sledgehammer.goals/1): init, add-pack, add-custom,
                                        depend, list, brief, search, inspect, struct-slice,
                                        decompile, propose, auto-sig, verify, judge,
                                        replication-log, approval-request, approvals,
                                        approval-decide, watch, trace, plan, export-preview,
                                        export, sync-preview, sync-apply, agent-prompt,
                                        approve, hold (use `goals --help`)
  game <directory> [--exe <path>] [--workspace <base>] [--candidate-offset <N>] [--question <goal-id-or-question>]
                                        find the game, index it offline and return the
                                        next steps for the calling AI (requires autopilot)
  autopilot <game|init|plan|run|status|pause|stop|report> [...]
                                        run sledgehammer-autopilot (next to this program)
                                        with the same arguments and exit code: the
                                        Autopilot harness (use `autopilot --help`)
  skill <install|status|print> [--target claude|codex|antigravity|agents] [--dir <path>]
        [--global] [--force] [--file SKILL.md|reference.md|examples.md] [--json]
                                        install or inspect the bundled Sledgehammer Agent
                                        Skill (`skills/sledgehammer/`) for coding agents
  self-check <game.exe> [--samples N]   the discovery self-check in detail (default 200)
  drill <old.exe> <new.exe> [--samples N]
                                        rehearse patch-day repair on two real builds
                                        of a game (default 200 samples)

Game strings and names (keep on your PC):
  match-keys --rows <rows.json> --keys <keys.json>
                                        compare local registry rows and key records (private JSON)
  explain --project <project> --query <key>
                                        follow a choice or trace a field back to its sources
  evidence --project <p> --query <key> [--cursor C] [--limit N]
  inspect-struct --project <p> --owner <name> [--cursor C] [--limit N]
  function-evidence --project <p> --function <sha256>+0x<rva> [--cursor C] [--limit N]
  slice --project <p> --exe <game.exe> --function <sha256>+0x<rva> --site 0x<rva>
        [--direction definitions|uses] [--operand base]
                                        bounded, paged evidence packets (private)
  audit --project <p> --proposal <proposal.json> [--exe <game.exe>] [--critiques <c.json>]
        [--contracts <pair.json>]
                                        check a naming proposal against the facts; no model
  compile-package --project P --exe E (--selection S --review R | --review-set INDEX) --db DB --plan PLAN --out DIR [--names N] [--parent DIR --parent-db DB [--parent-exe E]]
  check-package --package DIR --exe E --requirements JSON [--compare-parent DIR]
      [--publisher-key HEX --signature FILE [--minimum-release N] [--expected-parent SHA256]]
      [--pilot-score FILE]              report aggregate counts against private independent answers
  export-review --project <p> --exe <file> --selection <entries.json> --review <review.json>
        [--names <book.json>]           print a private reviewed candidate bundle as JSON
  name-local --project <p> --exe <game.exe> --model <name> --base-url http://127.0.0.1:<port>/v1
        [--timeout-ms N] [--max-context N] [--max-output N] [--attempts N] [--budget N]
        [--names <book.json>]           ask a local loopback model to label every queued
                                        function; resumable, results under <p>/naming
  search --project <project> --query <text>
                                        find exact names and aliases in an index
  find <game.exe> <text> [--limit N]    strings containing <text> and the functions
                                        that reference them (default 20)
  rtti <game.exe> [--limit N]           RTTI class names with vtable and base counts
                                        (default 50; 0 lists every class)
  catalog <game.exe> --out <file.json>  harvest everything (classes, referenced
                                        strings, name/function registries) into a
                                        JSON catalog; prints counts only
  inspect-names <names.json>            read an unbound legacy or current name book
  migrate-names <legacy.json> --original-exe <game.exe> --out <new.json>
                                        create a new untyped copy for the original
                                        build from a format-1 or format-2 book
  pieces <game.exe> [--find <words>] [--piece N | --at <rva>] [--names <names.json>]
        [--all] [--out <report.json>] [--json]
                                        cut the program back into its source files and say
                                        in one line what each is about; Microsoft-linked
                                        programs only (sledgehammer.pieces/1)
  bind <game.exe> --names <names.json> --out <dir> [--min-evidence G]
                                        turn named functions (from sledgehammer-mcp)
                                        into anchors.json (checked signatures plus this
                                        build's offsets) and bindings.rs (typed Rust
                                        constants). Always excludes AI proposals
                                        and legacy trace labels
  merge-harvest <a.json> <b.json>... --out <all.json>
                                        combine in-game harvests of the same EXE build
                                        (from several recordings) into one; prints
                                        what each file added
  types <program.exe> [--find <text>]... [--out <report.json>] [--counts | --json]
                                        find the program's own list of types in its tables
                                        and start-up code: names, sizes, parents, and the
                                        fields with their places, each sure or a lead
                                        (sledgehammer.frozen-types/1); --counts prints no
                                        names
  type-names <program.exe> [--find <text>]... [--out <report.json>] [--counts | --json]
                                        every name of a type in a program with type
                                        information, the engine's own list, choices with
                                        their values, and members with a small function
                                        (sledgehammer.type-names/1); --counts prints no
                                        names

A running single-player game (Windows; the game is only read):
  frozen --process <game.exe> --number <name>=<value>... [--copy auto|clone|pause]
        [--minutes N] [--out <report.json>] [--json]
                                        call every function in a frozen copy of the game's
                                        memory and list the ones that change these numbers
                                        from the screen (sledgehammer.frozen-hunt/1)
  saves --process <game.exe> [--shown <name>=<number>...] [--copy auto|clone|pause]
        [--minutes N] [--out <report.json>] [--json]
                                        find the functions that save the game and load it, by
                                        letting them do it in a frozen copy, where no save on
                                        the disk is changed (sledgehammer.saves/1)
  living-world --process <game.exe> [--copies N] [--gap S] [--copy auto|clone|pause]
        [--no-names] [--counts] [--out <map.json>]
                                        watch the game's world run by itself in a few copies
                                        of its memory: the kinds of things, what each of
                                        their values does, and who belongs to whom
                                        (sledgehammer.living-world/1)
  living-world show <map.json> [--kind N]
  living-world carry <old.json> <new.json> [--out <carry.json>]
                                        print such a map, and find its kinds again in the
                                        map of another version (reads files only)
  types --process <game.exe> [--copy auto|clone|pause] [--find <text>]...
        [--address <hex>]... [--out <report.json>] [--json]
                                        find the game's own list of types in a frozen copy of
                                        its memory: names, places and kinds of the fields of
                                        its objects, and which members its script functions
                                        return (sledgehammer.frozen-types/1)

Engine packs (sledgehammer.engine-pack/1; reads files only):
  pack check <pack.json>...             load and check packs: schema, source lanes,
                                        recipe grades and origins, hazards, titles
  pack notices <pack.json>...           the packs' source ledgers as Markdown, for
                                        THIRD-PARTY.md
  pack run --pack <pack.json> --exe <game.exe> [--out <run.json>]
                                        run the pack's recipes on one build: label
                                        recipes over the harvested registries, walk
                                        recipes over the image; prints counts, the
                                        rows go to --out (private, exit 2 if any fails)
  pack verify --pack <pack.json> --exe <game.exe> --control <a.exe> --control <b.exe>
        --control <c.exe> [--older <old.exe>]... [--carried <match-report.json>]
        [--harvest <harvest.json>] [--live-report <pack-run.json>]... [--out <verify.json>]
                                        decide whether each recipe is knowledge:
                                        invariants, controls (must find nothing),
                                        repeat, backtest on older builds, agreement
                                        with match-builds (disagreeing rows held)
  identify <game.exe> --pack <pack.json>... [--install <root>] [--title <id>]
                                        which pack applies, linker and tool builds,
                                        whether the code is readable on disk, and the
                                        hazards that bind (an unlisted title of a
                                        recognised engine refuses discovery probes)

Run directions (sledgehammer.run-directions/1; reads files only; directions that name
an engine pack need it with --pack <pack.json>, since its hazards decide whether a
session may run in the title):
  directions check <directions.json>... [--pack <pack.json>]... [--json]
                                        load and check run directions: states, actions,
                                        wishes, values, keys that stay in the game, and
                                        the hazards of the engine pack they name
  directions brief <directions.json>    the text an AI operator reads before a session
  directions plan <directions.json> [--wish <id>]... [--repeats N] [--seed N]
        [--from <state>] [--out-plan <plan.json>] [--out-script <play.json>]
                                        order the wishes into trials and compile them
                                        to a play script (`directions help`)

Optional managed toolchain (developer-only, opt-in):
  toolchain status [--tools-dir <dir>] [--json]
                                        inspect resolved Ghidra and JDK 25 paths (no network)
  toolchain verify [--tools-dir <dir>] [--json]
                                        verify files, manifest provenance, and java >= 25 (exit 2 if invalid)
  toolchain install ghidra [--tools-dir <dir>] [--source-dir <dir>] [--force] [--json]
                                        install pinned Ghidra 12.2 and Temurin JDK 25

Add --json to any command for JSON output.";

/// Vtable slots read per class when counting RTTI.
const MAX_SLOTS: u32 = 512;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            if args.is_empty() || msg.starts_with("unknown command") {
                eprintln!("error: {msg}\n\n{USAGE}");
            } else {
                // The whole help would push the reason off the screen.
                eprintln!("error: {msg}\n(`sledgehammer-discover help` lists all commands)");
            }
            ExitCode::from(1)
        }
    }
}

struct Args {
    positional: Vec<String>,
    json: bool,
    samples: Option<usize>,
    limit: Option<usize>,
    out: Option<String>,
    names: Option<String>,
    original_exe: Option<String>,
    min_evidence: Option<Evidence>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut out = Args {
        positional: Vec::new(),
        json: false,
        samples: None,
        limit: None,
        out: None,
        names: None,
        original_exe: None,
        min_evidence: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut number = |name: &str| -> Result<usize, String> {
            it.next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("{name} needs a number"))
        };
        match a.as_str() {
            "--json" => out.json = true,
            "--samples" => out.samples = Some(number("--samples")?),
            "--limit" => out.limit = Some(number("--limit")?),
            "--out" => {
                out.out = Some(it.next().ok_or("--out needs a file path")?.clone());
            }
            "--original-exe" => {
                out.original_exe =
                    Some(it.next().ok_or("--original-exe needs a file path")?.clone());
            }
            "--names" => {
                out.names = Some(it.next().ok_or("--names needs a file path")?.clone());
            }
            "--min-evidence" => {
                let g = it.next().ok_or("--min-evidence needs a grade")?;
                out.min_evidence = Some(Evidence::from_word(g).ok_or_else(|| {
                    format!("unknown grade '{g}' (ai_proposed, rtti_slot, self_named, registry_hash, registry_name, archive_matched, live_traced, mutation_verified)")
                })?);
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => out.positional.push(a.clone()),
        }
    }
    Ok(out)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(Path::new(path)).map_err(|e| format!("{path}: {e}"))
}

fn image<'a>(path: &str, bytes: &'a [u8]) -> Result<PeImage<'a>, String> {
    PeImage::from_file_bytes(bytes).map_err(|e| format!("{path}: {e}"))
}

fn print<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

/// `autopilot ...`: runs `sledgehammer-autopilot` from this program's folder with the
/// same arguments and returns its exit code.
fn run_autopilot(rest: &[String]) -> ExitCode {
    let name = format!("sledgehammer-autopilot{}", std::env::consts::EXE_SUFFIX);
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(&name)));
    let Some(sibling) = sibling.filter(|p| p.is_file()) else {
        eprintln!(
            "error: {name} is not next to sledgehammer-discover; build it with `cargo build -p sledgehammer-autopilot` (it is a developer tool and ships with no framework)"
        );
        return ExitCode::from(1);
    };
    match std::process::Command::new(&sibling).args(rest).status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|c| u8::try_from(c).ok())
                .unwrap_or(1),
        ),
        Err(e) => {
            eprintln!("error: {}: {e}", sibling.display());
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some((command, rest)) = args.split_first() else {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    if command == "guide-stream" {
        let [sha] = rest else {
            return Err("guide-stream needs one EXE digest".into());
        };
        guide_stream::run(sha).map_err(|error| error.to_string())?;
        return Ok(ExitCode::SUCCESS);
    }
    if matches!(
        command.as_str(),
        "run" | "index" | "search" | "explain" | "match-keys"
    ) {
        return run_offline(command, rest);
    }
    if matches!(
        command.as_str(),
        "structure" | "read-metadata" | "compare" | "investigate" | "differential" | "freeze"
    ) {
        return research_command(command, rest);
    }
    if command == "pilot-prepare" {
        let mut flags = std::collections::BTreeMap::new();
        let mut it = rest.iter().map(String::as_str);
        while let Some(flag) = it.next() {
            if flag == "--json" {
                continue;
            }
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            if !matches!(flag, "--project" | "--recordings" | "--per-group")
                || flags.insert(flag, value).is_some()
            {
                return Err(format!("unexpected or duplicate option {flag}"));
            }
        }
        let out = Path::new(
            flags
                .get("--project")
                .ok_or("pilot-prepare needs --project")?,
        );
        let recordings = Path::new(
            flags
                .get("--recordings")
                .ok_or("pilot-prepare needs --recordings")?,
        );
        let count = flags
            .get("--per-group")
            .map_or(Ok(12), |n| n.parse().map_err(|_| "invalid --per-group"))?;
        print(&sledgehammer_discover::explorer::pilot::prepare(
            out, recordings, count,
        )?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if command == "api-anchors" {
        return run_api_anchors(rest);
    }
    if command == "anchor-queue" {
        return run_anchor_queue(rest);
    }
    if command == "goals" {
        return run_goals(rest);
    }
    if command == "frozen" {
        return frozen_cli::run_frozen(rest);
    }
    if command == "saves" {
        return saves_cli::run_saves(rest);
    }
    if command == "living-world" {
        return living_cli::run_living(rest);
    }
    if command == "self-names" {
        return self_names_cli::run_self_names(rest);
    }
    if command == "types" {
        return types_cli::run_types(rest);
    }
    if command == "type-names" {
        return type_names_cli::run_type_names(rest);
    }
    if command == "classes" {
        return classes_cli::run_classes(rest);
    }
    if command == "who-uses" {
        return classes_cli::run_who_uses(rest);
    }
    if command == "pieces" {
        return pieces_cli::run_pieces(rest);
    }
    if command == "game" {
        return Ok(run_autopilot(args));
    }
    if command == "autopilot" {
        return Ok(run_autopilot(rest));
    }
    if command == "analyze" {
        return analyze(rest);
    }
    if command == "review" {
        return review(rest);
    }
    if matches!(
        command.as_str(),
        "evidence" | "inspect-struct" | "function-evidence" | "slice"
    ) {
        return run_evidence(command, rest);
    }
    if matches!(command.as_str(), "compile-package" | "check-package") {
        let (report, ok) = sledgehammer_discover::package::run(command, rest)?;
        print(&report)?;
        return Ok(ExitCode::from(if ok { 0 } else { 2 }));
    }
    if command == "export-review" {
        return run_export(rest);
    }
    if command == "audit" {
        return run_audit(rest);
    }
    if command == "name-local" {
        return run_name_local(rest);
    }
    if command == "toolchain" {
        return run_toolchain(rest);
    }
    if command == "decompile" {
        return run_decompile(rest);
    }
    if command == "struct-diff" {
        return run_struct_diff(rest);
    }
    if command == "lifecycle" {
        return run_lifecycle(rest);
    }
    if command == "rtti-trust" {
        return run_rtti_trust(rest);
    }
    if command == "fog" {
        return run_fog(rest);
    }
    if command == "rtti-targets" {
        return run_rtti_targets(rest);
    }
    if command == "object-graph" {
        return run_object_graph(rest);
    }
    if command == "read-reflection" {
        return run_read_reflection(rest);
    }
    if command == "synth-locators" {
        return run_synth_locators(rest);
    }
    if command == "patch-diff" {
        return run_patch_diff(rest);
    }
    if command == "compile-runtime" {
        return run_compile_runtime(rest);
    }
    if command == "registries" {
        return run_registries(rest);
    }
    if command == "shrt-pack" {
        return run_shrt_pack(rest);
    }
    if command == "shrt-dump" {
        return run_shrt_dump(rest);
    }
    if command == "address-db" {
        return run_address_db(rest);
    }
    if command == "match-builds" {
        return run_match_builds(rest);
    }
    if command == "subtract-library" {
        return run_subtract_library(rest);
    }
    if command == "scan-reflection" {
        return run_scan_reflection(rest);
    }
    if command == "unreal-scan" {
        return run_unreal_scan(rest);
    }
    if command == "read-il2cpp" {
        return run_read_il2cpp(rest);
    }
    if command == "auto-bind" {
        return run_auto_bind(rest);
    }
    if command == "narration-align" {
        return run_narration_align(rest);
    }
    if command == "trials" {
        return trials_cli::run_trials(rest);
    }
    if command == "pack" {
        return pack_cli::run_pack(rest);
    }
    if command == "directions" {
        return directions_cli::run_directions(rest);
    }
    if command == "identify" {
        return pack_cli::run_identify(rest);
    }
    if command == "skill" {
        return run_skill(rest);
    }
    if command == "first-look" {
        return first_look_cli::run_first_look(rest);
    }
    if command == "play" {
        return play_cli::run_play(rest);
    }
    if command == "library" {
        return library_cli::run_library(rest);
    }
    if command == "propagate" {
        return run_propagate(rest);
    }
    if command == "import-marks" {
        return run_import_marks(rest);
    }
    let a = parse(rest)?;
    let need = |n: usize| -> Result<(), String> {
        if a.positional.len() == n {
            Ok(())
        } else {
            Err(format!("{command} takes {n} path or text argument(s)"))
        }
    };
    match command.as_str() {
        "survey" => {
            need(1)?;
            survey(&a.positional[0], a.json)
        }
        "self-check" => {
            need(1)?;
            self_check(&a.positional[0], a.samples.unwrap_or(200), a.json)
        }
        "drill" => {
            need(2)?;
            run_drill(
                &a.positional[0],
                &a.positional[1],
                a.samples.unwrap_or(200),
                a.json,
            )
        }
        "find" => {
            need(2)?;
            find(
                &a.positional[0],
                &a.positional[1],
                a.limit.unwrap_or(20),
                a.json,
            )
        }
        "sqlite" => {
            need(1)?;
            sqlite(&a.positional[0], a.json)
        }
        "rtti" => {
            need(1)?;
            rtti(&a.positional[0], a.limit.unwrap_or(50), a.json)
        }
        "catalog" => {
            need(1)?;
            let out = a.out.as_deref().ok_or("catalog needs --out <file.json>")?;
            write_catalog(&a.positional[0], out, a.json)
        }
        "inspect-names" => {
            need(1)?;
            let book = NameBook::inspect(&read(&a.positional[0])?)?;
            print(&book)?;
            Ok(ExitCode::SUCCESS)
        }
        "migrate-names" => {
            need(1)?;
            let original = a
                .original_exe
                .as_deref()
                .ok_or("migrate-names needs --original-exe <game.exe>")?;
            let out = a
                .out
                .as_deref()
                .ok_or("migrate-names needs --out <new.json>")?;
            let book = NameBook::inspect(&read(&a.positional[0])?)?.migrate(&read(original)?)?;
            book.save(Path::new(out), &book.exe_sha256, None)?;
            if a.json {
                print(&serde_json::json!({"format": book.format, "names": book.names.len()}))?;
            } else {
                println!("migrated {} names to {out}", book.names.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        "bind" => {
            need(1)?;
            let names = a
                .names
                .as_deref()
                .ok_or("bind needs --names <names.json>")?;
            let out = a.out.as_deref().ok_or("bind needs --out <dir>")?;
            let mut options = BindOptions::default();
            if let Some(g) = a.min_evidence {
                options.min_evidence = g;
            }
            bind(&a.positional[0], names, out, &options, a.json)
        }
        "merge-harvest" => {
            if a.positional.is_empty() {
                return Err("merge-harvest needs at least one harvest file".into());
            }
            let out = a
                .out
                .as_deref()
                .ok_or("merge-harvest needs --out <file.json>")?;
            merge_harvests(&a.positional, out, a.json)
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command '{other}'")),
    }
}

/// Counts that say how much the discovery tools have to work with in one EXE.
#[derive(Serialize)]
struct Survey {
    sections: usize,
    code_sections: usize,
    runtime_functions: usize,
    rtti_classes: usize,
    rtti_classes_with_vtables: usize,
    virtual_methods: usize,
    referenced_strings: usize,
    functions_with_strings: usize,
    referenced_imports: usize,
    functions_with_imports: usize,
    registries: usize,
    hashed_registries: usize,
    registry_entries: usize,
    functions_named_by_registries: usize,
    self_check: discover::SelfCheckReport,
    self_check_passed: bool,
}

fn survey(path: &str, json: bool) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    let c = catalog::harvest(&img).counts();
    let check = discover::self_check(&img, 200);
    let passed = check.passed();
    let report = Survey {
        sections: c.image.sections,
        code_sections: c.image.code_sections,
        runtime_functions: c.image.runtime_functions,
        rtti_classes: c.classes,
        rtti_classes_with_vtables: c.classes_with_vtables,
        virtual_methods: c.virtual_methods,
        referenced_strings: c.referenced_strings,
        functions_with_strings: c.functions_with_strings,
        referenced_imports: c.referenced_imports,
        functions_with_imports: c.functions_with_imports,
        registries: c.registries,
        hashed_registries: c.hashed_registries,
        registry_entries: c.registry_entries,
        functions_named_by_registries: c.functions_named_by_registries,
        self_check: check,
        self_check_passed: passed,
    };
    if json {
        print(&report)?;
    } else {
        println!(
            "sections: {} ({} code)\nfunctions with unwind data: {}",
            report.sections, report.code_sections, report.runtime_functions
        );
        println!(
            "RTTI classes: {} ({} with vtables)",
            report.rtti_classes, report.rtti_classes_with_vtables
        );
        println!(
            "imports: {} referenced by {} functions",
            report.referenced_imports, report.functions_with_imports
        );
        print_registries(&c);
        print_self_check(&report.self_check);
    }
    Ok(exit(passed))
}

fn print_registries(c: &catalog::CatalogCounts) {
    println!(
        "registries: {} ({} hashed), {} entries naming {} functions",
        c.registries, c.hashed_registries, c.registry_entries, c.functions_named_by_registries
    );
}

fn write_catalog(path: &str, out: &str, json: bool) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    let cat = catalog::harvest(&img);
    let text = serde_json::to_string(&cat).map_err(|e| e.to_string())?;
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))?;
    let c = cat.counts();
    if json {
        print(&c)?;
    } else {
        println!(
            "RTTI classes: {} ({} with vtables, {} virtual methods)\nreferenced strings: {} in {} functions",
            c.classes, c.classes_with_vtables, c.virtual_methods, c.referenced_strings, c.functions_with_strings
        );
        print_registries(&c);
        println!("catalog written to {out} (holds game strings: keep it on your PC)");
    }
    Ok(ExitCode::SUCCESS)
}

fn bind(
    path: &str,
    names: &str,
    out: &str,
    options: &BindOptions,
    json: bool,
) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    let sha = file_sha256(&bytes);
    let book = NameBook::open(&read(names)?, &sha).map_err(|e| format!("{names}: {e}"))?;
    let cat = catalog::harvest(&img);
    let b = bindings::bind(&img, &sha, &cat, &book, options)?;
    let dir = Path::new(out);
    std::fs::create_dir_all(dir).map_err(|e| format!("{out}: {e}"))?;
    let table = serde_json::to_string_pretty(&b.table).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("anchors.json"), table).map_err(|e| format!("{out}: {e}"))?;
    std::fs::write(dir.join("bindings.rs"), bindings::rust_bindings(&b, &sha))
        .map_err(|e| format!("{out}: {e}"))?;
    let c = b.counts();
    if json {
        print(&c)?;
    } else {
        println!(
            "bound: {} ({} by registered name, {} with a string signature, {} pattern only, {} typed)
below the evidence floor: {}
no working signature: {}",
            c.bound, c.with_registered_name, c.with_string_ref, c.pattern_only, c.typed, c.below_floor, c.skipped
        );
        println!(
            "anchors.json and bindings.rs written to {out} (hold game names: keep them on your PC)"
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn merge_harvests(files: &[String], out: &str, json: bool) -> Result<ExitCode, String> {
    let mut merged: Option<Harvest> = None;
    let mut report = Vec::new();
    for f in files {
        let h: Harvest = serde_json::from_slice(&read(f)?)
            .map_err(|e| format!("{f}: not a harvest file: {e}"))?;
        match &mut merged {
            None => {
                h.check(&h.exe_sha256).map_err(|e| format!("{f}: {e}"))?;
                report.push(serde_json::json!({ "file": f, "first": true }));
                merged = Some(h);
            }
            Some(m) => {
                let added = m.merge(h).map_err(|e| format!("{f}: {e}"))?;
                report.push(serde_json::json!({ "file": f, "added": added }));
            }
        }
    }
    let m = merged.ok_or("no harvest files")?;
    let text = serde_json::to_string(&m).map_err(|e| e.to_string())?;
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))?;
    let c = m.catalog.counts();
    if json {
        print(&serde_json::json!({
            "files": report,
            "strings": c.referenced_strings,
            "classes": c.classes,
            "registries": c.registries,
            "call_edges": m.graph.calls.len(),
            "globals": m.graph.globals.len(),
            "global_writes": m.graph.global_writes.len(),
        }))?;
    } else {
        for r in &report {
            println!("{r}");
        }
        println!(
            "merged: {} strings, {} classes, {} registries, {} call edges, {} globals, {} global writes, written to {out} (holds game strings: keep it on your PC)",
            c.referenced_strings,
            c.classes,
            c.registries,
            m.graph.calls.len(),
            m.graph.globals.len(),
            m.graph.global_writes.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn print_self_check(r: &discover::SelfCheckReport) {
    println!(
        "strings: {}\ncandidate anchors: {}\nsampled {}: string_ref ok {}, pattern ok {}, covered {}",
        r.strings, r.candidates, r.sampled, r.string_ref_ok, r.pattern_ok, r.covered
    );
    if !r.pattern_lengths.is_empty() {
        let l = &r.pattern_lengths;
        println!(
            "pattern length: shortest {}, median {}, longest {} bytes",
            l[0],
            l[l.len() / 2],
            l[l.len() - 1]
        );
    }
    for (why, n) in &r.failures {
        println!("  {n} x {why}");
    }
    println!("self-check: {}", if r.passed() { "PASS" } else { "FAIL" });
}

fn exit(passed: bool) -> ExitCode {
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn self_check(path: &str, samples: usize, json: bool) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    if img.runtime_function_count() == 0 {
        eprintln!("warning: the EXE has no exception directory, so function starts are unknown");
    }
    let report = discover::self_check(&img, samples);
    if json {
        print(&report)?;
    } else {
        println!("functions with unwind data: {}", report.runtime_functions);
        print_self_check(&report);
    }
    Ok(exit(report.passed()))
}

fn print_drill_scores(full: &DrillScore, bytes_only: &DrillScore) {
    for (label, s) in [("all evidence", full), ("bytes only", bytes_only)] {
        println!(
            "{label}: high {} ({} right), best candidate right {}, answer among candidates {}, no candidate {}",
            s.high, s.high_correct, s.top1_correct, s.in_candidates, s.no_candidate
        );
    }
}

fn run_drill(old: &str, new: &str, samples: usize, json: bool) -> Result<ExitCode, String> {
    let (old_bytes, new_bytes) = (read(old)?, read(new)?);
    let (old_img, new_img) = (image(old, &old_bytes)?, image(new, &new_bytes)?);
    let report = drill(&old_img, &new_img, samples);
    if json {
        print(&report)?;
    } else {
        println!(
            "functions: {} old, {} new\nsampled {}, with known answer {}, moved {}",
            report.functions.0, report.functions.1, report.sampled, report.with_truth, report.moved
        );
        print_drill_scores(&report.full, &report.bytes_only);
        let group = &report.without_string;
        if group.known == 0 {
            println!(
                "functions without a unique string: NOT CHECKED, because no caller or vtable led to one whose new location is known"
            );
        } else {
            println!(
                "functions without a unique string: {} with known answer (from their callers and vtables), sampled {}, changed {}, moved {}",
                group.known, group.sampled, group.changed, group.moved
            );
            print_drill_scores(&group.full, &group.bytes_only);
        }
        println!("drill: {}", if report.passed { "PASS" } else { "FAIL" });
    }
    Ok(exit(report.passed))
}

fn find(path: &str, text: &str, limit: usize, json: bool) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    let hits = discover::grep_strings(&img, text, limit);
    if json {
        print(&hits)?;
    } else {
        for h in &hits {
            let unique = if h.unique { "" } else { " (not unique)" };
            println!("{} \"{}\"{unique}", h.rva, h.text);
            for r in &h.refs {
                match r.function {
                    Some(f) => println!("    lea at {} in function {f}", r.insn),
                    None => println!("    lea at {} (function unknown)", r.insn),
                }
            }
        }
        println!("{} strings contain \"{text}\"", hits.len());
    }
    Ok(ExitCode::SUCCESS)
}

/// Report of `sqlite`.
#[derive(Serialize)]
struct SqliteReport {
    /// Source stamps of every SQLite library in the file.
    sources: Vec<String>,
    libraries: Vec<SqliteLibraryReport>,
}

#[derive(Serialize)]
struct SqliteLibraryReport {
    version: String,
    table: String,
    functions: std::collections::BTreeMap<&'static str, String>,
}

fn sqlite(path: &str, json: bool) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    let report = SqliteReport {
        sources: sledgehammer_scan::sqlite_sources(&img),
        libraries: sledgehammer_scan::find_sqlite(&img)
            .iter()
            .map(|library| SqliteLibraryReport {
                version: library.version_text(),
                table: format!("0x{:X}", library.table.0),
                functions: library
                    .functions()
                    .map(|(name, rva)| (name, format!("0x{:X}", rva.0)))
                    .collect(),
            })
            .collect(),
    };
    if json {
        print(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    for library in &report.libraries {
        println!(
            "SQLite {}: list of functions at {}",
            library.version, library.table
        );
        for (name, rva) in &library.functions {
            println!("  sqlite3_{name}  {rva}");
        }
    }
    if report.libraries.is_empty() {
        if report.sources.is_empty() {
            println!("No SQLite in this file. It can be in one of the game's DLLs, or the file can be scrambled on disk.");
        } else {
            println!(
                "SQLite is in this file (source of {}), but without its list of functions.",
                report.sources.join(", ")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn rtti(path: &str, limit: usize, json: bool) -> Result<ExitCode, String> {
    let bytes = read(path)?;
    let img = image(path, &bytes)?;
    let classes = enumerate_classes(&img, MAX_SLOTS);
    let total = classes.len();
    let shown: Vec<_> = if limit == 0 {
        classes
    } else {
        classes.into_iter().take(limit).collect()
    };
    if json {
        print(&shown)?;
    } else {
        for c in &shown {
            let slots = c.primary().map_or(0, |v| v.slots.len());
            println!(
                "{}  vtables {}, primary slots {slots}, bases {}",
                c.name,
                c.vtables.len(),
                c.bases.len()
            );
        }
        println!("{} of {total} classes shown", shown.len());
    }
    Ok(ExitCode::SUCCESS)
}

/// Read a private JSON array, checking links and the actual bytes consumed.
fn read_array<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let bytes = read_private_input(path)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON array: {e}"))
}

fn research_command(command: &str, args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::{explorer::investigation, project::Project, readers};
    let mut flags = std::collections::BTreeMap::new();
    let mut it = args.iter().map(String::as_str);
    let root = if command == "read-metadata" {
        it.next()
    } else {
        None
    };
    while let Some(flag) = it.next() {
        if flag == "--json" {
            continue;
        }
        let valid = (flag == "--project" && !matches!(command, "freeze" | "differential"))
            || matches!(
                (command, flag),
                ("read-metadata", "--domain" | "--source" | "--reader")
                    | (
                        "compare" | "freeze" | "differential",
                        "--plan" | "--recordings"
                    )
                    | ("differential", "--limit")
                    | (
                        "structure",
                        "--function" | "--depth" | "--exe" | "--annotations"
                    )
                    | ("investigate", "--function" | "--limit" | "--cursor")
            );
        let value = it
            .next()
            .filter(|s| !s.is_empty() && !s.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !valid || flags.insert(flag, value).is_some() {
            return Err(format!("unexpected or duplicate option {flag}"));
        }
    }
    let need = |key: &str| {
        flags
            .get(key)
            .copied()
            .ok_or_else(|| format!("{command} needs {key}"))
    };
    if matches!(command, "freeze" | "differential")
        || (command == "compare" && !flags.contains_key("--project"))
    {
        use sledgehammer_discover::{differential, experiment, recordings};
        let bytes = read_private_input(Path::new(need("--plan")?))?;
        let digest = experiment::build(&bytes)?;
        let import = recordings::import(Path::new(need("--recordings")?), Some(&digest));
        let result = match command {
            "freeze" => experiment::freeze(&import, &bytes)?,
            "differential" => differential::discover(
                &import,
                &bytes,
                flags
                    .get("--limit")
                    .map_or(Ok(20), |n| n.parse().map_err(|_| "invalid --limit"))?,
            )?,
            _ => experiment::evaluate(&import, &bytes)?,
        };
        print(&result)?;
        return Ok(ExitCode::SUCCESS);
    }
    let dir = Path::new(need("--project")?);
    match command {
        "structure" => {
            let exe = flags.get("--exe").map(|p| read(p)).transpose()?;
            let annotations = flags
                .get("--annotations")
                .map(|p| {
                    read_private_input_with_limit(
                        Path::new(p),
                        sledgehammer_discover::structure_v2::MAX_BATCH_BYTES as u64,
                    )
                })
                .transpose()?;
            print(&sledgehammer_discover::structure::query(
                dir,
                need("--function")?,
                flags
                    .get("--depth")
                    .map_or(Ok(2), |d| d.parse().map_err(|_| "invalid depth"))?,
                exe.as_deref(),
                annotations.as_deref(),
            )?)?;
        }
        "read-metadata" => {
            if flags.get("--reader").is_some_and(|r| *r != "jsonl") {
                return Err("unknown reader".into());
            }
            let project = Project::open(dir)?;
            let data = readers::read(
                Path::new(root.ok_or("missing root")?),
                &project,
                need("--source")?,
                need("--domain")?,
                &readers::JsonLines,
            )?;
            if Project::open(dir)?.revision != project.revision {
                return Err("project changed during read".into());
            }
            print(&data)?;
        }
        "compare" => print(&investigation::compare(
            dir,
            Path::new(need("--recordings")?),
            &read_private_input(Path::new(need("--plan")?))?,
        )?)?,
        _ => print(&investigation::query(
            dir,
            flags.get("--function").copied(),
            flags.get("--cursor").copied(),
            flags
                .get("--limit")
                .map_or(Ok(5), |n| n.parse().map_err(|_| "invalid --limit"))?,
        )?)?,
    }
    Ok(ExitCode::SUCCESS)
}

use sledgehammer_discover::offline::{read_private_input, read_private_input_with_limit};

fn print_recordings(s: &sledgehammer_discover::recordings::Summary) {
    let join = |m: &std::collections::BTreeMap<String, usize>| {
        if m.is_empty() {
            "none".to_owned()
        } else {
            m.iter()
                .map(|(k, v)| format!("{v} {k}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    println!(
        "recordings: sessions {}; harvests {}; skipped {}",
        join(&s.sessions),
        join(&s.harvests),
        join(&s.skipped)
    );
    let c = &s.comparison;
    if let (Some(disk), Some(combined)) = (c.disk_functions, &c.combined) {
        println!(
            "functions: {disk} on disk, {} in harvests ({} not on disk), {} on disk never sampled",
            combined.functions,
            combined.unique_vs_disk,
            c.catalog_only.unwrap_or(0)
        );
    }
    for session in &c.sessions {
        println!(
            "session {}: {} sampled ({}), {} on disk, {} in harvests, {} stack only",
            &session.trace_sha256[..12],
            session.sampled,
            session.count,
            session.on_disk,
            session.in_harvest,
            session.stack_only
        );
    }
}

fn analyze(args: &[String]) -> Result<ExitCode, String> {
    let mut project = None;
    let mut recordings = None;
    let mut exe = None;
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .map(|v| Path::new(v.as_str()))
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--project" if project.is_none() => project = Some(value()?),
            "--recordings" if recordings.is_none() => recordings = Some(value()?),
            "--exe" if exe.is_none() => exe = Some(value()?),
            "--json" => json = true,
            _ => return Err(format!("unexpected argument for analyze: {arg}")),
        }
    }
    let dir = recordings.ok_or("analyze needs --recordings <path>")?;
    let exe_sha = match exe {
        Some(path) => Some(file_sha256(
            &std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
        )),
        None => None,
    };
    let (found, summary) =
        sledgehammer_discover::recordings::analyze(project, dir, exe_sha.as_deref())?;
    if json {
        print(&serde_json::json!({
            "summary": summary,
            "sessions": found.sessions,
            "harvests": found.harvests,
            "skipped": found.skipped,
        }))?;
    } else {
        print_recordings(&summary);
        for s in &found.sessions {
            println!(
                "  {} {:?} {} ms{}",
                s.locator,
                s.identity,
                s.coverage.duration_ms,
                if s.warnings.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", s.warnings.join("; "))
                }
            );
        }
        for s in &found.skipped {
            println!("  skipped {}: {}", s.locator, s.detail);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn review(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::recordings::{analyze, review_moment, select};

    let mut project = None;
    let mut recordings = None;
    let mut exe = None;
    let mut trace = None;
    let mut labels = None;
    let mut groups = false;
    let mut at = None;
    let mut span = 3000u64;
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .map(String::as_str)
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--project" => project = Some(Path::new(value()?)),
            "--recordings" => recordings = Some(Path::new(value()?)),
            "--exe" => exe = Some(Path::new(value()?)),
            "--trace" => trace = Some(value()?.to_owned()),
            "--labels" => labels = Some(Path::new(value()?)),
            "--groups" => groups = true,
            "--at-ms" => {
                at = Some(
                    value()?
                        .parse::<u64>()
                        .map_err(|_| "--at-ms needs a number")?,
                )
            }
            "--span-ms" => span = value()?.parse().map_err(|_| "--span-ms needs a number")?,
            "--json" => json = true,
            _ => return Err(format!("unexpected argument for review: {arg}")),
        }
    }
    let dir = recordings.ok_or("review needs --recordings <path>")?;
    let exe_sha = match exe {
        Some(path) => Some(file_sha256(
            &std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
        )),
        None => None,
    };
    // Reviewing reads only: an explicit project is opened, never written.
    let (found, disk) = match project {
        Some(p) => {
            let active = sledgehammer_discover::project::Project::open(p)?;
            let disk = active.main_functions(p)?;
            let found = sledgehammer_discover::recordings::import(dir, Some(&active.main_sha256));
            (found, Some(disk))
        }
        None => (analyze(None, dir, exe_sha.as_deref())?.0, None),
    };
    if groups {
        print(&sledgehammer_discover::recordings::group_moments(&found))?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(path) = labels {
        use sledgehammer_trace::occurrence::{score, Label, Params};
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let labels: Vec<Label> =
            serde_json::from_slice(&bytes).map_err(|e| format!("--labels: {e}"))?;
        let picked = sledgehammer_discover::recordings::sessions_of(
            &found,
            labels.iter().map(|l| l.trace.as_str()),
        )?;
        let sessions: Vec<(&str, &sledgehammer_trace::Trace)> = picked
            .iter()
            .map(|(s, t)| (s.trace_sha256.as_str(), *t))
            .collect();
        print(&score(&sessions, &labels, &Params::default()))?;
        return Ok(ExitCode::SUCCESS);
    }
    let selector = trace.ok_or("review needs --trace <N|digest> or --labels <labels.json>")?;
    let (session, t) = select(&found, &selector)?;
    let value = match at {
        Some(at) => serde_json::to_value(review_moment(
            &found,
            session,
            t,
            at,
            span,
            disk.as_ref(),
            20,
        ))
        .map_err(|e| e.to_string())?,
        None => serde_json::json!({
            "trace_sha256": session.trace_sha256,
            "locator": session.locator,
            "events": sledgehammer_trace::detect(t, None, &sledgehammer_trace::Params::default()),
        }),
    };
    if json {
        print(&value)?;
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Bounded evidence packets. A typed refusal is printed as JSON with exit 1.
fn run_evidence(command: &str, args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::evidence::{self, Direction, Page};
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--json" {
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if !matches!(
            flag.as_str(),
            "--project"
                | "--query"
                | "--owner"
                | "--function"
                | "--cursor"
                | "--limit"
                | "--exe"
                | "--site"
                | "--operand"
                | "--direction"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!("unexpected argument for {command}: {flag}"));
        }
    }
    let need = |k: &str| {
        flags
            .get(k)
            .copied()
            .ok_or_else(|| format!("{command} needs {k}"))
    };
    let project = Path::new(need("--project")?);
    let page = Page {
        cursor: flags.get("--cursor").map(|s| (*s).to_owned()),
        limit: flags
            .get("--limit")
            .map(|v| v.parse().map_err(|_| "--limit needs a number"))
            .transpose()?,
    };
    let result = match command {
        "evidence" => evidence::explain(project, need("--query")?, &page),
        "inspect-struct" => evidence::inspect_struct(project, need("--owner")?, &page),
        "function-evidence" => evidence::function_evidence(project, need("--function")?, &page),
        _ => {
            let exe = read(need("--exe")?)?;
            let site = need("--site")?;
            let site = site
                .strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .ok_or("--site needs a hexadecimal RVA like 0x1A2B")?;
            let direction = match flags.get("--direction").copied().unwrap_or("definitions") {
                "definitions" => Direction::Definitions,
                "uses" => Direction::Uses,
                _ => return Err("--direction is definitions or uses".into()),
            };
            let operand = flags.get("--operand").copied().unwrap_or("base");
            evidence::slice_dataflow(
                project,
                &exe,
                need("--function")?,
                site,
                operand,
                direction,
                &page,
            )
        }
    };
    match result {
        Ok(packet) => {
            print(&packet)?;
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            print(&e)?;
            Ok(ExitCode::from(1))
        }
    }
}

fn run_name_local(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::naming::NameBook;
    use sledgehammer_discover::worker::{self, Config};
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--json" {
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if !matches!(
            flag.as_str(),
            "--project"
                | "--exe"
                | "--model"
                | "--base-url"
                | "--timeout-ms"
                | "--max-context"
                | "--max-output"
                | "--attempts"
                | "--budget"
                | "--names"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!("unexpected argument for name-local: {flag}"));
        }
    }
    let need = |k: &str| {
        flags
            .get(k)
            .copied()
            .ok_or_else(|| format!("name-local needs {k}"))
    };
    let number = |k: &str| -> Result<Option<u64>, String> {
        flags
            .get(k)
            .map(|v| v.parse().map_err(|_| format!("{k} needs a number")))
            .transpose()
    };
    let project = Path::new(need("--project")?);
    let exe = read(need("--exe")?)?;
    let mut config = Config::new(need("--model")?, need("--base-url")?);
    if let Some(v) = number("--timeout-ms")? {
        config.timeout_ms = v;
    }
    if let Some(v) = number("--max-context")? {
        config.max_context_bytes = usize::try_from(v).map_err(|e| e.to_string())?;
    }
    if let Some(v) = number("--max-output")? {
        config.max_output_tokens = u32::try_from(v).map_err(|e| e.to_string())?;
    }
    if let Some(v) = number("--attempts")? {
        config.attempts = u32::try_from(v).map_err(|e| e.to_string())?;
    }
    config.budget = number("--budget")?
        .map(usize::try_from)
        .transpose()
        .map_err(|e| e.to_string())?;
    let names = flags
        .get("--names")
        .map(|p| -> Result<NameBook, String> {
            let book = NameBook::inspect(&read(p)?)?;
            Ok(book)
        })
        .transpose()?;
    let stopped = std::sync::Arc::new(AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&stopped);
    // Ctrl-C stops before the next request; answered jobs stay checkpointed.
    ctrlc::set_handler(move || {
        if flag.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
    })
    .map_err(|e| format!("cannot install the interrupt handler: {e}"))?;
    let totals = worker::run(project, &exe, names.as_ref(), &config, &stopped)?;
    print(&totals)?;
    // 3: interrupted. 2: the server was unavailable, so work stays pending.
    Ok(if stopped.load(Ordering::SeqCst) {
        ExitCode::from(3)
    } else if totals.stopped.is_some() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn run_export(args: &[String]) -> Result<ExitCode, String> {
    let mut flags = std::collections::BTreeMap::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--json" {
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if !matches!(
            flag.as_str(),
            "--project" | "--exe" | "--selection" | "--review" | "--names"
        ) || flags.insert(flag.as_str(), value.as_str()).is_some()
        {
            return Err(format!("unexpected argument for export-review: {flag}"));
        }
    }
    let need = |key: &str| {
        flags
            .get(key)
            .copied()
            .ok_or_else(|| format!("export-review needs {key}"))
    };
    let selection = read_private_input(Path::new(need("--selection")?))?;
    let review = read_private_input(Path::new(need("--review")?))?;
    let names = flags
        .get("--names")
        .map(|path| read_private_input(Path::new(path)))
        .transpose()?;
    let result = sledgehammer_discover::export::export_review(
        Path::new(need("--project")?),
        &read(need("--exe")?)?,
        &selection,
        &review,
        names.as_deref(),
    )?;
    print(&result)?;
    Ok(ExitCode::from(
        if result["rejected"].as_array().is_some_and(Vec::is_empty) {
            0
        } else {
            2
        },
    ))
}

fn run_audit(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::audit::{self, Critique, Proposal};
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--json" {
            continue;
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if !matches!(
            flag.as_str(),
            "--project" | "--proposal" | "--exe" | "--critiques" | "--contracts"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!("unexpected argument for audit: {flag}"));
        }
    }
    let need = |k: &str| {
        flags
            .get(k)
            .copied()
            .ok_or_else(|| format!("audit needs {k}"))
    };
    let project = Path::new(need("--project")?);
    let proposal: Proposal = serde_json::from_slice(&read(need("--proposal")?)?)
        .map_err(|e| format!("proposal: {e}"))?;
    let exe = flags.get("--exe").map(|p| read(p)).transpose()?;
    let contracts = flags
        .get("--contracts")
        .map(|path| serde_json::from_slice(&read(path)?).map_err(|e| format!("contracts: {e}")))
        .transpose()?;
    let result =
        audit::audit_with_contracts(project, exe.as_deref(), &proposal, contracts.as_ref());
    let result = match (result, flags.get("--critiques")) {
        (Ok(a), Some(path)) => {
            let critiques: Vec<Critique> =
                serde_json::from_slice(&read(path)?).map_err(|e| format!("critiques: {e}"))?;
            audit::review(project, a, critiques).map(serde_json::to_value)
        }
        (Ok(a), None) => Ok(serde_json::to_value(a)),
        (Err(e), _) => Err(e),
    };
    match result {
        Ok(value) => {
            print(&value.map_err(|e| e.to_string())?)?;
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            print(&e)?;
            Ok(ExitCode::from(1))
        }
    }
}

fn run_offline(command: &str, args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::project::{index_until, search, IndexOptions};
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut options = IndexOptions::default();
    let mut root = None;
    let mut directory = None;
    let mut query = None;
    let mut rows = None;
    let mut keys = None;
    let mut recordings = None;
    let mut pilot_results = None;
    let mut comparison = None;
    let mut differential = None;
    let mut investigator = None;
    let mut selection = None;
    let mut review = None;
    let mut names = None;
    let mut baseline = None;
    let mut engine_pack = None;
    let mut title = None;
    let mut directions = None;
    let mut live_registries = None;
    let mut library_refs = None;
    let mut baseline_structure_path = None;
    let mut structure_path = None;
    let mut seen = std::collections::BTreeSet::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if arg.starts_with("--") && !seen.insert(arg) {
            return Err(format!("duplicate option {arg}"));
        }
        let mut value = || {
            args.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match (command, arg) {
            (_, "--json") | ("run", "--resume") => {}
            ("run", "--engine-pack") => engine_pack = Some(value()?.into()),
            ("run", "--title") => title = Some(value()?.to_owned()),
            ("run", "--directions") => directions = Some(value()?.into()),
            ("run", "--live-registries") => live_registries = Some(value()?.into()),
            ("run", "--library-refs") => library_refs = Some(value()?.into()),
            ("run", "--recordings") => recordings = Some(Path::new(value()?)),
            ("run", "--pilot-results") => pilot_results = Some(Path::new(value()?)),
            ("run", "--differential") if differential.is_none() => {
                differential = Some(Path::new(value()?))
            }
            ("run", "--comparison") => comparison = Some(Path::new(value()?)),
            ("run", "--investigator") => investigator = Some(Path::new(value()?)),
            ("run", "--selection") => selection = Some(Path::new(value()?)),
            ("run", "--review") => review = Some(Path::new(value()?)),
            ("run", "--names") => names = Some(Path::new(value()?)),
            ("run", "--baseline") => baseline = Some(Path::new(value()?)),
            ("run", "--baseline-structure") => baseline_structure_path = Some(Path::new(value()?)),
            ("run", "--structure") => structure_path = Some(Path::new(value()?)),
            ("run", "--local-model") => {
                // Deferred capability only. Do not open the path.
                value()?;
            }
            ("match-keys", "--rows") => rows = Some(Path::new(value()?)),
            ("match-keys", "--keys") => keys = Some(Path::new(value()?)),
            ("index" | "run", "--out") | ("search" | "explain", "--project") => {
                directory = Some(Path::new(value()?))
            }
            ("search" | "explain", "--query") => query = Some(value()?),
            ("index" | "run", "--observations") => options.observations = Some(value()?.into()),
            ("index" | "run", "--harvest") => options.harvest = Some(value()?.into()),
            ("index" | "run", "--exe-only") => options.exe_only = true,
            ("index" | "run", "--exe") => options.exe = Some(value()?.into()),
            ("index" | "run", "--workers") => {
                options.workers = value()?.parse().map_err(|_| "--workers needs a number")?;
            }
            ("index" | "run", "--reserve-bytes") => {
                options.reserve_bytes = value()?
                    .parse()
                    .map_err(|_| "--reserve-bytes needs a number")?;
            }
            ("index" | "run", "--max-bytes") => {
                options.max_bytes = value()?.parse().map_err(|_| "--max-bytes needs a number")?;
            }
            ("index" | "run", path)
                if !path.starts_with("--") && !path.is_empty() && root.is_none() =>
            {
                root = Some(Path::new(path));
            }
            _ => return Err(format!("unexpected argument for {command}: {arg}")),
        }
    }
    if command == "match-keys" {
        use sledgehammer_discover::dehash::external::{match_keys, Key, Row};

        let rows = rows.ok_or("match-keys needs --rows <rows.json>")?;
        let keys = keys.ok_or("match-keys needs --keys <keys.json>")?;
        let rows = read_array::<Row>(rows).map_err(|e| format!("--rows: {e}"))?;
        let keys = read_array::<Key>(keys).map_err(|e| format!("--keys: {e}"))?;
        print(&match_keys(&rows, &keys)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    let json = seen.contains("--json");
    if matches!(command, "run" | "index") {
        let root = root.ok_or_else(|| format!("{command} needs an installation root"))?;
        let out = directory.ok_or_else(|| format!("{command} needs --out <project>"))?;
        // Ctrl-C asks the writer to stop at the next batch or check. Completed
        // module objects stay reusable and the active revision is unchanged.
        static INTERRUPTED: AtomicBool = AtomicBool::new(false);
        // A second Ctrl-C exits at once and may leave a stale writer lock.
        ctrlc::set_handler(|| {
            if INTERRUPTED.swap(true, Ordering::SeqCst) {
                std::process::exit(130);
            }
        })
        .map_err(|e| format!("cannot install the interrupt handler: {e}"))?;
        let stopped = || INTERRUPTED.load(Ordering::SeqCst);
        let interrupted = |e: String| {
            if stopped() {
                eprintln!("interrupted: {e}. Completed checkpoints are kept. Rerun with --resume.");
                Ok(ExitCode::from(3))
            } else {
                Err(e)
            }
        };
        if command == "run" {
            use sledgehammer_discover::offline::{self, Options, Outcome};
            let request = Options {
                root: root.into(),
                out: out.into(),
                index: options,
                resume: seen.contains("--resume"),
                framework: None,
                local_model: seen.contains("--local-model"),
                recordings: recordings.map(Path::to_owned),
                pilot_results: pilot_results.map(Path::to_owned),
                comparison: comparison.map(Path::to_owned),
                differential: differential.map(Path::to_owned),
                investigator: investigator.map(Path::to_owned),
                selection: selection.map(Path::to_owned),
                review: review.map(Path::to_owned),
                names: names.map(Path::to_owned),
                baseline: baseline.map(Path::to_owned),
                baseline_structure: baseline_structure_path.map(Path::to_owned),
                structure: structure_path.map(Path::to_owned),
                engine_pack,
                title,
                directions,
                live_registries,
                library_refs,
            };
            let Outcome {
                run: result,
                report,
                recordings: imported,
                disk_partial,
                struct_diff,
            } = match offline::run(&request, stopped, |_| {}) {
                Ok(done) => done,
                Err(e) => return interrupted(e),
            };
            let partial = result.partial;
            if json {
                let mut value = serde_json::to_value(&result).map_err(|e| e.to_string())?;
                if let Some(fields) = value.as_object_mut() {
                    fields.insert(
                        "report".into(),
                        serde_json::to_value(&report).map_err(|e| e.to_string())?,
                    );
                    if let Some(ref diff) = struct_diff {
                        fields.insert(
                            "struct_diff".into(),
                            serde_json::to_value(&diff.counts).map_err(|e| e.to_string())?,
                        );
                    }
                    match &imported {
                        Some(Ok(summary)) => {
                            fields.insert(
                                "recordings".into(),
                                serde_json::to_value(summary).map_err(|e| e.to_string())?,
                            );
                        }
                        Some(Err(e)) => {
                            fields.insert("recordings_error".into(), e.as_str().into());
                        }
                        None => {}
                    }
                }
                print(&value)?;
            } else {
                let summary = &result.index;
                let status = if disk_partial { "partial" } else { "complete" };
                println!(
                    "disk run {status} in {} ms (resumed {})\nexamined {} files, {} skipped, {} failed\n{} modules ({} decoded, {} reused), {} observations",
                    result.elapsed_ms, result.resumed, summary.examined, summary.skipped,
                    summary.failed, summary.modules, summary.decoded, summary.reused,
                    summary.observations
                );
                for capability in &result.deferred {
                    println!("deferred {capability}");
                }
                if let Some(Ok(summary)) = &imported {
                    print_recordings(summary);
                }
                if let Some(ref diff) = struct_diff {
                    println!(
                        "build diff: matched {} functions, {} shifted fields ({} disp8->disp32), {} ambiguous, {} unavailable, {} prior reviews not carried forward",
                        diff.counts.matched_functions,
                        diff.counts.shifted_fields,
                        diff.counts.disp8_to_disp32_crossings,
                        diff.counts.ambiguous_functions,
                        diff.counts.unavailable_functions,
                        diff.counts.prior_reviews_not_carried_forward
                    );
                }
                if let Some(warning) = &report.warning {
                    println!("{warning}");
                }
                let waiting = sledgehammer_discover::goal_carry::waiting(out);
                if waiting > 0 {
                    println!(
                        "{waiting} approvals are of an older build. `goals carry` brings over those that two kinds of evidence place on this one."
                    );
                }
                println!(
                    "{} · import {} ms · report {} ms\nOpen {}\nShare counts only from {}",
                    report.mode,
                    report.import_ms,
                    report.report_ms,
                    report.entry.display(),
                    report.counts.display()
                );
            }
            return Ok(ExitCode::from(if partial { 2 } else { 0 }));
        }
        let summary = match index_until(root, out, &options, stopped) {
            Ok(summary) => summary,
            Err(e) => return interrupted(e),
        };
        if json {
            print(&summary)?;
        } else {
            println!("{} metadata observations", summary.observations);
            println!(
                "examined {} files, {} skipped, {} failed\n{} modules ({} decoded, {} reused), {} functions, {} classes\n{} references, {} registrations, {} calls, {} global writes",
                summary.examined, summary.skipped, summary.failed, summary.modules, summary.decoded,
                summary.reused, summary.functions, summary.classes, summary.references,
                summary.registrations, summary.calls, summary.global_writes
            );
        }
    } else {
        let project = directory.ok_or_else(|| format!("{command} needs --project <project>"))?;
        let query = query.ok_or_else(|| format!("{command} needs --query <text>"))?;
        if command == "explain" {
            let active = sledgehammer_discover::project::Project::open(project)?;
            let observations = active.observations(project)?;
            print(&observations.query(query))?;
            return Ok(ExitCode::SUCCESS);
        }
        let hits = search(project, query)?;
        if json {
            print(&hits)?;
        } else {
            for hit in &hits {
                println!("{}+{} {:?}", hit.module_sha256, hit.rva, hit.name);
            }
            println!("{} exact matches", hits.len());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_toolchain(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::toolchain::{self, InstallOptions};
    use std::path::PathBuf;

    let Some((sub, tail)) = args.split_first() else {
        return Err("toolchain needs a subcommand: status, verify, or install".into());
    };
    if matches!(sub.as_str(), "help" | "--help" | "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    if !matches!(sub.as_str(), "status" | "verify" | "install") {
        return Err(format!("unknown toolchain subcommand '{sub}'"));
    }

    let mut tools_dir: Option<PathBuf> = None;
    let mut source_dir: Option<PathBuf> = None;
    let mut force = false;
    let mut json = false;
    let mut positionals: Vec<&str> = Vec::new();
    let mut it = tail.iter().map(String::as_str);

    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("{arg} needs a directory path"))
        };
        match arg {
            "--json" => json = true,
            "--tools-dir" if tools_dir.is_none() => tools_dir = Some(PathBuf::from(value()?)),
            "--source-dir" if sub == "install" && source_dir.is_none() => {
                source_dir = Some(PathBuf::from(value()?));
            }
            "--force" if sub == "install" => force = true,
            flag if flag.starts_with("--") => {
                return Err(format!(
                    "unexpected or duplicate option for toolchain {sub}: {flag}"
                ));
            }
            pos => positionals.push(pos),
        }
    }

    match sub.as_str() {
        "status" => {
            if !positionals.is_empty() {
                return Err("toolchain status takes no positional arguments".into());
            }
            let report = toolchain::status(tools_dir.as_deref())?;
            if json {
                print(&report)?;
            } else {
                println!(
                    "tools_dir: {}\ninstalled: {} (managed: {})",
                    report.tools_dir.display(),
                    report.installed,
                    report.managed_installed
                );
                println!(
                    "ghidra: {} ({}) -> {}",
                    report.ghidra_source,
                    report.ghidra_version.as_deref().unwrap_or("unknown"),
                    report
                        .ghidra_home
                        .as_ref()
                        .map_or_else(|| "missing".to_owned(), |p| p.display().to_string())
                );
                println!(
                    "  analyzeHeadless: {}",
                    report
                        .analyze_headless
                        .as_ref()
                        .map_or_else(|| "missing".to_owned(), |p| p.display().to_string())
                );
                println!(
                    "jdk: {} ({}) -> {}",
                    report.java_source,
                    report.jdk_version.as_deref().unwrap_or("unknown"),
                    report
                        .java_home
                        .as_ref()
                        .map_or_else(|| "missing".to_owned(), |p| p.display().to_string())
                );
                println!(
                    "  java: {}",
                    report
                        .java_bin
                        .as_ref()
                        .map_or_else(|| "missing".to_owned(), |p| p.display().to_string())
                );
                println!(
                    "manifest: {} ({})",
                    if report.manifest_present {
                        "present"
                    } else {
                        "missing"
                    },
                    report.manifest_path.display()
                );
                if let Some(err) = &report.manifest_error {
                    println!("manifest_error: {err}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        "verify" => {
            if !positionals.is_empty() {
                return Err("toolchain verify takes no positional arguments".into());
            }
            let report = toolchain::verify(tools_dir.as_deref())?;
            if json {
                print(&report)?;
            } else {
                println!(
                    "toolchain verify: {} (manifest_valid: {}, java_major: {})",
                    if report.valid { "PASS" } else { "FAIL" },
                    report.manifest_valid,
                    report
                        .java_major
                        .map_or_else(|| "unknown".to_owned(), |v| v.to_string())
                );
                if let Some(line) = &report.java_version_line {
                    println!("  java -version: {line}");
                }
                for issue in &report.issues {
                    println!("  issue: {issue}");
                }
            }
            Ok(exit(report.valid))
        }
        "install" => {
            let [target] = positionals.as_slice() else {
                return Err("toolchain install requires a target (ghidra)".into());
            };
            if *target != "ghidra" {
                return Err(format!(
                    "unknown toolchain install target '{target}' (expected 'ghidra')"
                ));
            }
            let report = toolchain::install_ghidra(&InstallOptions {
                tools_dir,
                source_dir,
                force,
            })?;
            if json {
                print(&report)?;
            } else {
                println!(
                    "{}: ghidra {} and jdk {} under {}",
                    if report.already_installed {
                        "already installed"
                    } else {
                        "installed"
                    },
                    report.ghidra_version,
                    report.jdk_version,
                    report.tools_dir.display()
                );
                println!("  analyzeHeadless: {}", report.analyze_headless.display());
                println!("  java: {}", report.java_bin.display());
                println!("  manifest: {}", report.manifest_path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        _ => unreachable!(),
    }
}

fn parse_rva_token(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex RVA '{s}'"))
    } else {
        s.parse::<u32>()
            .map_err(|_| format!("invalid RVA '{s}' (expected 0x... hex or decimal u32)"))
    }
}

fn run_decompile(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::ghidra::{
        self, DecompileOptions, DecompileReport, TargetRequest, ToolchainIdentity,
    };
    use sledgehammer_discover::project::Project;
    use sledgehammer_discover::structure_v2::FunctionStatus;
    use std::path::PathBuf;
    use std::time::Instant;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut exe_path: Option<String> = None;
    let mut project_dir: Option<PathBuf> = None;
    let mut rvas_raw: Option<String> = None;
    let mut targets_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut tools_dir: Option<PathBuf> = None;
    let mut options = DecompileOptions::default();
    let mut saw_timeout = false;
    let mut saw_batch_timeout = false;
    let mut saw_max_functions = false;
    let mut saw_analysis_mode = false;
    let mut json = false;

    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--json" => json = true,
            "--no-cache" => options.use_cache = false,
            "--exe" if exe_path.is_none() => exe_path = Some(value()?.to_owned()),
            "--project" if project_dir.is_none() => project_dir = Some(PathBuf::from(value()?)),
            "--rvas" if rvas_raw.is_none() => rvas_raw = Some(value()?.to_owned()),
            "--targets" if targets_path.is_none() => targets_path = Some(value()?.to_owned()),
            "--out" if out_path.is_none() => out_path = Some(value()?.to_owned()),
            "--tools-dir" if tools_dir.is_none() => tools_dir = Some(PathBuf::from(value()?)),
            "--timeout-secs" if !saw_timeout => {
                saw_timeout = true;
                options.decompile_timeout_secs = value()?
                    .parse()
                    .map_err(|_| "--timeout-secs needs a positive integer".to_owned())?;
            }
            "--batch-timeout-secs" if !saw_batch_timeout => {
                saw_batch_timeout = true;
                options.batch_timeout_secs = value()?
                    .parse()
                    .map_err(|_| "--batch-timeout-secs needs a positive integer".to_owned())?;
            }
            "--max-functions" if !saw_max_functions => {
                saw_max_functions = true;
                options.max_functions = value()?
                    .parse()
                    .map_err(|_| "--max-functions needs a positive integer".to_owned())?;
            }
            "--analysis-mode" if !saw_analysis_mode => {
                saw_analysis_mode = true;
                options.analysis_mode = value()?.to_owned();
            }
            _ => {
                return Err(format!(
                    "unexpected or duplicate option for decompile: {flag}"
                ))
            }
        }
    }

    if rvas_raw.is_some() && targets_path.is_some() {
        return Err("cannot specify both --rvas and --targets".into());
    }
    let exe_str = exe_path.ok_or("decompile needs --exe <path>")?;
    options.tools_dir = tools_dir;
    options.validate()?;

    let targets: Vec<TargetRequest> = if let Some(raw) = rvas_raw {
        let mut parsed = Vec::new();
        for token in raw.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                return Err("--rvas contains an empty entry".into());
            }
            parsed.push(TargetRequest::new(parse_rva_token(trimmed)?));
        }
        parsed
    } else if let Some(path) = targets_path {
        let bytes = read_private_input_with_limit(Path::new(&path), 32 * 1024 * 1024)?;
        ghidra::parse_targets_json(&bytes)?
    } else if let Some(ref proj_dir) = project_dir {
        let exe_bytes = read(&exe_str)?;
        let exe_sha = file_sha256(&exe_bytes);
        let project = Project::open(proj_dir)?;
        if project.main_sha256 != exe_sha {
            return Err(format!(
                "exe SHA-256 '{exe_sha}' does not match project main executable '{}'",
                project.main_sha256
            ));
        }
        let funcs = project.main_functions(proj_dir)?;
        if funcs.is_empty() {
            return Err("project main index contains no functions".into());
        }
        funcs
            .into_iter()
            .take(options.max_functions)
            .map(TargetRequest::new)
            .collect()
    } else {
        return Err("decompile needs --rvas, --targets, or --project".into());
    };

    let report = if let Some(ref proj_dir) = project_dir {
        ghidra::run_cached(proj_dir, Path::new(&exe_str), &targets, &options)?
    } else {
        let started = Instant::now();
        let batch = ghidra::run_ghidra_batch(Path::new(&exe_str), &targets, &options)?;
        let identity = ToolchainIdentity {
            provider: batch.provider.clone(),
            tool_version: batch.tool_version.clone(),
            jdk_version: batch.jdk_version.clone(),
            exporter_sha256: batch.exporter_sha256.clone(),
        };
        let key = ghidra::cache_key(&batch.build, &identity, &batch.settings);
        let executed = batch.functions.len();
        DecompileReport {
            batch,
            cache_hits: 0,
            executed,
            cache_key: key,
            cache_path: None,
            elapsed_ms: started.elapsed().as_millis(),
        }
    };

    if let Some(ref out_file) = out_path {
        let out_p = Path::new(out_file);
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("{out_file}: {e}"))?;
        }
        let mut bytes = serde_json::to_vec_pretty(&report.batch).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        std::fs::write(out_p, bytes).map_err(|e| format!("{out_file}: {e}"))?;
    }

    if json {
        print(&report)?;
    } else {
        let mut ok = 0usize;
        let mut timeout = 0usize;
        let mut unsupported = 0usize;
        let mut incomplete = 0usize;
        let mut unmapped = 0usize;
        for func in &report.batch.functions {
            match func.status {
                FunctionStatus::Ok => ok += 1,
                FunctionStatus::Timeout => timeout += 1,
                FunctionStatus::Unsupported => unsupported += 1,
                FunctionStatus::Incomplete => incomplete += 1,
                FunctionStatus::Unmapped => unmapped += 1,
            }
        }
        println!(
            "decompile {}: {} functions (ok={ok}, timeout={timeout}, unsupported={unsupported}, incomplete={incomplete}, unmapped={unmapped})",
            report.batch.build,
            report.batch.functions.len()
        );
        println!(
            "  cache_hits={}, executed={}, cache_key={}, elapsed_ms={}",
            report.cache_hits, report.executed, report.cache_key, report.elapsed_ms
        );
        if let Some(ref path) = report.cache_path {
            println!("  cache: {}", path.display());
        }
        if let Some(ref path) = out_path {
            println!("  out: {path}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

enum DiffSideSource {
    Structure(Box<sledgehammer_discover::structure_v2::StructureBatch>),
    Project(Box<sledgehammer_discover::struct_diff::LoadedProjectBuild>),
}

fn load_diff_side(path: &Path) -> Result<DiffSideSource, String> {
    use sledgehammer_discover::struct_diff::load_project_snapshot;
    use sledgehammer_discover::structure_v2::{StructureBatch, MAX_BATCH_BYTES};

    if path.is_dir() {
        Ok(DiffSideSource::Project(Box::new(load_project_snapshot(
            path,
        )?)))
    } else {
        let bytes = read_private_input_with_limit(path, MAX_BATCH_BYTES as u64)?;
        Ok(DiffSideSource::Structure(Box::new(StructureBatch::parse(
            &bytes,
        )?)))
    }
}

fn parse_hints_json(bytes: &[u8]) -> Result<std::collections::BTreeMap<u32, u32>, String> {
    let raw: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid hints JSON: {e}"))?;
    let mut out = std::collections::BTreeMap::new();
    for (k, v) in raw {
        let base_rva = parse_rva_token(&k)?;
        let cur_rva = match v {
            serde_json::Value::String(s) => parse_rva_token(&s)?,
            serde_json::Value::Number(n) => {
                let u = n
                    .as_u64()
                    .ok_or_else(|| format!("invalid hints value for '{k}'"))?;
                u32::try_from(u).map_err(|_| format!("hints RVA out of u32 range for '{k}'"))?
            }
            _ => return Err(format!("invalid hints target type for '{k}'")),
        };
        out.insert(base_rva, cur_rva);
    }
    Ok(out)
}

fn run_lifecycle(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::lifecycle::{self, EventKind, OsEvents, Thresholds};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h") | None
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut events_path = None;
    let mut test_path = None;
    let mut kind = EventKind::Save;
    let mut thresholds = Thresholds::default();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        let bps = |flag: &str, v: &str| {
            v.parse::<u32>()
                .ok()
                .filter(|n| *n <= 10_000)
                .ok_or_else(|| format!("{flag} needs 0 to 10000, got '{v}'"))
        };
        match arg {
            "--json" => json = true,
            "--kind" => kind = EventKind::parse(value(arg)?)?,
            "--test" => test_path = Some(value(arg)?),
            "--min-event-bps" => thresholds.min_event_bps = bps(arg, value(arg)?)?,
            "--max-other-bps" => thresholds.max_other_bps = bps(arg, value(arg)?)?,
            a if a.starts_with("--") => {
                return Err(format!("unexpected option for lifecycle: {a}"))
            }
            a if events_path.is_none() => events_path = Some(a),
            a => {
                return Err(format!(
                    "lifecycle takes one os-events file, got another: {a}"
                ))
            }
        }
    }
    let events_path = events_path.ok_or("lifecycle needs an os-events file")?;
    let load = |p: &str| -> Result<OsEvents, String> {
        OsEvents::from_slice(&read(p)?).map_err(|e| format!("{p}: {e}"))
    };
    let train = load(events_path)?;
    let ranking = lifecycle::rank(&train, kind, thresholds);
    let holdout = test_path
        .map(|p| load(p).and_then(|test| lifecycle::holdout(&train, &test, kind, thresholds)))
        .transpose()?;
    if json {
        let out = serde_json::json!({ "ranking": ranking, "holdout": holdout });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "lifecycle {}: {} events, {} other opens (on at least {} of 10000 event paths, at most {} of 10000 others)",
            kind.as_str(),
            ranking.events,
            ranking.other,
            thresholds.min_event_bps,
            thresholds.max_other_bps
        );
        if let Some(why) = &ranking.refused {
            println!("  no candidate: {why}");
        }
        for (i, c) in ranking.candidates.iter().take(10).enumerate() {
            let role = match i {
                0 => "candidate",
                1 => "rival",
                _ => "",
            };
            println!(
                "  0x{:08X}  events {:>5}  other {:>5}  depth {:>3}.{:03}  {role}",
                c.func,
                c.in_event_bps,
                c.in_other_bps,
                c.depth_milli / 1000,
                c.depth_milli % 1000
            );
        }
        if let Some(h) = &holdout {
            println!(
                "  fresh session: {} ({} events, {} other opens){}",
                if h.passed { "PASS" } else { "FAIL" },
                h.test_events,
                h.test_other,
                h.reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            );
        }
    }
    Ok(if holdout.as_ref().is_some_and(|h| !h.passed) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn run_struct_diff(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::struct_diff::{diff_builds, BuildInputs, DiffOptions};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--baseline"
                | "--current"
                | "--baseline-exe"
                | "--current-exe"
                | "--baseline-review"
                | "--current-review"
                | "--hints"
                | "--out"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for struct-diff: {flag}"
            ));
        }
    }

    let need = |key: &str| {
        flags
            .get(key)
            .copied()
            .ok_or_else(|| format!("struct-diff needs {key}"))
    };

    let base_side = load_diff_side(Path::new(need("--baseline")?))?;
    let cur_side = load_diff_side(Path::new(need("--current")?))?;
    let base_exe = flags.get("--baseline-exe").map(|p| read(p)).transpose()?;
    let cur_exe = flags.get("--current-exe").map(|p| read(p)).transpose()?;
    let base_review = flags
        .get("--baseline-review")
        .map(|p| {
            let bytes = read_private_input(Path::new(p))?;
            serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|e| format!("invalid --baseline-review JSON: {e}"))
        })
        .transpose()?;
    let cur_review = flags
        .get("--current-review")
        .map(|p| {
            let bytes = read_private_input(Path::new(p))?;
            serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|e| format!("invalid --current-review JSON: {e}"))
        })
        .transpose()?;
    let hints = flags
        .get("--hints")
        .map(|p| parse_hints_json(&read_private_input(Path::new(p))?))
        .transpose()?
        .unwrap_or_default();

    let base_inputs = match &base_side {
        DiffSideSource::Structure(batch) => BuildInputs {
            build: &batch.build,
            structure: Some(batch),
            exe: base_exe.as_deref(),
            module_index: None,
            reviewed: base_review.as_ref(),
        },
        DiffSideSource::Project(snap) => {
            snap.as_inputs(None, base_exe.as_deref(), base_review.as_ref())
        }
    };
    let cur_inputs = match &cur_side {
        DiffSideSource::Structure(batch) => BuildInputs {
            build: &batch.build,
            structure: Some(batch),
            exe: cur_exe.as_deref(),
            module_index: None,
            reviewed: cur_review.as_ref(),
        },
        DiffSideSource::Project(snap) => {
            snap.as_inputs(None, cur_exe.as_deref(), cur_review.as_ref())
        }
    };

    let report = diff_builds(
        &base_inputs,
        &cur_inputs,
        &DiffOptions {
            hints,
            ..DiffOptions::default()
        },
    )?;

    if let Some(out_file) = flags.get("--out") {
        let out_p = Path::new(out_file);
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("{out_file}: {e}"))?;
        }
        let mut bytes = serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        std::fs::write(out_p, bytes).map_err(|e| format!("{out_file}: {e}"))?;
    }

    if json || !flags.contains_key("--out") {
        print(&report)?;
    } else {
        println!(
            "struct-diff {}: matched {} functions, {} shifted fields ({} disp8->disp32), {} ambiguous, {} unavailable, {} prior reviews not carried forward",
            report.counts.total_current_functions,
            report.counts.matched_functions,
            report.counts.shifted_fields,
            report.counts.disp8_to_disp32_crossings,
            report.counts.ambiguous_functions,
            report.counts.unavailable_functions,
            report.counts.prior_reviews_not_carried_forward
        );
        if let Some(out_file) = flags.get("--out") {
            println!("  out: {out_file}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn write_pretty_json_file<T: Serialize>(out_file: &str, value: &T) -> Result<(), String> {
    let out_p = Path::new(out_file);
    if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("{out_file}: {e}"))?;
    }
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    std::fs::write(out_p, bytes).map_err(|e| format!("{out_file}: {e}"))
}

fn run_rtti_trust(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_scan::rtti::{assess_rtti_trust, assess_rtti_trust_pair};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for rtti-trust: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(flag, "--exe" | "--against" | "--out") {
            return Err(format!("unknown flag for rtti-trust: {flag}"));
        }
        if flags.insert(flag, value).is_some() {
            return Err(format!("duplicate flag for rtti-trust: {flag}"));
        }
    }
    let exe_path = flags
        .get("--exe")
        .ok_or_else(|| "rtti-trust requires --exe <game.exe>".to_owned())?;
    let bytes = std::fs::read(exe_path).map_err(|e| format!("cannot read {exe_path}: {e}"))?;
    let sha = file_sha256(&bytes);
    let image =
        PeImage::from_file_bytes(&bytes).map_err(|e| format!("cannot parse {exe_path}: {e}"))?;
    let classes = enumerate_classes(&image, 512);

    let report = if let Some(other_path) = flags.get("--against") {
        let other_bytes =
            std::fs::read(other_path).map_err(|e| format!("cannot read {other_path}: {e}"))?;
        let other_sha = file_sha256(&other_bytes);
        let other_image = PeImage::from_file_bytes(&other_bytes)
            .map_err(|e| format!("cannot parse {other_path}: {e}"))?;
        let other_classes = enumerate_classes(&other_image, 512);
        assess_rtti_trust_pair(&sha, &classes, &other_sha, &other_classes)
    } else {
        assess_rtti_trust(&sha, &classes)
    };

    let serialized = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("cannot serialize rtti-trust report: {e}"))?;
    if let Some(out_path) = flags.get("--out") {
        if let Some(parent) = Path::new(out_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
        }
        std::fs::write(out_path, format!("{serialized}\n"))
            .map_err(|e| format!("cannot write {out_path}: {e}"))?;
    }
    if json {
        println!("{serialized}");
    } else {
        println!(
            "rtti-trust: {:?} (descriptors={} demangle={} opaque={} roads={})",
            report.trust,
            report.descriptors,
            report.names_demangle,
            report.names_opaque,
            report.roads_enabled.join(",")
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_fog(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::{callgraph::CallGraph, fog::collect_fog};
    use std::collections::BTreeSet;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!("unexpected positional argument for fog: {flag}"));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(flag, "--exe" | "--seeds" | "--out") {
            return Err(format!("unknown flag for fog: {flag}"));
        }
        if flags.insert(flag, value).is_some() {
            return Err(format!("duplicate flag for fog: {flag}"));
        }
    }
    let exe_path = flags
        .get("--exe")
        .ok_or_else(|| "fog requires --exe <game.exe>".to_owned())?;
    let bytes = std::fs::read(exe_path).map_err(|e| format!("cannot read {exe_path}: {e}"))?;
    let sha = file_sha256(&bytes);
    let image =
        PeImage::from_file_bytes(&bytes).map_err(|e| format!("cannot parse {exe_path}: {e}"))?;
    let cg = CallGraph::build(&image);
    let mut seeds = Vec::new();
    if let Some(raw_seeds) = flags.get("--seeds") {
        for tok in raw_seeds
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cleaned = tok
                .strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok);
            let rva = u32::from_str_radix(cleaned, 16)
                .map_err(|e| format!("invalid hex seed RVA '{tok}': {e}"))?;
            seeds.push(rva);
        }
    }
    let report = collect_fog(&image, &sha, &cg, &seeds, &BTreeSet::new());
    let serialized = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("cannot serialize fog report: {e}"))?;
    if let Some(out_path) = flags.get("--out") {
        if let Some(parent) = Path::new(out_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
        }
        std::fs::write(out_path, format!("{serialized}\n"))
            .map_err(|e| format!("cannot write {out_path}: {e}"))?;
    }
    if json {
        println!("{serialized}");
    } else {
        println!("{}", report.coverage_line());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rtti_targets(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::object_graph::{
        rtti_targets_from_harvest, rtti_targets_from_image, RttiTargetOptions,
    };

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for rtti-targets: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(flag, "--exe" | "--harvest" | "--max-functions" | "--out")
            || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for rtti-targets: {flag}"
            ));
        }
    }

    let exe_path = flags.get("--exe").copied();
    let harvest_path = flags.get("--harvest").copied();
    if exe_path.is_some() == harvest_path.is_some() {
        return Err(
            "rtti-targets requires exactly one of --exe <game.exe> or --harvest <harvest.json>"
                .into(),
        );
    }

    let mut options = RttiTargetOptions::default();
    if let Some(raw_max) = flags.get("--max-functions") {
        options.max_functions = raw_max
            .parse()
            .map_err(|_| "--max-functions needs a positive integer".to_owned())?;
    }
    options.validate()?;

    let plan = if let Some(exe) = exe_path {
        let bytes = read(exe)?;
        let img = image(exe, &bytes)?;
        rtti_targets_from_image(&img, &options)?
    } else {
        let path = harvest_path.ok_or("missing --harvest")?;
        let bytes = read_private_input_with_limit(Path::new(path), 64 * 1024 * 1024)?;
        let harvest: Harvest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{path}: invalid harvest JSON: {e}"))?;
        rtti_targets_from_harvest(&harvest, &options)?
    };

    if let Some(out_file) = flags.get("--out") {
        write_pretty_json_file(out_file, &serde_json::json!({ "targets": &plan.targets }))?;
    }

    if json || !flags.contains_key("--out") {
        print(&plan)?;
    } else {
        println!(
            "rtti-targets ({}): {} classes ({} with vtables), {} seeded methods ({} conflicts), {} callers, {} total targets",
            plan.source,
            plan.counts.classes,
            plan.counts.classes_with_vtables,
            plan.counts.seeded_virtual_methods,
            plan.counts.conflicted_virtual_methods,
            plan.counts.caller_targets_added,
            plan.counts.total_targets
        );
        if let Some(out_file) = flags.get("--out") {
            println!("  out: {out_file}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_object_graph(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::object_graph::{analyze, ObjectGraphOptions};
    use sledgehammer_discover::reflection::{
        reconcile_with_object_graph, ReflectionSchema, MAX_REFLECTION_BYTES,
    };
    use sledgehammer_discover::structure_v2::{StructureBatch, MAX_BATCH_BYTES};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for object-graph: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--structure" | "--exe" | "--harvest" | "--reflection" | "--max-hops" | "--out"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for object-graph: {flag}"
            ));
        }
    }

    let structure_path = flags
        .get("--structure")
        .copied()
        .ok_or("object-graph needs --structure <structure_v2.json>")?;
    let batch_bytes =
        read_private_input_with_limit(Path::new(structure_path), MAX_BATCH_BYTES as u64)?;
    let batch = StructureBatch::parse(&batch_bytes)?;

    let mut options = ObjectGraphOptions::default();
    if let Some(raw_hops) = flags.get("--max-hops") {
        options.max_hops = raw_hops
            .parse()
            .map_err(|_| "--max-hops needs a non-negative integer <= 4".to_owned())?;
    }

    let exe_bytes = flags.get("--exe").map(|p| read(p)).transpose()?;
    let pe_image = match (&exe_bytes, flags.get("--exe")) {
        (Some(bytes), Some(path)) => Some(image(path, bytes)?),
        _ => None,
    };

    let harvest = flags
        .get("--harvest")
        .map(|p| -> Result<Harvest, String> {
            let bytes = read_private_input_with_limit(Path::new(p), 64 * 1024 * 1024)?;
            serde_json::from_slice(&bytes).map_err(|e| format!("{p}: invalid harvest JSON: {e}"))
        })
        .transpose()?;

    let mut report = analyze(pe_image.as_ref(), harvest.as_ref(), &batch, &options)?;

    report.reconciliation = flags
        .get("--reflection")
        .map(|p| -> Result<_, String> {
            let bytes = read_private_input_with_limit(Path::new(p), MAX_REFLECTION_BYTES as u64)?;
            let refl = ReflectionSchema::parse(&bytes)?;
            if refl.build != batch.build {
                return Err(format!(
                    "reflection build '{}' does not match structure/2 build '{}'",
                    refl.build, batch.build
                ));
            }
            Ok(reconcile_with_object_graph(&refl, &report))
        })
        .transpose()?;

    if let Some(out_file) = flags.get("--out") {
        write_pretty_json_file(out_file, &report)?;
    }

    if json || !flags.contains_key("--out") {
        print(&report)?;
    } else {
        println!(
            "object-graph ({}): {} classes, {} struct layouts, {} fields ({} conflicting), {} globals, {} pointer edges, {} ABI drafts ({} incompatible)",
            report.source_mode,
            report.counts.classes,
            report.counts.struct_layouts,
            report.counts.candidate_fields,
            report.counts.conflicting_fields,
            report.counts.global_candidates,
            report.counts.pointer_edges,
            report.counts.abi_drafts,
            report.counts.abi_incompatible
        );
        if let Some(ref rec) = report.reconciliation {
            println!(
                "  reflection reconciliation: matched={}, unexercised={}, conflict={}, discovered_only={}",
                rec.counts.matched,
                rec.counts.unexercised,
                rec.counts.conflict,
                rec.counts.discovered_only
            );
        }
        if let Some(out_file) = flags.get("--out") {
            println!("  out: {out_file}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_read_reflection(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::project::Project;
    use sledgehammer_discover::reflection::{read_reflection, JsonLinesReflection};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut root: Option<&str> = None;
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        if arg == "--json" {
            json = true;
            continue;
        }
        if !arg.starts_with("--") {
            if root.is_some() {
                return Err(format!(
                    "unexpected positional argument for read-reflection: {arg}"
                ));
            }
            root = Some(arg);
            continue;
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {arg}"))?;
        if !matches!(
            arg,
            "--project" | "--source" | "--domain" | "--reader" | "--out"
        ) || flags.insert(arg, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for read-reflection: {arg}"
            ));
        }
    }

    let root = Path::new(root.ok_or("read-reflection needs <root>")?);
    let need = |key: &str| {
        flags
            .get(key)
            .copied()
            .ok_or_else(|| format!("read-reflection needs {key}"))
    };
    let project_dir = Path::new(need("--project")?);
    let source = need("--source")?;
    let domain = need("--domain")?;
    if let Some(reader) = flags.get("--reader") {
        if *reader != "reflection-jsonl" {
            return Err(format!("unknown reflection reader '{reader}'"));
        }
    }

    let project = Project::open(project_dir)?;
    let schema = read_reflection(root, &project, source, domain, &JsonLinesReflection)?;
    if Project::open(project_dir)?.revision != project.revision {
        return Err("project changed during read".into());
    }

    if let Some(out_file) = flags.get("--out") {
        write_pretty_json_file(out_file, &schema)?;
    }

    if json || !flags.contains_key("--out") {
        print(&schema)?;
    } else {
        println!(
            "read-reflection {}: {} fields from {} (sha256 {})",
            schema.build,
            schema.fields.len(),
            schema.source.locator,
            schema.source.sha256
        );
        if let Some(out_file) = flags.get("--out") {
            println!("  out: {out_file}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn parse_field_sites(
    raw: &str,
) -> Result<Vec<sledgehammer_discover::locator_synth::FieldAccessSite>, String> {
    use sledgehammer_discover::locator_synth::FieldAccessSite;
    let mut sites = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err("--sites contains an empty entry".into());
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        let (fn_tok, site_tok, reg_tok) = match parts.as_slice() {
            [f, s] => (*f, *s, None),
            [f, s, r] => (*f, *s, Some(*r)),
            _ => {
                return Err(format!(
                    "invalid --sites entry '{trimmed}' (expected <fn_rva>:<site_rva>[:<base_reg>])"
                ))
            }
        };
        let function_rva = parse_rva_token(fn_tok)?;
        let site_rva = parse_rva_token(site_tok)?;
        let base_reg = match reg_tok {
            Some(tok) => {
                let reg: u8 = tok
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid base_reg '{tok}' in --sites"))?;
                if reg > 15 {
                    return Err(format!("base_reg {reg} out of range (expected 0..=15)"));
                }
                Some(reg)
            }
            None => None,
        };
        sites.push(FieldAccessSite {
            function_rva,
            site_rva,
            base_reg,
        });
    }
    if sites.is_empty() {
        return Err("--sites requires at least one <fn_rva>:<site_rva> entry".into());
    }
    Ok(sites)
}

fn run_synth_locators(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::locator_synth::{
        synthesize_field_locators, synthesize_function_locators,
    };
    use sledgehammer_index::registered::functions_named;
    use sledgehammer_scan::Rva;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for synth-locators: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--exe" | "--function" | "--name" | "--field" | "--sites"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for synth-locators: {flag}"
            ));
        }
    }

    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("synth-locators needs --exe <game.exe>")?;
    let func_raw = flags.get("--function").copied();
    let name_raw = flags.get("--name").copied();
    let field_raw = flags.get("--field").copied();
    let sites_raw = flags.get("--sites").copied();

    if [func_raw, name_raw, field_raw].iter().flatten().count() != 1 {
        return Err(
            "synth-locators requires exactly one of --function <0xRVA>, --name <registered name> \
             or --field <0xOFFSET>"
                .into(),
        );
    }
    if field_raw.is_none() && sites_raw.is_some() {
        return Err("--sites is only valid with --field".into());
    }
    if field_raw.is_some() && sites_raw.is_none() {
        return Err("--field requires --sites <fn:site,...>".into());
    }

    let bytes = read(exe_path)?;
    let img = image(exe_path, &bytes)?;
    let cat = catalog::harvest(&img);

    let synth = if let Some(raw) = func_raw {
        let rva = parse_rva_token(raw)?;
        synthesize_function_locators(&img, &cat, Rva(rva))?
    } else if let Some(name) = name_raw {
        match functions_named(&cat, name).as_slice() {
            [] => return Err(format!("no list in this EXE registers \"{name}\"")),
            [only] => synthesize_function_locators(&img, &cat, *only)?,
            many => {
                let at: Vec<String> = many.iter().map(ToString::to_string).collect();
                return Err(format!(
                    "\"{name}\" is registered for {} functions: pick one with --function: {}",
                    many.len(),
                    at.join(", ")
                ));
            }
        }
    } else {
        let offset = parse_rva_token(field_raw.ok_or("missing --field")?)?;
        let sites = parse_field_sites(sites_raw.ok_or("missing --sites")?)?;
        synthesize_field_locators(&img, &cat, offset, &sites)?
    };

    if json {
        print(&synth)?;
    } else {
        println!(
            "synth-locators {} {}: {} signature(s), {} orthogonal kind(s)",
            synth.kind.as_str(),
            synth.expected,
            synth.signatures.len(),
            synth.orthogonal_kinds
        );
        for (idx, sig) in synth.signatures.iter().enumerate() {
            println!("  #{idx}: {}", sig.describe());
        }
        for w in &synth.warnings {
            println!("  warning: {w}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_patch_diff(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::struct_diff::StructDiffReport;
    use sledgehammer_discover::{
        patch_with_structure_diff, triage_packets, ApplyPolicy, NewBuild, PatchOptions, PatchStatus,
    };
    use sledgehammer_scan::AnchorTable;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for patch-diff: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--table"
                | "--new-exe"
                | "--old-exe"
                | "--struct-diff"
                | "--apply"
                | "--out-table"
                | "--out-report"
                | "--match-report"
                | "--calibration"
                | "--claims"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for patch-diff: {flag}"
            ));
        }
    }

    let table_path = flags
        .get("--table")
        .copied()
        .ok_or("patch-diff needs --table <anchors.json>")?;
    let new_exe_path = flags
        .get("--new-exe")
        .copied()
        .ok_or("patch-diff needs --new-exe <new.exe>")?;

    let apply = match flags.get("--apply").copied().unwrap_or("none") {
        "none" => ApplyPolicy::None,
        "high" => ApplyPolicy::High,
        other => {
            return Err(format!(
                "invalid --apply '{other}' (expected 'none' or 'high')"
            ))
        }
    };

    let table_bytes = read_private_input_with_limit(Path::new(table_path), 64 * 1024 * 1024)?;
    let table: AnchorTable = serde_json::from_slice(&table_bytes)
        .map_err(|e| format!("{table_path}: invalid anchor table JSON: {e}"))?;
    table.validate().map_err(|e| e.to_string())?;

    let new_bytes = read(new_exe_path)?;
    let new_img = image(new_exe_path, &new_bytes)?;
    let new_build = NewBuild {
        exe_sha256: file_sha256(&new_bytes),
        exe_version: String::new(),
        steam_build_id: None,
    };

    let old_bytes = flags.get("--old-exe").map(|p| read(p)).transpose()?;
    let old_img = match (&old_bytes, flags.get("--old-exe")) {
        (Some(bytes), Some(path)) => Some(image(path, bytes)?),
        _ => None,
    };

    let struct_diff = flags
        .get("--struct-diff")
        .map(|p| -> Result<StructDiffReport, String> {
            let bytes = read_private_input_with_limit(Path::new(p), 64 * 1024 * 1024)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| format!("{p}: invalid struct-diff JSON: {e}"))
        })
        .transpose()?;

    let options = PatchOptions {
        apply,
        ..PatchOptions::default()
    };
    if flags.contains_key("--calibration") && !flags.contains_key("--match-report") {
        return Err("--calibration needs --match-report <match.json>".into());
    }
    let roads = if ["--match-report", "--claims"]
        .iter()
        .any(|f| flags.contains_key(f))
    {
        Some(sledgehammer_discover::roads::RoadInputs {
            matches: flags
                .get("--match-report")
                .map(|p| read_json_input(p, "match report"))
                .transpose()?,
            calibration: flags
                .get("--calibration")
                .map(|p| read_json_input(p, "calibration"))
                .transpose()?,
            claims: flags
                .get("--claims")
                .map(|p| read_json_input(p, "claims"))
                .transpose()?
                .unwrap_or_default(),
        })
    } else {
        None
    };
    let (updated_table, report) = match &roads {
        Some(roads) => sledgehammer_discover::patch::patch_with_roads(
            &table,
            &new_build,
            &new_img,
            old_img.as_ref(),
            struct_diff.as_ref(),
            &options,
            roads,
        )?,
        None => patch_with_structure_diff(
            &table,
            &new_build,
            &new_img,
            old_img.as_ref(),
            struct_diff.as_ref(),
            &options,
        )?,
    };

    if let Some(out_table) = flags.get("--out-table") {
        write_pretty_json_file(out_table, &updated_table)?;
    }
    if let Some(out_report) = flags.get("--out-report") {
        write_pretty_json_file(out_report, &report)?;
    }

    if json {
        print(&report)?;
    } else {
        let packets = triage_packets(&report);
        println!(
            "patch-diff: {} unchanged, {} moved, {} added, {} repaired, {} needs_review, {} suspect, {} unresolved (needs_attention={}, triage_packets={})",
            report.count(PatchStatus::Unchanged),
            report.count(PatchStatus::Moved),
            report.count(PatchStatus::Added),
            report.count(PatchStatus::Repaired),
            report.count(PatchStatus::NeedsReview),
            report.count(PatchStatus::Suspect),
            report.count(PatchStatus::Unresolved),
            report.needs_attention,
            packets.len()
        );
        if let Some(roads) = &report.road_counts {
            let parts: Vec<String> = roads
                .iter()
                .map(|(verdict, n)| format!("{n} {verdict:?}"))
                .collect();
            println!("  roads: {}", parts.join(", "));
        }
        if let Some(out_table) = flags.get("--out-table") {
            println!("  out-table: {out_table}");
        }
        if let Some(out_report) = flags.get("--out-report") {
            println!("  out-report: {out_report}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn read_json_input<T: serde::de::DeserializeOwned>(path: &str, what: &str) -> Result<T, String> {
    let bytes = read_private_input_with_limit(Path::new(path), 256 * 1024 * 1024)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{path}: invalid {what} JSON: {e}"))
}

fn write_pretty_json_atomic<T: Serialize>(
    out_file: impl AsRef<Path>,
    value: &T,
) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write_bytes_atomic(out_file, &bytes)
}

fn run_compile_runtime(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_scan::{AnchorTable, RuntimeTable};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for compile-runtime: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(flag, "--table" | "--exe" | "--out" | "--prologue-len")
            || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for compile-runtime: {flag}"
            ));
        }
    }

    let table_path = flags
        .get("--table")
        .copied()
        .ok_or("compile-runtime needs --table <anchors.json>")?;
    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("compile-runtime needs --exe <game.exe>")?;
    let out_path = flags
        .get("--out")
        .copied()
        .ok_or("compile-runtime needs --out <runtime.json>")?;
    let prologue_len: usize = match flags.get("--prologue-len").copied() {
        Some(raw) => {
            let len: usize = raw
                .parse()
                .map_err(|_| "--prologue-len needs 0 or an integer in 8..=16".to_owned())?;
            if len != 0 && !(8..=16).contains(&len) {
                return Err(format!(
                    "invalid --prologue-len {len} (expected 0 to disable or 8..=16)"
                ));
            }
            len
        }
        None => 12,
    };

    let table_bytes = read_private_input_with_limit(Path::new(table_path), 64 * 1024 * 1024)?;
    let table: AnchorTable = serde_json::from_slice(&table_bytes)
        .map_err(|e| format!("{table_path}: invalid anchor table JSON: {e}"))?;
    table.validate().map_err(|e| e.to_string())?;

    let exe_bytes = read(exe_path)?;
    let img = image(exe_path, &exe_bytes)?;
    let sha = file_sha256(&exe_bytes);

    let runtime = RuntimeTable::compile(&table, &sha, &img, prologue_len)?;
    runtime.validate()?;
    write_pretty_json_atomic(out_path, &runtime)?;

    let total = runtime.entries.len();
    let quarantined = runtime.entries.values().filter(|e| e.quarantined).count();
    let active = total.saturating_sub(quarantined);
    let with_prologue = runtime
        .entries
        .values()
        .filter(|e| e.prologue.is_some())
        .count();
    let icf_shared = runtime.entries.values().filter(|e| e.icf_shared).count();

    if json {
        print(&serde_json::json!({
            "schema": runtime.schema,
            "build": runtime.build,
            "table_version": runtime.table_version,
            "entries": total,
            "active": active,
            "quarantined": quarantined,
            "with_prologue": with_prologue,
            "icf_shared": icf_shared,
            "out": out_path,
        }))?;
    } else {
        println!(
            "compile-runtime {}: {total} entries ({active} active, {quarantined} quarantined, {with_prologue} with prologue, {icf_shared} icf_shared)\n  out: {out_path}",
            runtime.build
        );
    }

    Ok(ExitCode::SUCCESS)
}

/// `--flag value` pairs plus `--json` for the `.shrt` commands.
fn shrt_flags<'a>(
    command: &str,
    args: &'a [String],
    allowed: &[&str],
) -> Result<(std::collections::BTreeMap<&'a str, &'a str>, bool), String> {
    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for {command}: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !allowed.contains(&flag) || flags.insert(flag, value).is_some() {
            return Err(format!(
                "unexpected or duplicate option for {command}: {flag}"
            ));
        }
    }
    Ok((flags, json))
}

fn run_registries(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::initializers;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let all_functions = args.iter().any(|a| a == "--all-functions");
    let rest: Vec<String> = args
        .iter()
        .filter(|a| *a != "--all-functions")
        .cloned()
        .collect();
    let (flags, json) = shrt_flags("registries", &rest, &["--exe", "--out", "--min-callers"])?;
    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("registries needs --exe <game.exe>")?;
    let out_path = flags
        .get("--out")
        .copied()
        .ok_or("registries needs --out <registries.json>")?;
    let min_callers: usize = match flags.get("--min-callers") {
        Some(raw) => raw
            .parse()
            .ok()
            .filter(|n| *n >= 2)
            .ok_or("--min-callers needs a number of at least 2")?,
        None => 8,
    };

    let bytes = read(exe_path)?;
    let img = image(exe_path, &bytes)?;
    let tables = initializers::find_initializer_tables(&img);
    let mut sources: std::collections::BTreeSet<u32> = tables
        .iter()
        .flat_map(|t| t.initializers.iter().copied())
        .collect();
    let initializer_count = sources.len();
    if all_functions {
        for i in 0..img.runtime_function_count() {
            if let Some(start) = img
                .runtime_function(i)
                .and_then(|f| img.primary_function_start(f))
            {
                sources.insert(start.0);
            }
        }
    }
    let calls: Vec<initializers::InitCall> = sources
        .iter()
        .flat_map(|rva| initializers::evaluate_initializer(&img, *rva))
        .collect();
    let registrars = initializers::registrars(&calls, min_callers);
    let functions = initializers::registered_functions(&img, &calls, &registrars);
    let chains = initializers::builder_chains(&img, &calls);
    let members: usize = chains.iter().map(|c| c.members.len()).sum();

    let report = serde_json::json!({
        "schema": "sledgehammer.registries/1",
        "exe_sha256": file_sha256(&bytes),
        "all_functions": all_functions,
        "min_callers": min_callers,
        "initializer_tables": tables.len(),
        "initializers": initializer_count,
        "evaluated": sources.len(),
        "calls": calls.len(),
        "registrars": registrars,
        "functions": functions,
        "builder_chains": chains,
    });
    write_pretty_json_atomic(out_path, &report)?;
    if json {
        print(&serde_json::json!({
            "initializer_tables": tables.len(),
            "initializers": initializer_count,
            "evaluated": sources.len(),
            "calls": calls.len(),
            "registrars": registrars.len(),
            "functions": functions.len(),
            "builder_chains": chains.len(),
            "builder_members": members,
            "out": out_path,
        }))?;
    } else {
        println!(
            "registries: {} initializer table(s), {initializer_count} initializer(s), {} function(s) evaluated, {} call(s)\n  {} registrar(s), {} registered function(s), {} builder chain(s) with {members} member(s)\n  out: {out_path}",
            tables.len(),
            sources.len(),
            calls.len(),
            registrars.len(),
            functions.len(),
            chains.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_shrt_pack(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::shrt_writer;
    use sledgehammer_scan::shrt::ShrtTable;
    use sledgehammer_scan::RuntimeTable;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let (flags, json) = shrt_flags("shrt-pack", args, &["--table", "--out"])?;
    let table_path = flags
        .get("--table")
        .copied()
        .ok_or("shrt-pack needs --table <runtime.json>")?;
    let out_path = flags
        .get("--out")
        .copied()
        .ok_or("shrt-pack needs --out <table.shrt>")?;

    let table_bytes = read_private_input_with_limit(Path::new(table_path), 512 * 1024 * 1024)?;
    let table: RuntimeTable = serde_json::from_slice(&table_bytes)
        .map_err(|e| format!("{table_path}: invalid runtime table JSON: {e}"))?;
    let bytes = shrt_writer::pack(&table).map_err(|e| format!("{table_path}: {e}"))?;

    // Read the result back before writing it: what lands on disk answers like the JSON.
    let parsed = ShrtTable::parse(bytes.clone().into())
        .map_err(|e| format!("packed table does not read back: {e}"))?;
    if shrt_writer::dump(&parsed) != shrt_writer::expected_dump(&table)? {
        return Err("packed table does not read back the same as the JSON".to_owned());
    }
    write_bytes_atomic(out_path, &bytes)?;

    if json {
        print(&serde_json::json!({
            "build": table.build,
            "table_version": table.table_version,
            "entries": table.entries.len(),
            "json_bytes": table_bytes.len(),
            "shrt_bytes": bytes.len(),
            "out": out_path,
        }))?;
    } else {
        println!(
            "shrt-pack {}: {} entries, {} bytes of JSON -> {} bytes\n  out: {out_path}",
            table.build,
            table.entries.len(),
            table_bytes.len(),
            bytes.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_shrt_dump(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::shrt_writer;
    use sledgehammer_scan::shrt::ShrtTable;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let (flags, json) = shrt_flags("shrt-dump", args, &["--shrt", "--out"])?;
    let shrt_path = flags
        .get("--shrt")
        .copied()
        .ok_or("shrt-dump needs --shrt <table.shrt>")?;
    let bytes = read_private_input_with_limit(Path::new(shrt_path), 256 * 1024 * 1024)?;
    let table = ShrtTable::parse(bytes.into()).map_err(|e| format!("{shrt_path}: {e}"))?;
    let dumped = shrt_writer::dump(&table);

    match flags.get("--out").copied() {
        None => print(&dumped)?,
        Some(out_path) => {
            write_pretty_json_atomic(out_path, &dumped)?;
            if json {
                print(&serde_json::json!({
                    "build": dumped.build,
                    "table_version": dumped.table_version,
                    "entries": dumped.entries.len(),
                    "out": out_path,
                }))?;
            } else {
                println!(
                    "shrt-dump {}: {} entries\n  out: {out_path}",
                    dumped.build,
                    dumped.entries.len()
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn write_bytes_atomic(path: impl AsRef<Path>, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let out_p = path.as_ref();
    let out_file = out_p.display();
    let parent = out_p
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("{out_file}: {e}"))?;
    let mut tmp =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| format!("{out_file}: {e}"))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("{out_file}: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("{out_file}: {e}"))?;
    persist_report(tmp, out_p, std::thread::sleep).map_err(|e| format!("{out_file}: {e}"))
}

/// A Windows reader can briefly deny replacement even after a complete write.
/// Retry only the rename of the same staged bytes. Never remove the old checkpoint.
fn persist_report(
    mut tmp: tempfile::NamedTempFile,
    dest: &Path,
    mut wait: impl FnMut(std::time::Duration),
) -> std::io::Result<()> {
    let mut delays = [5, 10, 20, 40, 80, 160].into_iter();
    loop {
        match tmp.persist(dest) {
            Ok(_) => return Ok(()),
            Err(e) if cfg!(windows) && matches!(e.error.raw_os_error(), Some(5 | 32 | 33)) => {
                let Some(ms) = delays.next() else {
                    return Err(e.error);
                };
                tmp = e.file;
                wait(std::time::Duration::from_millis(ms));
            }
            Err(e) => return Err(e.error),
        }
    }
}

#[cfg(all(test, windows))]
#[test]
fn report_replacement_keeps_the_checkpoint_until_a_reader_releases_it() {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    let home = tempfile::tempdir().unwrap();
    let dest = home.path().join("state.json");
    std::fs::write(&dest, b"old").unwrap();
    let mut reader = Some(
        std::fs::File::options()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ, deny delete/rename
            .open(&dest)
            .unwrap(),
    );
    let stage = || {
        let mut file = tempfile::NamedTempFile::new_in(home.path()).unwrap();
        file.write_all(b"new").unwrap();
        file
    };
    let mut attempts = 0;
    let result = persist_report(stage(), &dest, |_| attempts += 1);
    assert!(result.is_err());
    assert_eq!(attempts, 6);
    assert_eq!(std::fs::read(&dest).unwrap(), b"old");
    persist_report(stage(), &dest, |_| drop(reader.take())).unwrap();
    assert!(reader.is_none());
    assert_eq!(std::fs::read(&dest).unwrap(), b"new");
}

fn parse_prologue_len(raw: Option<&str>) -> Result<usize, String> {
    match raw {
        Some(v) => {
            let len: usize = v
                .parse()
                .map_err(|_| "--prologue-len needs 0 or an integer in 8..=16".to_owned())?;
            if len != 0 && !(8..=16).contains(&len) {
                return Err(format!(
                    "invalid --prologue-len {len} (expected 0 to disable or 8..=16)"
                ));
            }
            Ok(len)
        }
        None => Ok(12),
    }
}

fn run_address_db(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::address_db::{build_address_db, export_runtime_table};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for address-db: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(flag, "--exe" | "--out" | "--runtime-out" | "--domain")
            || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for address-db: {flag}"
            ));
        }
    }

    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("address-db needs --exe <game.exe>")?;
    let out_path = flags
        .get("--out")
        .copied()
        .ok_or("address-db needs --out <db.json>")?;
    let runtime_out = flags.get("--runtime-out").copied();
    let domain = flags.get("--domain").copied();
    if domain.is_some() && runtime_out.is_none() {
        return Err("--domain requires --runtime-out <rt.json>".into());
    }

    let bytes = read(exe_path)?;
    let img = image(exe_path, &bytes)?;
    let sha = file_sha256(&bytes);

    let db = build_address_db(&img, &sha)?;
    write_pretty_json_atomic(out_path, &db)?;

    let runtime_entries = if let Some(rt_path) = runtime_out {
        let rt = export_runtime_table(&db, domain)?;
        write_pretty_json_atomic(rt_path, &rt)?;
        Some(rt.entries.len())
    } else {
        None
    };

    if json {
        print(&serde_json::json!({
            "schema": db.schema,
            "build": db.build,
            "revision": db.revision,
            "counts": db.counts,
            "out": out_path,
            "runtime_out": runtime_out,
            "runtime_entries": runtime_entries,
        }))?;
    } else {
        println!(
            "address-db {}: {} functions ({} split, {} icf_shared, {} rtti, {} registry, {} strings), {} vtables\n  out: {out_path}",
            db.build,
            db.counts.total_functions,
            db.counts.split_functions,
            db.counts.icf_shared_functions,
            db.counts.rtti_vtable_methods,
            db.counts.registry_named_functions,
            db.counts.string_backed_functions,
            db.counts.vtables
        );
        if let Some(rt_path) = runtime_out {
            println!(
                "  runtime_out: {rt_path} ({} entries)",
                runtime_entries.unwrap_or(0)
            );
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_match_builds(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::address_db::{export_runtime_table, AddressDb};
    use sledgehammer_discover::match_builds::{
        match_builds, migrate_address_db, migrate_address_db_with_old_image,
    };

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut calibrate = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if flag == "--calibrate" {
            calibrate = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for match-builds: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--old-exe"
                | "--new-exe"
                | "--old-db"
                | "--out-db"
                | "--out-report"
                | "--runtime-out"
                | "--domain"
                | "--out-calibration"
                | "--folds"
                | "--gate-ppm"
                | "--carry-registries"
                | "--held-out"
                | "--out-held-out"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for match-builds: {flag}"
            ));
        }
    }

    let old_exe_path = flags.get("--old-exe").copied();
    let new_exe_path = flags
        .get("--new-exe")
        .copied()
        .ok_or("match-builds needs --new-exe <new.exe>")?;
    let old_db_path = flags.get("--old-db").copied();
    let out_db_path = flags.get("--out-db").copied();
    let out_report_path = flags.get("--out-report").copied();
    let runtime_out_path = flags.get("--runtime-out").copied();
    let domain = flags.get("--domain").copied();
    if domain.is_some() && runtime_out_path.is_none() {
        return Err("--domain requires --runtime-out <rt.json>".into());
    }
    let carry_path = flags.get("--carry-registries").copied();
    if carry_path.is_some() && old_exe_path.is_none() {
        return Err("--carry-registries needs --old-exe <old.exe>".into());
    }

    if old_db_path.is_none() && old_exe_path.is_none() {
        return Err("match-builds needs --old-exe <old.exe> (or --old-db <db.json>)".into());
    }
    if old_db_path.is_none() && (out_db_path.is_some() || runtime_out_path.is_some()) {
        return Err("--out-db and --runtime-out require --old-db <db.json>".into());
    }
    let calibration_flags = ["--out-calibration", "--folds", "--gate-ppm"];
    if !calibrate && calibration_flags.iter().any(|f| flags.contains_key(f)) {
        return Err("--out-calibration, --folds and --gate-ppm require --calibrate".into());
    }
    if calibrate && (old_db_path.is_some() || old_exe_path.is_none()) {
        return Err("--calibrate needs --old-exe and --new-exe, without --old-db".into());
    }
    let mut cal_options = sledgehammer_discover::calibration::CalibrationOptions::default();
    if let Some(v) = flags.get("--folds") {
        cal_options.folds = v
            .parse()
            .map_err(|_| format!("--folds: not a whole number: {v}"))?;
    }
    if let Some(v) = flags.get("--gate-ppm") {
        cal_options.gate_wrong_ppm = v
            .parse()
            .map_err(|_| format!("--gate-ppm: not a number: {v}"))?;
    }
    let out_calibration_path = flags.get("--out-calibration").copied();
    let mut calibration = None;
    let held_out = flags
        .get("--held-out")
        .map(|v| {
            if *v == "default" {
                Ok(sledgehammer_discover::held_out::DEFAULT_HELD_OUT.to_vec())
            } else {
                sledgehammer_discover::held_out::parse_passes(v)
            }
        })
        .transpose()?;
    if flags.contains_key("--out-held-out") && held_out.is_none() {
        return Err("--out-held-out requires --held-out <passes|default>".into());
    }
    if held_out.is_some() && (old_db_path.is_some() || old_exe_path.is_none()) {
        return Err("--held-out needs --old-exe and --new-exe, without --old-db".into());
    }

    let new_bytes = read(new_exe_path)?;
    let new_img = image(new_exe_path, &new_bytes)?;
    let new_sha = file_sha256(&new_bytes);

    let old_loaded = old_exe_path
        .map(|p| -> Result<(Vec<u8>, String), String> {
            let b = read(p)?;
            let sha = file_sha256(&b);
            Ok((b, sha))
        })
        .transpose()?;
    let old_img = match (&old_loaded, old_exe_path) {
        (Some((bytes, _)), Some(path)) => Some(image(path, bytes)?),
        _ => None,
    };

    let (migrated_db, report) = if let Some(db_path) = old_db_path {
        let db_bytes = read_private_input_with_limit(Path::new(db_path), 256 * 1024 * 1024)?;
        let old_db: AddressDb = serde_json::from_slice(&db_bytes)
            .map_err(|e| format!("{db_path}: invalid AddressDb JSON: {e}"))?;
        if let (Some((_, old_sha)), Some(ref o_img)) = (&old_loaded, &old_img) {
            if !old_db.build.eq_ignore_ascii_case(old_sha) {
                return Err(format!(
                    "old-db build '{}' does not match --old-exe SHA-256 '{old_sha}'",
                    old_db.build
                ));
            }
            let (new_db, report) =
                migrate_address_db_with_old_image(&old_db, o_img, &new_img, &new_sha)?;
            (Some(new_db), report)
        } else {
            let (new_db, report) = migrate_address_db(&old_db, &new_img, &new_sha)?;
            (Some(new_db), report)
        }
    } else {
        let (_, old_sha) = old_loaded.as_ref().ok_or("missing --old-exe")?;
        let o_img = old_img.as_ref().ok_or("missing --old-exe")?;
        let report = if calibrate {
            let (report, cal) = sledgehammer_discover::calibration::match_and_calibrate(
                o_img,
                old_sha,
                &new_img,
                &new_sha,
                cal_options,
            )?;
            calibration = Some(cal);
            report
        } else {
            match_builds(o_img, old_sha, &new_img, &new_sha)?
        };
        (None, report)
    };

    if let Some(ref new_db) = migrated_db {
        if let Some(out_db) = out_db_path {
            write_pretty_json_atomic(out_db, new_db)?;
        }
        if let Some(rt_out) = runtime_out_path {
            let rt = export_runtime_table(new_db, domain)?;
            write_pretty_json_atomic(rt_out, &rt)?;
        }
    }
    if let Some(out_report) = out_report_path {
        write_pretty_json_atomic(out_report, &report)?;
    }
    if let (Some(path), Some(cal)) = (out_calibration_path, &calibration) {
        write_pretty_json_atomic(path, cal)?;
    }
    if let (Some(passes), Some(o_img), Some((_, old_sha))) = (&held_out, &old_img, &old_loaded) {
        let held = sledgehammer_discover::held_out::held_out_check(
            o_img, old_sha, &new_img, &new_sha, passes,
        )?;
        if let Some(path) = flags.get("--out-held-out").copied() {
            write_pretty_json_atomic(path, &held)?;
        }
        eprintln!("{}", sledgehammer_discover::held_out::summary(&held));
    }
    let carried = match (carry_path, &old_img) {
        (Some(p), Some(o_img)) => {
            use sledgehammer_discover::registry_carry::carry_registries;
            let carried = carry_registries(
                &catalog::harvest(o_img),
                &catalog::harvest(&new_img),
                &report,
            );
            write_pretty_json_atomic(p, &carried)?;
            Some((p, carried.counts))
        }
        _ => None,
    };

    if json || (out_db_path.is_none() && out_report_path.is_none() && runtime_out_path.is_none()) {
        print(&report)?;
    } else {
        println!(
            "match-builds {} -> {}: matched {}/{} ({:.2}%), rtti={}, reg={}, str={}, fp={}, wave={}, layout={}, behaviour={}, ambig={}, unmatched={}",
            &report.old_build[..12.min(report.old_build.len())],
            &report.new_build[..12.min(report.new_build.len())],
            report.counts.matched_total,
            report.counts.old_functions,
            f64::from(report.counts.match_rate_bps) / 100.0,
            report.counts.matched_rtti_slot,
            report.counts.matched_registry,
            report.counts.matched_strings,
            report.counts.matched_fingerprint,
            report.counts.matched_callgraph_wave,
            report.counts.matched_layout_order,
            report.counts.matched_behaviour,
            report.counts.ambiguous,
            report.counts.unmatched,
        );
        if let Some(p) = out_db_path {
            println!("  out_db: {p}");
        }
        if let Some(p) = out_report_path {
            println!("  out_report: {p}");
        }
        if let Some(p) = runtime_out_path {
            println!("  runtime_out: {p}");
        }
        if let Some((p, c)) = &carried {
            println!(
                "  registries: {} of {} carried ({} keys survive, {} keys rotate); pairs: {} by key ({} with the matcher agreeing), {} by handler; {} held back, {} unresolved",
                c.carried,
                c.registries,
                c.keys_survive,
                c.keys_rotate,
                c.pairs_by_key,
                c.pairs_two_witnesses,
                c.pairs_by_function,
                c.conflicts,
                c.unresolved
            );
            println!("  carry_registries: {p}");
        }
    }
    if let Some(cal) = &calibration {
        let text = sledgehammer_discover::calibration::summary(cal);
        // Keep stdout one JSON document when --json asked for it.
        if json {
            eprintln!("{text}");
        } else {
            println!("{text}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_scan_reflection(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::dehash::words_from_observations_json;
    use sledgehammer_discover::reflection_scan::{
        scan_reflection, scan_reflection_with_vocabulary,
    };

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut predicates: Vec<&str> = Vec::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for scan-reflection: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if flag == "--predicate" {
            predicates.push(value);
            continue;
        }
        if !matches!(flag, "--exe" | "--out" | "--observations")
            || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for scan-reflection: {flag}"
            ));
        }
    }

    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("scan-reflection needs --exe <game.exe>")?;
    let out_path = flags
        .get("--out")
        .copied()
        .ok_or("scan-reflection needs --out <reflection.json>")?;

    let bytes = read(exe_path)?;
    let img = image(exe_path, &bytes)?;
    let sha = file_sha256(&bytes);

    let report = if let Some(obs_path) = flags.get("--observations").copied() {
        let obs_bytes = read(obs_path)?;
        let extra_words = words_from_observations_json(&obs_bytes, &predicates)?;
        scan_reflection_with_vocabulary(&img, &sha, &extra_words, &[])
    } else {
        scan_reflection(&img, &sha)
    };
    write_pretty_json_atomic(out_path, &report)?;

    if json {
        print(&serde_json::json!({
            "schema": report.schema,
            "build": report.build,
            "verified": report.verified,
            "counts": report.counts,
            "out": out_path,
        }))?;
    } else {
        println!(
            "scan-reflection {}: {} call_site cluster(s), {} table cluster(s), {} fields, {} distinct types\n  out: {out_path} (holds game identifiers: keep on your PC)",
            report.build,
            report.counts.call_site_clusters,
            report.counts.table_clusters,
            report.counts.total_fields,
            report.counts.distinct_types
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn run_unreal_scan(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::unreal::{scan_unreal_harvest, scan_unreal_image};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for unreal-scan: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(flag, "--exe" | "--harvest" | "--out") || flags.insert(flag, value).is_some() {
            return Err(format!(
                "unexpected or duplicate option for unreal-scan: {flag}"
            ));
        }
    }

    let exe_path = flags.get("--exe").copied();
    let harvest_path = flags.get("--harvest").copied();
    if exe_path.is_some() == harvest_path.is_some() {
        return Err(
            "unreal-scan requires exactly one of --exe <game.exe> or --harvest <harvest.json>"
                .into(),
        );
    }

    let report = if let Some(exe) = exe_path {
        let bytes = read(exe)?;
        let img = image(exe, &bytes)?;
        let sha = file_sha256(&bytes);
        let cat = catalog::harvest(&img);
        scan_unreal_image(&img, &cat, &sha)
    } else {
        let path = harvest_path.ok_or("missing --harvest")?;
        let bytes = read_private_input_with_limit(Path::new(path), 512 * 1024 * 1024)?;
        let harvest: Harvest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{path}: invalid harvest JSON: {e}"))?;
        scan_unreal_harvest(&harvest)
    };

    let out_path = flags.get("--out").copied();
    if let Some(out) = out_path {
        write_pretty_json_atomic(out, &report)?;
    }

    let summary = report.to_summary();
    if json {
        print(&serde_json::json!({
            "schema": summary.schema,
            "build": summary.build,
            "verified": summary.verified,
            "counts": summary.counts,
            "out": out_path,
        }))?;
    } else {
        let c = &summary.counts;
        println!(
            "unreal-scan {} ({}): rtti={} (UObject={}, AActor={}, UWorld={}, FStruct={}), clues(FNamePool={}, GUObjectArray={}, GWorld={}), candidates(FNamePool={}, GUObjectArray={}, GWorld={})",
            summary.build,
            c.source_mode,
            c.total_rtti_classes,
            c.uobject_family_classes,
            c.aactor_family_classes,
            c.uworld_family_classes,
            c.fstruct_family_classes,
            c.fname_pool_clue_strings,
            c.guobject_array_clue_strings,
            c.gworld_clue_strings,
            c.fname_pool_candidates,
            c.guobject_array_candidates,
            c.gworld_candidates,
        );
        if let Some(out) = out_path {
            println!("  out: {out} (holds private candidate RVAs: keep on your PC)");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_read_il2cpp(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::il2cpp::{
        attach_game_assembly_scan, parse_global_metadata, MAX_METADATA_BYTES,
    };

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for read-il2cpp: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--metadata"
                | "--assembly"
                | "--out"
                | "--out-observations"
                | "--build-exe"
                | "--locator"
                | "--max-records"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for read-il2cpp: {flag}"
            ));
        }
    }

    let meta_path = flags
        .get("--metadata")
        .copied()
        .ok_or("read-il2cpp needs --metadata <global-metadata.dat>")?;
    let meta_bytes =
        read_private_input_with_limit(Path::new(meta_path), MAX_METADATA_BYTES as u64)?;
    let mut report = parse_global_metadata(&meta_bytes)?;

    if let Some(asm_path) = flags.get("--assembly").copied() {
        let asm_bytes = read(asm_path)?;
        let asm_img = image(asm_path, &asm_bytes)?;
        attach_game_assembly_scan(&mut report, &asm_bytes, &asm_img);
    }

    let out_path = flags.get("--out").copied();
    if let Some(out) = out_path {
        write_pretty_json_atomic(out, &report)?;
    }

    let obs_path = flags.get("--out-observations").copied();
    if let Some(obs_out) = obs_path {
        let build_sha = if let Some(build_exe) = flags.get("--build-exe").copied() {
            file_sha256(&read(build_exe)?)
        } else if let Some(asm) = &report.assembly {
            asm.assembly_sha256.clone()
        } else {
            report.metadata_sha256.clone()
        };
        let locator = flags
            .get("--locator")
            .copied()
            .unwrap_or("il2cpp_data/Metadata/global-metadata.dat");
        let max_records = flags.get("--max-records").map_or(Ok(60_000usize), |raw| {
            raw.parse::<usize>()
                .map_err(|_| "--max-records needs a positive integer".to_owned())
        })?;
        let obs_value = report.to_observations_value(&build_sha, locator, max_records);
        write_pretty_json_atomic(obs_out, &obs_value)?;
    }

    let summary = report.to_summary();
    if json {
        print(&serde_json::json!({
            "schema": summary.schema,
            "metadata_sha256": summary.metadata_sha256,
            "assembly_sha256": summary.assembly_sha256,
            "verified": summary.verified,
            "counts": summary.counts,
            "out": out_path,
            "out_observations": obs_path,
        }))?;
    } else {
        let c = &summary.counts;
        println!(
            "read-il2cpp v{} ({} bytes): {} image(s), {} type(s), {} namespace(s), {} field(s), {} method(s), {} property(ies), assembly_candidates(code={}, meta={})",
            c.version,
            c.metadata_bytes,
            c.images,
            c.types,
            c.namespaces,
            c.fields,
            c.methods,
            c.properties,
            c.code_registration_candidates,
            c.metadata_registration_candidates,
        );
        if let Some(out) = out_path {
            println!("  out: {out} (holds game names/RVAs: keep on your PC)");
        }
        if let Some(obs_out) = obs_path {
            println!("  out-observations: {obs_out} (holds game names: keep on your PC)");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_auto_bind(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::auto_bind::{
        auto_bind, AutoBindOptions, ReflectionSnapshot, WatchpointObservationBatch,
    };

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut compile_runtime = false;
    let mut json = false;
    let mut include_unverified_reflection = false;
    let mut emit_build_rvas = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        match flag {
            "--json" => {
                json = true;
                continue;
            }
            "--compile-runtime" => {
                compile_runtime = true;
                continue;
            }
            "--include-unverified-reflection" => {
                include_unverified_reflection = true;
                continue;
            }
            "--emit-build-rvas" => {
                emit_build_rvas = true;
                continue;
            }
            _ => {}
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for auto-bind: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--exe"
                | "--reflection"
                | "--observations"
                | "--out"
                | "--prologue-len"
                | "--min-label-evidence"
                | "--reconciliation"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for auto-bind: {flag}"
            ));
        }
    }

    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("auto-bind needs --exe <game.exe>")?;
    let out_dir = flags
        .get("--out")
        .copied()
        .ok_or("auto-bind needs --out <dir>")?;
    let prologue_len = parse_prologue_len(flags.get("--prologue-len").copied())?;

    let reflection = flags
        .get("--reflection")
        .copied()
        .map(|p| -> Result<ReflectionSnapshot, String> {
            let bytes = read_private_input_with_limit(Path::new(p), 64 * 1024 * 1024)?;
            ReflectionSnapshot::parse_json(&bytes)
        })
        .transpose()?;

    let watchpoint_observations = flags
        .get("--observations")
        .copied()
        .map(|p| -> Result<WatchpointObservationBatch, String> {
            let bytes = read_private_input_with_limit(Path::new(p), 64 * 1024 * 1024)?;
            WatchpointObservationBatch::parse_json(&bytes).map_err(|e| format!("{p}: {e}"))
        })
        .transpose()?;

    let min_label_evidence = match flags.get("--min-label-evidence").copied() {
        None => AutoBindOptions::default().min_label_evidence,
        Some(word) => sledgehammer_discover::naming::Evidence::from_word(word)
            .ok_or_else(|| format!("unknown evidence grade '{word}' for --min-label-evidence"))?,
    };

    // Accepts an object-graph report (its `reconciliation` member) or a bare
    // reconciliation report.
    let reflection_reconciliation = flags
        .get("--reconciliation")
        .copied()
        .map(|p| -> Result<_, String> {
            let bytes = read_private_input_with_limit(Path::new(p), 256 * 1024 * 1024)?;
            let mut value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|e| format!("{p}: invalid JSON: {e}"))?;
            if let Some(inner) = value.get_mut("reconciliation") {
                value = inner.take();
            }
            if value.is_null() {
                return Err(format!(
                    "{p}: the report holds no reflection reconciliation"
                ));
            }
            serde_json::from_value::<sledgehammer_discover::reflection::ReconciliationReport>(value)
                .map_err(|e| format!("{p}: invalid reconciliation report: {e}"))
        })
        .transpose()?;

    let exe_bytes = read(exe_path)?;
    let img = image(exe_path, &exe_bytes)?;
    let sha = file_sha256(&exe_bytes);

    let opts = AutoBindOptions {
        reflection,
        watchpoint_observations,
        prologue_len,
        compile_runtime,
        min_label_evidence,
        include_unverified_reflection,
        reflection_reconciliation,
        emit_build_rvas,
        ..AutoBindOptions::default()
    };

    let output = auto_bind(&img, &sha, &opts)?;

    let out_root = Path::new(out_dir);
    std::fs::create_dir_all(out_root).map_err(|e| format!("{out_dir}: {e}"))?;
    let anchors_path = out_root.join("anchors.json");
    let sdk_path = out_root.join("sdk.rs");
    let runtime_path = out_root.join("runtime.json");

    let anchors_str = anchors_path.to_string_lossy().into_owned();
    let sdk_str = sdk_path.to_string_lossy().into_owned();
    write_pretty_json_atomic(&anchors_str, &output.table)?;
    write_bytes_atomic(&sdk_str, output.sdk_rs.as_bytes())?;

    let runtime_out = if let Some(ref rt) = output.runtime_table {
        let rt_str = runtime_path.to_string_lossy().into_owned();
        write_pretty_json_atomic(&rt_str, rt)?;
        Some(rt_str)
    } else {
        None
    };

    if json {
        print(&serde_json::json!({
            "build": sha,
            "counts": output.counts,
            "out_dir": out_dir,
            "anchors_path": anchors_str,
            "sdk_path": sdk_str,
            "runtime_path": runtime_out,
            "left_out": output.left_out,
        }))?;
    } else {
        println!(
            "auto-bind {sha}: registry={}, rtti={}, watchpoint_fields={} ({} left out), reflection_fields={} ({} left out), icf_tagged={}, skipped={}",
            output.counts.registry_bound,
            output.counts.rtti_bound,
            output.counts.watchpoint_fields_bound,
            output.counts.watchpoint_fields_left_out,
            output.counts.reflection_fields_emitted,
            output.counts.reflection_fields_left_out,
            output.counts.icf_tagged,
            output.counts.skipped,
        );
        if compile_runtime {
            println!(
                "  runtime: {} resolved, {} quarantined -> {}",
                output.counts.runtime_resolved,
                output.counts.runtime_quarantined,
                runtime_out.as_deref().unwrap_or("")
            );
        }
        for item in &output.left_out {
            println!("  left out {} {}: {}", item.kind, item.id, item.reason);
        }
        println!("  out: {anchors_str}, {sdk_str} (hold game names: keep on your PC)");
    }

    Ok(ExitCode::SUCCESS)
}

fn relative_forward_path(base_file: &Path, target_file: &Path) -> String {
    let abs_base_dir = std::path::absolute(base_file)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let abs_target = std::path::absolute(target_file).ok();
    if let (Some(base_dir), Some(target)) = (abs_base_dir, abs_target) {
        let b_comps: Vec<_> = base_dir.components().collect();
        let t_comps: Vec<_> = target.components().collect();
        let common = b_comps
            .iter()
            .zip(&t_comps)
            .take_while(|(a, b)| a == b)
            .count();
        if common > 0 {
            let mut parts: Vec<String> = vec!["..".to_owned(); b_comps.len() - common];
            for c in &t_comps[common..] {
                parts.push(c.as_os_str().to_string_lossy().into_owned());
            }
            if !parts.is_empty() {
                return parts.join("/");
            }
        }
    }
    target_file.file_name().map_or_else(
        || target_file.to_string_lossy().replace('\\', "/"),
        |n| n.to_string_lossy().into_owned(),
    )
}

fn run_narration_align(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::narration_report::{
        build_narration_report_with_trace_sha256, render_narration_html,
    };
    use sledgehammer_scan::is_valid_sha256;
    use sledgehammer_trace::narration::{parse_transcript, NarrationCorrelateOptions};
    use sledgehammer_trace::Trace;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for narration-align: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--trace"
                | "--transcript"
                | "--audio-sync"
                | "--audio-wav"
                | "--offset-ms"
                | "--pre-ms"
                | "--post-ms"
                | "--query"
                | "--out-json"
                | "--out-html"
                | "--out-plan"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for narration-align: {flag}"
            ));
        }
    }

    let trace_path = flags
        .get("--trace")
        .copied()
        .ok_or("narration-align needs --trace <session.shtrace>")?;
    let transcript_path = flags
        .get("--transcript")
        .copied()
        .ok_or("narration-align needs --transcript <file.srt|.vtt|.json>")?;
    let query = flags.get("--query").copied();
    let out_json = flags.get("--out-json").copied();
    let out_html = flags.get("--out-html").copied();
    let out_plan = flags.get("--out-plan").copied();

    if out_plan.is_some() && query.is_none_or(|q| q.trim().is_empty()) {
        return Err("--out-plan requires a non-empty --query <phrase>".into());
    }

    let offset_ms: i64 = match flags.get("--offset-ms").copied() {
        Some(raw) => raw
            .parse()
            .map_err(|_| "--offset-ms needs a signed integer".to_owned())?,
        None => 0,
    };
    let mut opts = NarrationCorrelateOptions::default();
    if let Some(raw) = flags.get("--pre-ms").copied() {
        opts.pre_ms = raw
            .parse()
            .map_err(|_| "--pre-ms needs a non-negative integer".to_owned())?;
    }
    if let Some(raw) = flags.get("--post-ms").copied() {
        opts.post_ms = raw
            .parse()
            .map_err(|_| "--post-ms needs a non-negative integer".to_owned())?;
    }

    let trace_bytes = read_private_input_with_limit(Path::new(trace_path), 128 * 1024 * 1024)?;
    let trace_sha = file_sha256(&trace_bytes);
    let trace = Trace::read(&trace_bytes).map_err(|e| format!("{trace_path}: {e}"))?;

    let trace_start_ms: u64 = if let Some(sync_path) = flags.get("--audio-sync").copied() {
        let sync_bytes = read_private_input_with_limit(Path::new(sync_path), 16 * 1024 * 1024)?;
        let sync_val: serde_json::Value = serde_json::from_slice(&sync_bytes)
            .map_err(|e| format!("{sync_path}: invalid audio-sync JSON: {e}"))?;
        let schema = sync_val
            .get("schema")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("{sync_path}: missing string 'schema'"))?;
        if schema != "sledgehammer.audio-sync/1" {
            return Err(format!(
                "{sync_path}: unsupported audio-sync schema '{schema}'"
            ));
        }
        if let Some(sync_sha_val) = sync_val.get("exe_sha256") {
            let sync_sha = sync_sha_val
                .as_str()
                .filter(|s| is_valid_sha256(s))
                .ok_or_else(|| {
                    format!("{sync_path}: 'exe_sha256' must be a valid 64-hex SHA-256")
                })?;
            if is_valid_sha256(&trace.exe_sha256)
                && !sync_sha.eq_ignore_ascii_case(&trace.exe_sha256)
            {
                return Err(format!(
                    "audio-sync exe_sha256 '{sync_sha}' does not match trace exe_sha256 '{}'",
                    trace.exe_sha256
                ));
            }
        }
        sync_val
            .get("trace_start_ms")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("{sync_path}: missing integer 'trace_start_ms'"))?
    } else {
        0
    };

    let transcript_bytes =
        read_private_input_with_limit(Path::new(transcript_path), 16 * 1024 * 1024)?;
    let transcript_str = std::str::from_utf8(&transcript_bytes)
        .map_err(|_| format!("{transcript_path}: transcript must be valid UTF-8"))?;
    let transcript = parse_transcript(transcript_str, trace_start_ms, offset_ms)?;

    let report = build_narration_report_with_trace_sha256(
        &trace,
        Some(&trace_sha),
        &transcript,
        &opts,
        query,
    );

    if let Some(path) = out_json {
        write_pretty_json_atomic(path, &report)?;
    }
    if let Some(path) = out_html {
        let wav_rel = flags.get("--audio-wav").copied().map(|w| {
            let wav_p = Path::new(w);
            relative_forward_path(Path::new(path), wav_p)
        });
        let html = render_narration_html(&report, wav_rel.as_deref());
        write_bytes_atomic(path, html.as_bytes())?;
    }
    if let Some(path) = out_plan {
        let plan = report
            .differential_plan
            .as_ref()
            .ok_or("differential plan was not generated")?;
        write_pretty_json_atomic(path, plan)?;
    }

    if json || (out_json.is_none() && out_html.is_none() && out_plan.is_none()) {
        print(&report)?;
    } else {
        println!(
            "narration-align ({}): {} segments, audio_start_ms={}, top_leaf={}, top_stack={}",
            report.source_format,
            report.segments.len(),
            report.audio_start_trace_ms,
            report.top_leaf.len(),
            report.top_stack.len(),
        );
        if let Some(p) = out_json {
            println!("  out_json: {p}");
        }
        if let Some(p) = out_html {
            println!("  out_html: {p}");
        }
        if let Some(p) = out_plan {
            println!("  out_plan: {p}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

/// Offers names to the name book at `path`, which is made if it is missing. Returns how
/// many it took.
fn offer_to_book(
    path: &str,
    exe_sha256: &str,
    records: impl IntoIterator<Item = NameRecord>,
) -> Result<usize, String> {
    use sledgehammer_discover::naming::{Offer, NAME_BOOK_FORMAT};

    let (mut book, previous) = if Path::new(path).exists() {
        let bytes = read(path)?;
        let book = NameBook::open(&bytes, exe_sha256).map_err(|e| format!("{path}: {e}"))?;
        (book, Some(file_sha256(&bytes)))
    } else {
        let book = NameBook {
            format: NAME_BOOK_FORMAT,
            exe_sha256: exe_sha256.to_owned(),
            names: std::collections::BTreeMap::new(),
            descriptions: std::collections::BTreeMap::new(),
        };
        (book, None)
    };
    let mut taken = 0;
    for record in records {
        taken += usize::from(!matches!(book.offer(record), Offer::Kept));
    }
    book.save(Path::new(path), exe_sha256, previous.as_deref())?;
    Ok(taken)
}

fn run_subtract_library(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::library_match::{records, subtract, LibraryNames, SubtractOptions};
    use sledgehammer_discover::match_builds::match_builds;

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--exe"
                | "--lib-exe"
                | "--lib-names"
                | "--out"
                | "--book"
                | "--max-gap"
                | "--min-block"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for subtract-library: {flag}"
            ));
        }
    }
    let need = |f: &str| {
        flags
            .get(f)
            .copied()
            .ok_or_else(|| format!("subtract-library needs {f}"))
    };
    let (exe, lib_exe, lib_names, out) = (
        need("--exe")?,
        need("--lib-exe")?,
        need("--lib-names")?,
        need("--out")?,
    );
    let mut opts = SubtractOptions::default();
    if let Some(v) = flags.get("--max-gap") {
        let parsed = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => v.parse(),
        };
        opts.max_gap = parsed.map_err(|_| format!("--max-gap: not a number: {v}"))?;
    }
    if let Some(v) = flags.get("--min-block") {
        opts.min_block = v
            .parse()
            .map_err(|_| format!("--min-block: not a number: {v}"))?;
    }

    let names =
        LibraryNames::from_slice(&read(lib_names)?).map_err(|e| format!("{lib_names}: {e}"))?;
    let lib_bytes = read(lib_exe)?;
    let lib_sha = file_sha256(&lib_bytes);
    let game_bytes = read(exe)?;
    let game_sha = file_sha256(&game_bytes);
    let report = match_builds(
        &image(lib_exe, &lib_bytes)?,
        &lib_sha,
        &image(exe, &game_bytes)?,
        &game_sha,
    )?;
    let found = subtract(&names, &report, opts)?;
    write_pretty_json_atomic(out, &found)?;

    let mut offered = None;
    if let Some(book_path) = flags.get("--book") {
        let taken = offer_to_book(book_path, &game_sha, records(&found))?;
        offered = Some((book_path, taken));
    }

    if json {
        print(&found)?;
    } else {
        let c = found.counts;
        println!(
            "subtract-library {} {}: named {} of {} library functions ({} exact, {} call-graph only, {} folded, {} outside the block)",
            found.library,
            found.version,
            c.named,
            c.library_functions,
            c.matched_exact,
            c.matched_wave_only,
            c.folded,
            c.outside_block,
        );
        match found.block {
            Some(b) => println!(
                "  block: {:#x}..={:#x} ({} functions)",
                b.start, b.end, b.functions
            ),
            None => println!("  no single block: nothing named"),
        }
        println!("  out: {out}");
        if let Some((p, n)) = offered {
            println!("  book: {p} ({n} names taken)");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_api_anchors(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::api_anchors::{build_api_anchors, AnchorOptions};
    use sledgehammer_discover::callgraph::CallGraph;

    let mut exe_path: Option<&str> = None;
    let mut harvest_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut options = AnchorOptions::default();
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--exe" => {
                i += 1;
                exe_path = Some(
                    args.get(i)
                        .ok_or("api-anchors: --exe needs a path")?
                        .as_str(),
                );
            }
            "--harvest" => {
                i += 1;
                harvest_path = Some(
                    args.get(i)
                        .ok_or("api-anchors: --harvest needs a path")?
                        .as_str(),
                );
            }
            "--hops" => {
                i += 1;
                let raw = args.get(i).ok_or("api-anchors: --hops needs a number")?;
                options.max_hops = raw
                    .parse::<u8>()
                    .map_err(|_| format!("api-anchors: invalid --hops '{raw}'"))?;
            }
            "--max-callers" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("api-anchors: --max-callers needs a number")?;
                options.max_api_callers = raw
                    .parse::<usize>()
                    .map_err(|_| format!("api-anchors: invalid --max-callers '{raw}'"))?;
            }
            "--max-hop-fanin" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("api-anchors: --max-hop-fanin needs a number")?;
                options.max_hop_fanin = raw
                    .parse::<usize>()
                    .map_err(|_| format!("api-anchors: invalid --max-hop-fanin '{raw}'"))?;
            }
            "--max-nodes" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("api-anchors: --max-nodes needs a number")?;
                options.max_nodes = raw
                    .parse::<usize>()
                    .map_err(|_| format!("api-anchors: invalid --max-nodes '{raw}'"))?;
            }
            "--include-other" => options.include_other = true,
            "--out" => {
                i += 1;
                out_path = Some(
                    args.get(i)
                        .ok_or("api-anchors: --out needs a path")?
                        .as_str(),
                );
            }
            "--json" => json = true,
            other => return Err(format!("api-anchors: unknown option '{other}'")),
        }
        i += 1;
    }

    let (cat, graph) = match (exe_path, harvest_path) {
        (Some(exe), None) => {
            let bytes = read(exe)?;
            let img = image(exe, &bytes)?;
            (catalog::harvest(&img), CallGraph::build(&img))
        }
        (None, Some(path)) => {
            let bytes = read(path)?;
            let h: Harvest = serde_json::from_slice(&bytes).map_err(|e| format!("{path}: {e}"))?;
            let g = h.call_graph();
            (h.catalog, g)
        }
        (Some(_), Some(_)) => {
            return Err("api-anchors: choose either --exe or --harvest, not both".into());
        }
        (None, None) => {
            return Err(
                "api-anchors: requires --exe <game.exe> or --harvest <harvest.json>".into(),
            );
        }
    };

    let report = build_api_anchors(&cat, &graph, &options);
    if let Some(out) = out_path {
        write_pretty_json_atomic(out, &report)?;
    }

    if json {
        print(&report.counts)?;
    } else {
        let c = &report.counts;
        println!(
            "api-anchors (max_hops={}): {} referenced imports, {} boundary ({} API hubs, {} hop hubs suppressed), {} direct callers -> {}/{} anchored functions",
            report.max_hops,
            c.referenced_imports,
            c.boundary_imports,
            c.suppressed_hubs,
            c.suppressed_hop_hubs,
            c.direct_callers,
            c.anchored_functions,
            c.total_reached,
        );
        for (cat, count) in &c.by_category {
            println!("  {}: {}", cat.as_str(), count);
        }
        if let Some(out) = out_path {
            println!("  out: {out}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_anchor_queue(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::explorer::anchor_queue::{self, AnchorQueueOptions};

    let mut project_dir: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut options = AnchorQueueOptions::default();
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(
                    args.get(i)
                        .ok_or("anchor-queue: --project needs a directory path")?
                        .as_str(),
                );
            }
            "--include-middleware" => options.include_middleware = true,
            "--include-unanchored" => options.include_unanchored = true,
            "--max" => {
                i += 1;
                let raw = args.get(i).ok_or("anchor-queue: --max needs a number")?;
                options.max_items = raw
                    .parse::<usize>()
                    .map_err(|_| format!("anchor-queue: invalid --max '{raw}'"))?;
            }
            "--out" => {
                i += 1;
                out_path = Some(
                    args.get(i)
                        .ok_or("anchor-queue: --out needs a path")?
                        .as_str(),
                );
            }
            "--json" => json = true,
            other => return Err(format!("anchor-queue: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("anchor-queue: requires --project <dir>")?;
    let report = anchor_queue::query(Path::new(project_dir), options)?;
    if let Some(out) = out_path {
        write_pretty_json_atomic(out, &report)?;
    }

    if json {
        print(&report.counts)?;
    } else {
        let c = &report.counts;
        println!(
            "anchor-queue (include_middleware={}, include_unanchored={}): {} emitted ({} anchored candidates, {} middleware hidden, {} unanchored hidden, {} total functions)",
            report.include_middleware,
            report.include_unanchored,
            c.emitted,
            c.anchored_candidates,
            c.hidden_middleware,
            c.hidden_unanchored,
            c.total_functions,
        );
        for (signal, count) in &c.by_signal {
            println!(
                "  {}: {}",
                serde_json::to_value(signal)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| format!("{signal:?}")),
                count
            );
        }
        for (cat, count) in &c.by_api_category {
            println!("  api_boundary/{cat}: {count}");
        }
        if let Some(step) = &report.next_step {
            println!("  next_step: {step}");
        }
        if let Some(out) = out_path {
            println!("  out: {out}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn goals_help_text(subcmd: Option<&str>) -> &'static str {
    match subcmd {
        Some("init") => {
            "Usage: sledgehammer-discover goals init --project <dir> [--framework <id>] [--directions <file>] [--table <file>] [--pack jackpot|core_framework|rpg_starter]... [--out <file>] [--json]"
        }
        Some("add-pack") => {
            "Usage: sledgehammer-discover goals add-pack --project <dir> --pack jackpot|core_framework|rpg_starter [--pack ...] [--json]"
        }
        Some("add-custom") => {
            "Usage: sledgehammer-discover goals add-custom --project <dir> --title <text> [--goal <id>] [--description <text>] [--domain <cap.domain>] [--kind function|data|vtable|field_offset] [--depends-on <goal_id>]... [--json]"
        }
        Some("depend") => {
            "Usage: sledgehammer-discover goals depend --project <dir> --goal <id> (--depends-on <goal_id>... | --clear) [--json]\n\nSets or clears prerequisite goal IDs on a goal after validating the dependency DAG has no cycles."
        }
        Some("list") => {
            "Usage: sledgehammer-discover goals list --project <dir> [--ready-only] [--redact] [--json]"
        }
        Some("brief") => {
            "Usage: sledgehammer-discover goals brief --project <dir> --goal <id> [--exe <game.exe>] [--redact] [--json]"
        }
        Some("search") => {
            "Usage: sledgehammer-discover goals search --project <dir> [--query <term_or_rva>] [--signal <name>] [--api-category render|file_io|input|audio|network|window_lifecycle|other] [--include-middleware] [--limit N] [--redact] [--json]"
        }
        Some("inspect") => {
            "Usage: sledgehammer-discover goals inspect --project <dir> --rva <0x...> [--exe <game.exe>] [--redact] [--json]"
        }
        Some("struct-slice") => {
            "Usage: sledgehammer-discover goals struct-slice --project <dir> [--rva <0x...>] [--owner <class>] [--base-reg 0..15] [--insn-rva <0x...>] [--exe <game.exe>] [--limit N] [--redact] [--json]"
        }
        Some("decompile") => {
            "Usage: sledgehammer-discover goals decompile --project <dir> --exe <game.exe> --rva <0x...> [--goal <id>] [--mode targeted|auto] [--timeout <secs>] [--tools-dir <dir>] [--no-cache] [--redact] [--json]\n\nRuns cached, bounded Ghidra SSA P-Code extraction (`sledgehammer.structure/2`, `-noanalysis` by default, zero C output) and emits a clean-room `sledgehammer.decompile-receipt/1` receipt. When `--goal <id>` is provided, extraction succeeds and the RVA is that goal's candidate (or the function holding its field-offset candidate), attaches a static `ghidra_pcode` citation to that goal and logs a P-Code replication attempt naming the function."
        }
        Some("propose") => {
            "Usage: sledgehammer-discover goals propose --project <dir> --goal <id> --rva <0x...> [--kind function|data|vtable|field_offset] [--fn-rva <0x...>] [--field-owner <class> --field-type <i8|u8|i16|u16|i32|u32|i64|u64|f32|f64|bool|ptr>] [--exe <game.exe>] [--auto-sig] [--sig-string <exact_string>]... [--sig-file <path.json>]... [--sig <json>]... [--signatures <json_array>] [--contract <text>] [--icf-shared] [--hook <mech>] --counterevidence <rival_or_falsification_check> (--evidence <json_array> | --source-ref <ref> --summary <text> [--evidence-kind static_anchor|ghidra_pcode|ai_proposal|engine_pack_disk]) [--by <label>] [--json]\n\nThe cited evidence is recorded as the caller's claim: `person:cli` by default, `person:<label>` for a bare `--by <label>`, or `--by agent:<name>` for a coding agent. `tool:`, `auto:` and `model:` labels are refused.\n\nPowerShell tip: prefer `--exe <game.exe> --auto-sig` (or `--sig-string` / `--sig-file`) to avoid shell quote mangling."
        }
        Some("auto-sig") => {
            "Usage: sledgehammer-discover goals auto-sig --project <dir> --exe <game.exe> (--goal <id> | --all-leads) [--json]\n\nDeterministically synthesizes or repairs verified fallback signatures (repaired StringRef offsets, unique function patterns, RTTI vtable slots, RIP-relative data/vtable patterns, and unambiguous FieldInsn locators) and runs verification immediately."
        }
        Some("verify") => {
            "Usage: sledgehammer-discover goals verify --project <dir> --exe <game.exe> [--goal <id>] [--json]"
        }
        Some("judge") => {
            "Usage: sledgehammer-discover goals judge --project <dir> [--goal <id>] [--json]\n\nRuns the deterministic 4-stage readiness judge (needs_more_research | needs_self_replication | high_confidence_ready | needs_human_judgement) and lists concrete self-replication steps. Only attested roads (checked by tool code) count toward high_confidence_ready; asserted roads (an agent's or a person's claim) are listed apart as context."
        }
        Some("replication-log") => {
            "Usage: sledgehammer-discover goals replication-log --project <dir> --goal <id> --strategy <ghidra_pcode|struct_slice|orthogonal_signature|rival_elimination|live_watchpoint|live_action_trace|live_registry_pack|live_mutation|custom_probe> --hypothesis <text> --command <text> --outcome <confirmed|inconclusive|failed|blocked_by_hazard|needs_live_session> --summary <text> [--evidence-ref <ref>]... [--testing-suggestion <text>] [--by <label>] [--json]\n\nRecords an autonomous self-replication attempt in `<project>/approvals/replications.jsonl` and returns the updated judgement tier. The attempt is recorded as the caller's claim (`person:cli` by default, `person:<label>` for a bare `--by <label>`, `--by agent:<name>` for a coding agent): the judge lists it as an asserted road and never counts it toward high_confidence_ready. `tool:`, `auto:` and `model:` labels are refused; only tool code that ran a check writes a tool-attested attempt."
        }
        Some("approval-request") => {
            "Usage: sledgehammer-discover goals approval-request --project <dir> --goal <id> [--kind approve_goal|confirm_live|reopen_hold] --summary <text> [--counterevidence <text>] [--rival <0xRVA:label:summary>]... [--testing-suggestion <text>]... [--json]\n\nRuns the deterministic 4-stage judge before queueing into `<project>/approvals/requests.jsonl`. Bounces `needs_more_research` and `needs_self_replication` (exit 2) so only `high_confidence_ready` (batch) or post-replication `needs_human_judgement` items reach Desktop."
        }
        Some("approvals") => {
            "Usage: sledgehammer-discover goals approvals --project <dir> [--pending-only] [--request-id <id>] [--wait [--timeout-secs N]] [--json]\n\nInspects the live HITL approval queue (`<project>/approvals/requests.jsonl` <-> `decisions.jsonl`), or blocks with `--wait` until Desktop or `goals approval-decide` writes the decision."
        }
        Some("approval-decide") => {
            "Usage: sledgehammer-discover goals approval-decide --project <dir> (--request-id <id> --decision approve|hold|reject|needs_live_check | --all-clear) --reason <text> [--exe <game.exe>] [--acknowledge-hold] [--json]\n\nMaintainer command to decide one approval request (or batch-approve all Clear & Ready requests). Approving always re-verifies every signature against `--exe` before writing `goals.json` and `decisions.jsonl`."
        }
        Some("watch") => {
            "Usage: sledgehammer-discover goals watch <marked|status|scan|candidates|write|arm|hits|stop|promote> --project <dir> [--exe <game.exe>] [--pipe <name>] [--pack <pack.json>]... [--title <id>] [--install <dir>] [--redact] [--json]\n\nGuided live memscan, DR0-DR3 hardware watchpoints, disk-verified FieldInsn promotion (with automatic sibling struct_slice fan-out and ObservedLive update), strictly gated by engine-pack hazards. Run `goals watch --help` for full action flags."
        }
        Some("trace") => {
            "Usage: sledgehammer-discover goals trace <readiness|rank|freeze|attest|confirm> --project <dir> --recordings <dir> [--goal <id>] [--plan <json> | --proposal <json>] [--out <frozen.json>] [--limit N] [--attach-lead --counterevidence <text>] [--exe <game.exe> [--auto-sig]] [--redact] [--json]\n\nAfter freeze, the owner checks that held-out recordings are new and every label matches the session, then runs attest --confirm-fresh-labels with the completed plan. Without that exact local review, confirm only compares results."
        }
        Some("plan") => {
            "Usage: sledgehammer-discover goals plan --project <dir> --goal <id> [--exe <game.exe>] [--pack <engine_pack.json>]... [--title <id>] [--install <dir>] [--json]"
        }
        Some("export-preview") => {
            "Usage: sledgehammer-discover goals export-preview --project <dir> [--json]"
        }
        Some("export") => {
            "Usage: sledgehammer-discover goals export --project <dir> --out <dir> [--exe <game.exe>] [--library <name>] [--release <n>] [--parent <prev_dist_package_dir>] [--sdk-rs] [--sdk-h] [--sign-key <ed25519_seed_file>] [--json]\n\nWrites stripped distributable package files to `<out>/dist/package/` (manifest.json, table.shrt, optional manifest.sig) and private developer artifacts to `<out>/dev/` (anchors.json, summary.md, optional sdk.rs / sdk.h)."
        }
        Some("sync-preview") => {
            "Usage: sledgehammer-discover goals sync-preview --project <dir> --exe <game.exe> --framework <repo-dir> [--checker <bin>] [--profile <id>] [--release <n>] [--parent <prev_dist_package_dir>] [--json]\n\nStage 1 (read-only on the linked framework checkout): stages a verified portable package privately under `<project>/sync-stage/`, invokes the framework checker (`package-sync-v1`), independently verifies baseline/candidate/manifest digests, and saves `<staged_dir>/preview.json`."
        }
        Some("sync-apply") => {
            "Usage: sledgehammer-discover goals sync-apply --project <dir> --preview <preview.json> [--json]\n\nStage 2 (branch-only local commit; never touches main, never runs git push): re-verifies clean git tree, unchanged goals/baseline/candidate digests, creates `<branch_prefix>/r<release>-<manifest8>`, writes ONLY `table_path`, and commits locally."
        }
        Some("agent-prompt") => {
            "Usage: sledgehammer-discover goals agent-prompt --project <dir> [--exe <game.exe>] [--redact] [--bin <cli_path>] [--json]"
        }
        Some("approve") => {
            "Usage: sledgehammer-discover goals approve --project <dir> --exe <game.exe> --goal <id> --reason <text> [--acknowledge-hold] [--json]"
        }
        Some("carry") => {
            "Usage: sledgehammer-discover goals carry --project <dir> --exe <game.exe> [--from <old_project>] [--old-exe <old_game.exe>] [--dry-run] [--json]\n\nMaintainer command after a game update. Approves each goal of the previous build again on this build when two independent kinds of evidence agree on its new place, and leaves the rest on hold with a reason. `--from` names the previous build's project; leave it out when the same project was indexed again. `--old-exe` helps when the old executable still exists. Agreement shows where a function went, not that it still behaves the same. The private report is `<project>/goal-carry.json`."
        }
        Some("hold") => {
            "Usage: sledgehammer-discover goals hold --project <dir> --goal <id> --reason <text> [--json]\n\nOn a goal the Autopilot's model approved, or asked to approve, the hold also records the owner's `held` decision on that approval."
        }
        _ => {
            "Usage: sledgehammer-discover goals <subcommand> --project <dir> [...]\n\nSubcommands:\n  init            Initialize or update goals.json from packs / directions / framework table\n  add-pack        Enable a built-in starter pack (jackpot, core_framework, rpg_starter)\n  add-custom      Add a custom plain-English goal (supports --depends-on)\n  depend          Set or clear prerequisite dependencies (depends_on) on a goal\n  list            List goals and their lifecycle state (supports --ready-only)\n  brief           Show one goal's evidence packet, prerequisites, and suggested anchors\n  search          Search balanced anchors, RTTI classes, strings, registries, reflection\n  inspect         Inspect one function's callers, callees, globals, strings, and flow\n  struct-slice    Slice struct field accesses for a function or RTTI class\n  decompile       Run cached targeted Ghidra P-Code extraction (zero C output) and emit receipt\n  propose         Attach a Lead candidate + cited evidence + --counterevidence\n  auto-sig        Synthesize/repair and verify signatures for one goal or --all-leads\n  verify          Deterministically verify candidate locators against --exe\n  judge           Evaluate open goals with the 4-stage self-replication judge\n  replication-log Log an autonomous self-replication attempt to approvals/replications.jsonl\n  approval-request Queue a judged approval request (bounces until corroborated or self-replicated)\n  approvals       Inspect pending/decided HITL approval queue (supports --wait)\n  approval-decide Maintainer decision for one request or --all-clear batch\n  watch           Guided live memscan, hardware watchpoints, FieldInsn promotion & struct slicing\n  trace           Guided differential action-trace readiness, training rank, freeze & held-out confirm\n  plan            Generate a playbook-matched live verification recipe\n  export-preview  Preview Approved bindings vs. Held tombstones\n  export          Export verified portable bundle (dist/package/ + dev/)\n  sync-preview    Stage 1 read-only framework sync preview (`package-sync-v1`)\n  sync-apply      Stage 2 branch-only local commit of a verified sync preview\n  agent-prompt    Print a zero-config CLI prompt for coding agents\n  approve         Maintainer approval of a verified goal\n  carry           Bring approvals over to a new build where two kinds of evidence agree\n  hold            Put a goal on Hold with a reason\n\nRun `sledgehammer-discover goals <subcommand> --help` for subcommand flags."
        }
    }
}

fn run_goals(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::goals::{open_or_init_project, save_to_project, StarterPackId};
    use sledgehammer_discover::naming::file_sha256;
    use sledgehammer_discover::offline::read_private_input;
    use sledgehammer_discover::run_directions::Directions;
    use sledgehammer_scan::{PeImage, TargetKind};

    let Some((subcmd, rest)) = args.split_first() else {
        return Err(
            "goals: expected subcommand (init, add-pack, add-custom, depend, list, brief, search, inspect, struct-slice, decompile, propose, auto-sig, verify, plan, export-preview, export, sync-preview, sync-apply, agent-prompt, approve, carry, hold; run `goals --help`)"
                .into(),
        );
    };
    if matches!(subcmd.as_str(), "-h" | "--help" | "help") {
        println!("{}", goals_help_text(rest.first().map(String::as_str)));
        return Ok(ExitCode::SUCCESS);
    }
    // `goals watch` has a text of its own for its actions.
    if subcmd != "watch" && rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{}", goals_help_text(Some(subcmd.as_str())));
        return Ok(ExitCode::SUCCESS);
    }
    // Parsing, opening the workspace and running a read can all fail with private
    // project paths or user-supplied values. Only expose fixed diagnostics.
    if matches!(
        subcmd.as_str(),
        "list" | "brief" | "search" | "inspect" | "struct-slice" | "decompile"
    ) && rest.iter().any(|a| a == "--redact")
    {
        return run_goals_ops(subcmd, rest).map_err(|error| match error.as_str() {
            "goals: requires --project <dir>"
            | "goals brief: requires --goal <id>"
            | "goals decompile: requires --rva <0x...>"
            | "goals inspect: requires --rva <0x...>"
            | "owner-name lookup is disabled in --redact mode; pass function_rva instead" => error,
            _ if error.starts_with("unknown goal '") => "Unknown goal. Use an ID from goals list --redact.".into(),
            _ => format!("Redacted goals {subcmd} failed. Check the project and arguments with goals {subcmd} --help."),
        });
    }
    if subcmd == "carry" {
        return carry_cli::run_goals_carry(rest);
    }
    if subcmd == "export" {
        return run_goals_export(rest);
    }
    if subcmd == "sync-preview" {
        return run_goals_sync_preview(rest);
    }
    if subcmd == "sync-apply" {
        return run_goals_sync_apply(rest);
    }
    if subcmd == "judge" {
        return approvals_cli::run_goals_judge(rest);
    }
    if subcmd == "replication-log" {
        return approvals_cli::run_goals_replication_log(rest);
    }
    if subcmd == "approval-request" {
        return approvals_cli::run_goals_approval_request(rest);
    }
    if subcmd == "approvals" {
        return approvals_cli::run_goals_approvals(rest);
    }
    if subcmd == "approval-decide" {
        return approvals_cli::run_goals_approval_decide(rest);
    }
    if subcmd == "watch" {
        return watch_cli::run_goals_watch(rest);
    }
    if subcmd == "trace" {
        return trace_cli::run_goals_trace(rest);
    }
    if matches!(
        subcmd.as_str(),
        "brief"
            | "search"
            | "inspect"
            | "struct-slice"
            | "decompile"
            | "propose"
            | "auto-sig"
            | "plan"
            | "export-preview"
            | "agent-prompt"
    ) {
        return run_goals_ops(subcmd, rest);
    }

    let mut project_dir: Option<&str> = None;
    let mut exe_path: Option<&str> = None;
    let mut directions_path: Option<&str> = None;
    let mut table_path: Option<&str> = None;
    let mut framework_id: Option<&str> = None;
    let mut packs: Vec<StarterPackId> = Vec::new();
    let mut goal_id: Option<&str> = None;
    let mut title: Option<&str> = None;
    let mut description: Option<&str> = None;
    let mut domain: Option<&str> = None;
    let mut kind_hint: Option<TargetKind> = None;
    let mut depends_on: Vec<String> = Vec::new();
    let mut clear_deps = false;
    let mut ready_only = false;
    let mut reason: Option<&str> = None;
    let mut acknowledge_hold = false;
    let mut out_path: Option<&str> = None;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(
                    rest.get(i)
                        .ok_or("goals: --project needs a directory path")?
                        .as_str(),
                );
            }
            "--exe" => {
                i += 1;
                exe_path = Some(rest.get(i).ok_or("goals: --exe needs a path")?.as_str());
            }
            "--directions" => {
                i += 1;
                directions_path = Some(
                    rest.get(i)
                        .ok_or("goals: --directions needs a file path")?
                        .as_str(),
                );
            }
            "--table" => {
                i += 1;
                table_path = Some(
                    rest.get(i)
                        .ok_or("goals: --table needs a file path")?
                        .as_str(),
                );
            }
            "--framework" => {
                i += 1;
                framework_id = Some(
                    rest.get(i)
                        .ok_or("goals: --framework needs an ID")?
                        .as_str(),
                );
            }
            "--pack" => {
                i += 1;
                let raw = rest.get(i).ok_or("goals: --pack needs a pack ID")?;
                let pack = StarterPackId::parse_id(raw).ok_or_else(|| {
                    format!(
                        "goals: unknown starter pack '{raw}' (expected jackpot, core_framework, or rpg_starter)"
                    )
                })?;
                packs.push(pack);
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(rest.get(i).ok_or("goals: --goal needs an ID")?.as_str());
            }
            "--title" => {
                i += 1;
                title = Some(rest.get(i).ok_or("goals: --title needs text")?.as_str());
            }
            "--description" => {
                i += 1;
                description = Some(
                    rest.get(i)
                        .ok_or("goals: --description needs text")?
                        .as_str(),
                );
            }
            "--domain" => {
                i += 1;
                domain = Some(
                    rest.get(i)
                        .ok_or("goals: --domain needs a domain")?
                        .as_str(),
                );
            }
            "--kind" => {
                i += 1;
                let raw = rest.get(i).ok_or("goals: --kind needs a target kind")?;
                kind_hint = Some(match raw.to_ascii_lowercase().as_str() {
                    "function" | "fn" => TargetKind::Function,
                    "data" | "global" => TargetKind::Data,
                    "vtable" => TargetKind::Vtable,
                    "field_offset" | "field" => TargetKind::FieldOffset,
                    _ => {
                        return Err(format!(
                            "goals: unknown --kind '{raw}' (expected function, data, vtable, or field_offset)"
                        ))
                    }
                });
            }
            "--depends-on" => {
                i += 1;
                let dep = rest
                    .get(i)
                    .ok_or("goals: --depends-on needs a prerequisite goal ID")?;
                depends_on.push(dep.clone());
            }
            "--clear" => clear_deps = true,
            "--ready-only" => ready_only = true,
            "--reason" => {
                i += 1;
                reason = Some(rest.get(i).ok_or("goals: --reason needs text")?.as_str());
            }
            "--acknowledge-hold" => acknowledge_hold = true,
            "--out" => {
                i += 1;
                out_path = Some(rest.get(i).ok_or("goals: --out needs a path")?.as_str());
            }
            "--json" => json = true,
            other => return Err(format!("goals {subcmd}: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = Path::new(project_dir.ok_or("goals: requires --project <dir>")?);
    let (mut catalog, _reconciled) = open_or_init_project(project_dir)?;

    match subcmd.as_str() {
        "init" => {
            if let Some(fw) = framework_id {
                catalog.framework_id = Some(fw.to_owned());
            }
            if let Some(path) = directions_path {
                let bytes = read_private_input(Path::new(path))?;
                let dirs = Directions::parse(&bytes)?;
                catalog.import_run_directions(&dirs);
            }
            if let Some(path) = table_path {
                let bytes = read_private_input(Path::new(path))?;
                catalog.import_framework_table_bytes(&bytes)?;
            }
            for pack in packs {
                catalog.add_starter_pack(pack);
            }
            save_to_project(project_dir, &catalog)?;
        }
        "add-pack" => {
            if packs.is_empty() {
                return Err("goals add-pack: requires at least one --pack <id>".into());
            }
            for pack in packs {
                catalog.add_starter_pack(pack);
            }
            save_to_project(project_dir, &catalog)?;
        }
        "add-custom" => {
            let title = title.ok_or("goals add-custom: requires --title <text>")?;
            catalog.add_custom_goal_with_dependencies(
                goal_id,
                title,
                description.unwrap_or(""),
                domain,
                kind_hint,
                depends_on,
            )?;
            save_to_project(project_dir, &catalog)?;
        }
        "depend" => {
            let id = goal_id.ok_or("goals depend: requires --goal <id>")?;
            if clear_deps && !depends_on.is_empty() {
                return Err("goals depend: pass either --depends-on <id> or --clear, not both".into());
            }
            if !clear_deps && depends_on.is_empty() {
                return Err("goals depend: requires --depends-on <id> (repeatable) or --clear".into());
            }
            catalog.set_dependencies(id, if clear_deps { Vec::new() } else { depends_on })?;
            save_to_project(project_dir, &catalog)?;
        }
        "list" => {}
        "verify" => {
            let exe = exe_path.ok_or("goals verify: requires --exe <game.exe>")?;
            let bytes = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
            let build = file_sha256(&bytes);
            let img = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
            if let Some(id) = goal_id {
                let res = catalog.verify_goal(id, &img, &build)?;
                save_to_project(project_dir, &catalog)?;
                if !res.ok {
                    return Err(format!(
                        "goals verify: '{}' failed ({})",
                        res.goal_id,
                        res.errors.join("; ")
                    ));
                }
            } else {
                catalog.verify_all(&img, &build)?;
                save_to_project(project_dir, &catalog)?;
            }
        }
        "approve" => {
            let exe = exe_path.ok_or("goals approve: requires --exe <game.exe>")?;
            let id = goal_id.ok_or("goals approve: requires --goal <id>")?;
            let why = reason.ok_or("goals approve: requires --reason <text>")?;
            let bytes = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
            let build = file_sha256(&bytes);
            let img = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
            catalog.approve_goal(id, why, acknowledge_hold, &img, &build)?;
            save_to_project(project_dir, &catalog)?;
        }
        "hold" => {
            let id = goal_id.ok_or("goals hold: requires --goal <id>")?;
            let why = reason.ok_or("goals hold: requires --reason <text>")?;
            // A hold of a goal the model approved, or asked to approve, is also the owner's
            // decision on that approval, dated in the queue.
            if let Some(decision) = sledgehammer_discover::model_approval::hold_goal_as_owner(
                project_dir,
                &mut catalog,
                id,
                why,
                "cli",
            )? {
                eprintln!(
                    "goals hold: took back the model's approval of '{id}' (request {})",
                    decision.request_id
                );
            }
        }
        other => {
            return Err(format!(
                "goals: unknown subcommand '{other}' (expected init, add-pack, add-custom, depend, list, brief, search, inspect, struct-slice, propose, auto-sig, verify, plan, export-preview, export, agent-prompt, approve, or hold)"
            ))
        }
    }

    if let Some(out) = out_path {
        write_pretty_json_atomic(out, &catalog)?;
    }

    let counts = catalog.counts();
    if json {
        print(&counts)?;
    } else {
        println!(
            "goals: {} total (approved={}, held={}, blocked={}, conflicts={}, stale={})",
            counts.total,
            counts.exportable_approved,
            counts.exportable_held,
            counts.blocked,
            counts.with_conflicts,
            counts.stale,
        );
        let topo_order = catalog
            .topological_order()
            .unwrap_or_else(|_| catalog.goals.iter().map(|g| g.id.clone()).collect());
        let mut ordered: Vec<_> = topo_order
            .iter()
            .filter_map(|id| catalog.get(id))
            .map(|g| (g, catalog.assess(g)))
            .filter(|(_, assess)| !ready_only || assess.blocked_by.is_empty())
            .collect();
        ordered.sort_by_key(|(_, assess)| !assess.blocked_by.is_empty());
        for (goal, assess) in ordered {
            let blocked_tag = if assess.blocked_by.is_empty() {
                String::new()
            } else {
                format!(" [blocked: {}]", assess.blocked_by.join(", "))
            };
            println!(
                "  [{:<13}] {:<28} ({}, {}){} — {}",
                goal.status.as_str(),
                goal.id,
                goal.playbook.as_str(),
                goal.source.kind_name(),
                blocked_tag,
                assess.next_check,
            );
        }
        if let Some(out) = out_path {
            println!("  out: {out}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_goals_export(rest: &[String]) -> Result<ExitCode, String> {
    use std::path::PathBuf;

    use sledgehammer_discover::export_bundle::{export_goal_bundle, ExportOptions};

    let mut project_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut library: Option<String> = None;
    let mut release: u32 = 1;
    let mut parent_package_dir: Option<PathBuf> = None;
    let mut include_sdk_rs = false;
    let mut include_sdk_h = false;
    let mut sign_key_path: Option<PathBuf> = None;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals export: --project needs a directory path")?,
                ));
            }
            "--out" => {
                i += 1;
                out_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals export: --out needs a directory path")?,
                ));
            }
            "--exe" => {
                i += 1;
                exe_path = Some(PathBuf::from(
                    rest.get(i).ok_or("goals export: --exe needs a file path")?,
                ));
            }
            "--library" => {
                i += 1;
                library = Some(
                    rest.get(i)
                        .ok_or("goals export: --library needs a namespace")?
                        .clone(),
                );
            }
            "--release" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals export: --release needs a positive integer")?;
                release = raw
                    .parse::<u32>()
                    .map_err(|_| format!("goals export: invalid --release '{raw}'"))?;
            }
            "--parent" => {
                i += 1;
                parent_package_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals export: --parent needs a previous dist/package directory")?,
                ));
            }
            "--sdk-rs" => include_sdk_rs = true,
            "--sdk-h" => include_sdk_h = true,
            "--sign-key" => {
                i += 1;
                sign_key_path = Some(PathBuf::from(rest.get(i).ok_or(
                    "goals export: --sign-key needs a 32-byte or 64-hex Ed25519 seed file",
                )?));
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals export: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals export: requires --project <dir>")?;
    let out_dir = out_dir.ok_or("goals export: requires --out <dir>")?;

    let report = export_goal_bundle(&ExportOptions {
        project_dir,
        out_dir,
        exe_path,
        library,
        release,
        parent_package_dir,
        include_sdk_rs,
        include_sdk_h,
        sign_key_path,
    })?;

    if json_flag {
        print(&report)?;
    } else {
        println!(
            "Exported portable bundle '{}' (release {}, build {})",
            report.library,
            report.release,
            &report.build[..12],
        );
        println!(
            "  bindings: {} approved, {} held ({} in-progress excluded)",
            report.approved_count, report.held_count, report.excluded_in_progress
        );
        println!("  manifest SHA-256: {}", report.manifest_sha256);
        if let Some(ref pk) = report.publisher_public_key_hex {
            println!("  signed (Ed25519 public key): {pk}");
        }
        println!("  Distributable (safe to ship):");
        for f in &report.dist_files {
            println!("    {}/{f}", report.out_dir);
        }
        println!("  Private developer artifacts (keep private):");
        for f in &report.dev_files {
            println!("    {}/{f}", report.out_dir);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_goals_sync_preview(rest: &[String]) -> Result<ExitCode, String> {
    use std::path::PathBuf;

    use serde_json::json;
    use sledgehammer_discover::sync::{
        load_framework_sync_profile, preview_sync_with_checker, resolve_cli_checker,
        save_preview_receipt, SyncPreviewRequest, SYNC_PROTOCOL, SYNC_RECEIPT_SCHEMA,
    };

    let mut project_dir: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut framework_dir: Option<PathBuf> = None;
    let mut checker_path: Option<PathBuf> = None;
    let mut profile_id: Option<String> = None;
    let mut release: u32 = 1;
    let mut parent_package_dir: Option<PathBuf> = None;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals sync-preview: --project needs a directory path")?,
                ));
            }
            "--exe" => {
                i += 1;
                exe_path = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals sync-preview: --exe needs a file path")?,
                ));
            }
            "--framework" => {
                i += 1;
                framework_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals sync-preview: --framework needs a git checkout directory")?,
                ));
            }
            "--checker" => {
                i += 1;
                checker_path = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals sync-preview: --checker needs an executable path")?,
                ));
            }
            "--profile" => {
                i += 1;
                profile_id = Some(
                    rest.get(i)
                        .ok_or("goals sync-preview: --profile needs a profile ID")?
                        .clone(),
                );
            }
            "--release" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals sync-preview: --release needs a positive integer")?;
                release = raw
                    .parse::<u32>()
                    .map_err(|_| format!("goals sync-preview: invalid --release '{raw}'"))?;
            }
            "--parent" => {
                i += 1;
                parent_package_dir = Some(PathBuf::from(rest.get(i).ok_or(
                    "goals sync-preview: --parent needs a previous dist/package directory",
                )?));
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals sync-preview: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_root = project_dir.ok_or("goals sync-preview: requires --project <dir>")?;
    let exe_path = exe_path.ok_or("goals sync-preview: requires --exe <game.exe>")?;
    let checkout_root =
        framework_dir.ok_or("goals sync-preview: requires --framework <repo-dir>")?;

    let profile = load_framework_sync_profile(&checkout_root, profile_id.as_deref())?;
    let checker = resolve_cli_checker(&profile.framework_id, checker_path.as_deref())?;
    let checker_cwd = checker
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let req = SyncPreviewRequest {
        project_root,
        exe_path,
        checkout_root,
        profile,
        release,
        parent_package_dir,
    };
    let preview = preview_sync_with_checker(&req, &checker, &checker_cwd, || Ok(()))?;
    let preview_path = save_preview_receipt(&preview)?;

    if json_flag {
        print(&json!({
            "schema": SYNC_RECEIPT_SCHEMA,
            "protocol": SYNC_PROTOCOL,
            "preview_path": preview_path,
            "preview": preview,
        }))?;
    } else {
        println!(
            "Sync preview ready for {} ({}, release {})",
            preview.framework_name, preview.library, preview.release
        );
        println!("  branch: {}", preview.branch_name);
        println!("  table: {}", preview.table_path);
        println!(
            "  diff: +{} added, ~{} moved, {} restored, {} held, {} unchanged",
            preview.diff.added.len(),
            preview.diff.moved.len(),
            preview.diff.restored.len(),
            preview.diff.held.len(),
            preview.diff.unchanged.len(),
        );
        println!("  manifest SHA-256: {}", preview.manifest_sha256);
        println!("  candidate SHA-256: {}", preview.candidate_sha256);
        for w in &preview.warnings {
            println!("  warning: {w}");
        }
        println!("  preview receipt: {}", preview_path.display());
        println!(
            "  next: sledgehammer-discover goals sync-apply --project \"{}\" --preview \"{}\"",
            req.project_root.display(),
            preview_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_goals_sync_apply(rest: &[String]) -> Result<ExitCode, String> {
    use std::path::PathBuf;

    use sledgehammer_discover::sync::{apply_sync, load_preview_receipt};

    let mut project_dir: Option<PathBuf> = None;
    let mut preview_path: Option<PathBuf> = None;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals sync-apply: --project needs a directory path")?,
                ));
            }
            "--preview" => {
                i += 1;
                preview_path = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals sync-apply: --preview needs a preview.json receipt path")?,
                ));
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals sync-apply: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_root = project_dir.ok_or("goals sync-apply: requires --project <dir>")?;
    let preview_path = preview_path.ok_or("goals sync-apply: requires --preview <preview.json>")?;
    let preview = load_preview_receipt(&project_root, &preview_path)?;
    let applied = apply_sync(&project_root, &preview)?;

    if json_flag {
        print(&applied)?;
    } else {
        println!(
            "Committed verified table to new local branch '{}' (not pushed)",
            applied.branch
        );
        println!("  commit: {}", applied.commit_sha);
        println!("  table: {}", applied.table_path);
        println!("  candidate SHA-256: {}", applied.candidate_sha256);
        println!("  checkout: {}", applied.checkout_root.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_goals_ops(subcmd: &str, rest: &[String]) -> Result<ExitCode, String> {
    use std::path::PathBuf;

    use serde_json::{json, Value};
    use sledgehammer_discover::attest::{parse_untrusted, Attestation, CLI_DEFAULT_PERSON};
    use sledgehammer_discover::goals_ops::{
        render_agent_prompt, GoalWorkspace, GoalWorkspaceConfig,
    };

    let mut project_dir: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    // A missing option value must never consume the caller's privacy flag.
    let mut redact = rest.iter().any(|arg| arg == "--redact");
    let mut ready_only = false;
    let mut packs: Vec<PathBuf> = Vec::new();
    let mut title: Option<String> = None;
    let mut install: Option<PathBuf> = None;
    let mut goal_id: Option<String> = None;
    let mut all_leads = false;
    let mut query: Option<String> = None;
    let mut signal: Option<String> = None;
    let mut api_category: Option<String> = None;
    let mut include_middleware = false;
    let mut limit: Option<u64> = None;
    let mut rva: Option<String> = None;
    let mut fn_rva: Option<String> = None;
    let mut insn_rva: Option<String> = None;
    let mut owner: Option<String> = None;
    let mut base_reg: Option<u64> = None;
    let mut kind: Option<String> = None;
    let mut signatures: Vec<Value> = Vec::new();
    let mut auto_sig = false;
    let mut repair_string_refs = false;
    let mut contract: Option<String> = None;
    let mut field_owner: Option<String> = None;
    let mut field_type: Option<String> = None;
    let mut icf_shared = false;
    let mut hook_mechanism: Option<String> = None;
    let mut evidence_json: Option<Value> = None;
    let mut evidence_kind: Option<String> = None;
    let mut source_ref: Option<String> = None;
    let mut summary: Option<String> = None;
    let mut counterevidence: Option<String> = None;
    let mut analysis_mode: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut tools_dir: Option<PathBuf> = None;
    let mut no_cache = false;
    let mut cli_bin: Option<String> = None;
    // Who `goals propose` records the cited evidence as: `person:cli` unless `--by` says.
    let mut caller: Option<Attestation> = None;
    let mut json_flag = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals: --project needs a directory path")?,
                ));
            }
            "--exe" => {
                i += 1;
                exe_path = Some(PathBuf::from(
                    rest.get(i).ok_or("goals: --exe needs a file path")?,
                ));
            }
            "--by" => {
                i += 1;
                let raw = rest.get(i).ok_or(
                    "goals: --by needs a label (a bare label for a person, or agent:<name>)",
                )?;
                caller = Some(
                    parse_untrusted(raw)
                        .map_err(|e| format!("goals {subcmd}: --by refused: {e}"))?,
                );
            }
            "--redact" => redact = true,
            "--ready-only" if subcmd == "list" => ready_only = true,
            "--pack" => {
                i += 1;
                packs.push(PathBuf::from(
                    rest.get(i).ok_or("goals: --pack needs a file path")?,
                ));
            }
            "--title" => {
                i += 1;
                title = Some(rest.get(i).ok_or("goals: --title needs text")?.clone());
            }
            "--install" => {
                i += 1;
                install = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals: --install needs a directory path")?,
                ));
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(rest.get(i).ok_or("goals: --goal needs an ID")?.clone());
            }
            "--all-leads" => all_leads = true,
            "--query" => {
                i += 1;
                query = Some(rest.get(i).ok_or("goals: --query needs text")?.clone());
            }
            "--signal" => {
                i += 1;
                signal = Some(
                    rest.get(i)
                        .ok_or("goals: --signal needs a signal name")?
                        .clone(),
                );
            }
            "--api-category" => {
                i += 1;
                api_category = Some(
                    rest.get(i)
                        .ok_or("goals: --api-category needs a category")?
                        .clone(),
                );
            }
            "--include-middleware" => include_middleware = true,
            "--limit" => {
                i += 1;
                let raw = rest.get(i).ok_or("goals: --limit needs an integer")?;
                limit = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --limit '{raw}'"))?,
                );
            }
            "--rva" | "--function-rva" => {
                i += 1;
                rva = Some(
                    rest.get(i)
                        .ok_or("goals: --rva needs a hex/dec RVA")?
                        .clone(),
                );
            }
            "--fn-rva" => {
                i += 1;
                fn_rva = Some(
                    rest.get(i)
                        .ok_or("goals: --fn-rva needs a hex/dec RVA")?
                        .clone(),
                );
            }
            "--insn-rva" => {
                i += 1;
                insn_rva = Some(
                    rest.get(i)
                        .ok_or("goals: --insn-rva needs a hex/dec RVA")?
                        .clone(),
                );
            }
            "--owner" => {
                i += 1;
                owner = Some(
                    rest.get(i)
                        .ok_or("goals: --owner needs an RTTI class name")?
                        .clone(),
                );
            }
            "--base-reg" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals: --base-reg needs a register index (0..15)")?;
                base_reg = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --base-reg '{raw}'"))?,
                );
            }
            "--kind" => {
                i += 1;
                kind = Some(
                    rest.get(i)
                        .ok_or("goals: --kind needs a target kind")?
                        .clone(),
                );
            }
            "--auto-sig" => auto_sig = true,
            "--sig-string" => {
                i += 1;
                let text = rest
                    .get(i)
                    .ok_or("goals propose: --sig-string needs an exact string")?;
                signatures.push(json!({ "kind": "string_ref", "string": text }));
                repair_string_refs = true;
            }
            "--sig-file" => {
                i += 1;
                let path = rest
                    .get(i)
                    .ok_or("goals propose: --sig-file needs a JSON file path")?;
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| format!("goals propose: --sig-file {path}: {e}"))?;
                let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
                    format!("goals propose: invalid JSON in --sig-file {path}: {e}")
                })?;
                match parsed {
                    Value::Array(arr) => signatures.extend(arr),
                    Value::Object(_) => signatures.push(parsed),
                    _ => {
                        return Err(format!(
                        "goals propose: --sig-file {path} must contain a Signature object or array"
                    ))
                    }
                }
            }
            "--sig" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals: --sig needs a Signature JSON object")?;
                let parsed: Value = serde_json::from_str(raw)
                    .map_err(|e| format!("goals propose: invalid --sig JSON: {e}"))?;
                signatures.push(parsed);
            }
            "--signatures" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals: --signatures needs a JSON array of Signature objects")?;
                let parsed: Vec<Value> = serde_json::from_str(raw)
                    .map_err(|e| format!("goals propose: invalid --signatures JSON array: {e}"))?;
                signatures.extend(parsed);
            }
            "--contract" => {
                i += 1;
                contract = Some(rest.get(i).ok_or("goals: --contract needs text")?.clone());
            }
            "--field-owner" => {
                i += 1;
                field_owner = Some(
                    rest.get(i)
                        .ok_or("goals propose: --field-owner needs a struct/class name")?
                        .clone(),
                );
            }
            "--field-type" => {
                i += 1;
                field_type = Some(
                    rest.get(i)
                        .ok_or("goals propose: --field-type needs i8|u8|i16|u16|i32|u32|i64|u64|f32|f64|bool|ptr")?
                        .clone(),
                );
            }
            "--icf-shared" => icf_shared = true,
            "--hook" | "--hook-mechanism" => {
                i += 1;
                hook_mechanism = Some(
                    rest.get(i)
                        .ok_or("goals: --hook needs a hook mechanism")?
                        .clone(),
                );
            }
            "--evidence" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals: --evidence needs a JSON array of cited evidence")?;
                let parsed: Value = serde_json::from_str(raw)
                    .map_err(|e| format!("goals propose: invalid --evidence JSON: {e}"))?;
                evidence_json = Some(parsed);
            }
            "--evidence-kind" => {
                i += 1;
                evidence_kind = Some(
                    rest.get(i)
                        .ok_or("goals: --evidence-kind needs ai_proposal|static_anchor|ghidra_pcode|engine_pack_disk")?
                        .clone(),
                );
            }
            "--source-ref" => {
                i += 1;
                source_ref = Some(
                    rest.get(i)
                        .ok_or("goals: --source-ref needs a citation like fn:0x10100")?
                        .clone(),
                );
            }
            "--summary" => {
                i += 1;
                summary = Some(rest.get(i).ok_or("goals: --summary needs text")?.clone());
            }
            "--counterevidence" => {
                i += 1;
                counterevidence = Some(
                    rest.get(i)
                        .ok_or("goals propose: --counterevidence needs a rival candidate check or falsification note")?
                        .clone(),
                );
            }
            "--mode" | "--analysis-mode" => {
                i += 1;
                analysis_mode = Some(
                    rest.get(i)
                        .ok_or("goals decompile: --mode needs targeted or auto")?
                        .clone(),
                );
            }
            "--timeout" | "--timeout-secs" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("goals decompile: --timeout needs a positive integer")?;
                timeout_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --timeout '{raw}'"))?,
                );
            }
            "--tools-dir" => {
                i += 1;
                tools_dir = Some(PathBuf::from(
                    rest.get(i)
                        .ok_or("goals decompile: --tools-dir needs a directory path")?,
                ));
            }
            "--no-cache" => no_cache = true,
            "--bin" => {
                i += 1;
                cli_bin = Some(
                    rest.get(i)
                        .ok_or("goals: --bin needs a binary path")?
                        .clone(),
                );
            }
            "--json" => json_flag = true,
            other => return Err(format!("goals {subcmd}: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals: requires --project <dir>")?;
    if subcmd == "agent-prompt" {
        let canonical = project_dir.canonicalize().unwrap_or(project_dir);
        let exe_canon = exe_path
            .as_ref()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()));
        let prompt =
            render_agent_prompt(&canonical, exe_canon.as_deref(), redact, cli_bin.as_deref());
        if json_flag {
            print(&json!({ "prompt": prompt, "redacted": redact }))?;
        } else {
            println!("{prompt}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let mut cfg = GoalWorkspaceConfig::offline(project_dir);
    cfg.exe_path = exe_path;
    cfg.redact = redact;
    cfg.packs = packs;
    cfg.title = title;
    cfg.install = install;
    cfg.tools_dir = tools_dir;
    let mut ws = GoalWorkspace::open(cfg)?;

    let value = match subcmd {
        "list" => ws.goals_list(&json!({"ready_only":ready_only}), "offline")?,
        "brief" => {
            let id = goal_id.ok_or("goals brief: requires --goal <id>")?;
            ws.goal_brief(&json!({ "goal_id": id }))?
        }
        "search" => ws.anchor_search(&json!({
            "query": query,
            "signal": signal,
            "api_category": api_category,
            "include_middleware": include_middleware,
            "limit": limit,
        }))?,
        "inspect" => {
            let r = rva.ok_or("goals inspect: requires --rva <0x...>")?;
            ws.function_inspect(&json!({ "rva": r }))?
        }
        "struct-slice" => ws.struct_slice(&json!({
            "owner": owner,
            "function_rva": rva,
            "base_reg": base_reg,
            "insn_rva": insn_rva,
            "limit": limit,
        }))?,
        "decompile" => {
            let r = rva.ok_or("goals decompile: requires --rva <0x...>")?;
            ws.decompile_target(&json!({
                "rva": r,
                "goal_id": goal_id,
                "analysis_mode": analysis_mode,
                "timeout_secs": timeout_secs,
                "use_cache": !no_cache,
            }))?
        }
        "propose" => {
            let id = goal_id.ok_or("goals propose: requires --goal <id>")?;
            let evidence = if let Some(ev) = evidence_json {
                ev
            } else {
                let sref = source_ref.ok_or(
                    "goals propose: requires --evidence <json> OR both --source-ref and --summary",
                )?;
                let sum = summary.ok_or(
                    "goals propose: requires --evidence <json> OR both --source-ref and --summary",
                )?;
                json!([{
                    "kind": evidence_kind.unwrap_or_else(|| "static_anchor".to_owned()),
                    "source_ref": sref,
                    "summary": sum,
                }])
            };
            let mut payload = json!({
                "goal_id": id,
                "kind": kind,
                "rva": rva,
                "fn_rva": fn_rva,
                "signatures": signatures,
                "contract": contract,
                "field_owner": field_owner,
                "field_type": field_type,
                "icf_shared": icf_shared,
                "hook_mechanism": hook_mechanism,
                "counterevidence": counterevidence,
                "evidence": evidence,
            });
            if auto_sig {
                payload["auto_sig"] = json!(true);
            }
            if repair_string_refs {
                payload["repair_string_refs"] = json!(true);
            }
            let caller = match caller {
                Some(caller) => caller,
                None => Attestation::person(CLI_DEFAULT_PERSON)?,
            };
            ws.propose_candidate(&payload, &caller)?
        }
        "auto-sig" => {
            if all_leads {
                ws.auto_sig_all_leads()?
            } else if let Some(id) = goal_id {
                ws.auto_sig_goal(&id)?
            } else {
                return Err("goals auto-sig: requires --goal <id> or --all-leads".into());
            }
        }
        "plan" => {
            let id = goal_id.ok_or("goals plan: requires --goal <id>")?;
            ws.plan_live_check(&json!({ "goal_id": id }), false)?
        }
        "export-preview" => ws.export_preview()?,
        other => return Err(format!("goals: unsupported subcommand '{other}'")),
    };

    print(&value)?;
    Ok(ExitCode::SUCCESS)
}

const SKILL_USAGE: &str = "\
usage: sledgehammer-discover skill <install|status|print> [options]

Install or inspect the bundled Sledgehammer progressive-disclosure Agent Skill
(`skills/sledgehammer/`: SKILL.md, reference.md, examples.md).

Subcommands:
  skill install [--target claude|codex|antigravity|agents] [--dir <path>] [--global] [--force] [--json]
      Atomically write SKILL.md, reference.md, and examples.md (UTF-8, no BOM).
      Default target: `agents` (.agents/skills/sledgehammer).
      Refuses to overwrite locally modified files unless --force is passed.

  skill status [--target claude|codex|antigravity|agents] [--dir <path>] [--global] [--json]
      Check whether the bundled skill is installed and matches this binary's SHA-256.

  skill print [--file SKILL.md|reference.md|examples.md] [--json]
      Print a bundled skill Markdown file (default: SKILL.md) to stdout.
";

fn run_skill(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::skill::{
        bundle_sha256, bundled_file, install_skill, skill_status, user_home_dir,
        SkillInstallOptions, SkillTarget,
    };

    let Some(subcmd) = args.first().map(String::as_str) else {
        println!("{SKILL_USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    if matches!(subcmd, "-h" | "--help" | "help") {
        println!("{SKILL_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let rest = &args[1..];
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{SKILL_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    match subcmd {
        "install" | "status" => {
            let mut target_arg: Option<&str> = None;
            let mut dir_arg: Option<&str> = None;
            let mut global = false;
            let mut force = false;
            let mut json = false;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--target" => {
                        i += 1;
                        target_arg = Some(
                            rest.get(i)
                                .ok_or(
                                    "skill: --target needs claude, codex, antigravity, or agents",
                                )?
                                .as_str(),
                        );
                    }
                    "--dir" => {
                        i += 1;
                        dir_arg = Some(
                            rest.get(i)
                                .ok_or("skill: --dir needs a destination directory path")?
                                .as_str(),
                        );
                    }
                    "--global" => global = true,
                    "--force" => {
                        if subcmd != "install" {
                            return Err(
                                "skill status: --force is only valid with `skill install`".into()
                            );
                        }
                        force = true;
                    }
                    "--json" => json = true,
                    other => return Err(format!("skill {subcmd}: unknown option '{other}'")),
                }
                i += 1;
            }

            if dir_arg.is_some() && (target_arg.is_some() || global) {
                return Err("skill: --dir cannot be combined with --target or --global".into());
            }

            let target = if let Some(dir) = dir_arg {
                SkillTarget::Dir(std::path::PathBuf::from(dir))
            } else if let Some(raw) = target_arg {
                SkillTarget::parse(raw)?
            } else {
                SkillTarget::Agents
            };

            let workspace = std::env::current_dir()
                .map_err(|e| format!("cannot determine current working directory: {e}"))?;
            let home = user_home_dir();
            let target_dir = target.resolve_dir(&workspace, home.as_deref(), global)?;

            if subcmd == "install" {
                let report = install_skill(&SkillInstallOptions { target_dir, force })?;
                if json {
                    print(&report)?;
                } else {
                    println!(
                        "skill '{}' ready at {} (bundle_sha256: {})",
                        report.skill_name,
                        report.target_dir.display(),
                        &report.bundle_sha256[..12]
                    );
                    if !report.written.is_empty() {
                        println!("  written:   {}", report.written.join(", "));
                    }
                    if !report.unchanged.is_empty() {
                        println!("  unchanged: {}", report.unchanged.join(", "));
                    }
                }
            } else {
                let report = skill_status(&target_dir)?;
                if json {
                    print(&report)?;
                } else {
                    let summary = if report.up_to_date {
                        "installed (up to date)"
                    } else if report.installed {
                        "installed (out of date / modified)"
                    } else {
                        "not installed"
                    };
                    println!(
                        "skill '{}' at {}: {summary} (bundle_sha256: {})",
                        report.skill_name,
                        report.target_dir.display(),
                        &report.bundle_sha256[..12]
                    );
                    for file in &report.files {
                        println!("  {:14} {}", file.name, file.state);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        "print" => {
            let mut file_name = "SKILL.md";
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--file" => {
                        i += 1;
                        file_name = rest
                            .get(i)
                            .ok_or(
                                "skill print: --file needs SKILL.md, reference.md, or examples.md",
                            )?
                            .as_str();
                    }
                    "--json" => json = true,
                    other => return Err(format!("skill print: unknown option '{other}'")),
                }
                i += 1;
            }
            let file = bundled_file(file_name).ok_or_else(|| {
                format!(
                    "skill print: unknown bundled file '{file_name}' (expected SKILL.md, reference.md, or examples.md)"
                )
            })?;
            if json {
                print(&serde_json::json!({
                    "name": file.name,
                    "bundle_sha256": bundle_sha256(),
                    "content": file.content,
                }))?;
            } else {
                print!("{}", file.content);
            }
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!(
            "skill: unsupported subcommand '{other}' (expected install, status, or print)"
        )),
    }
}

fn run_propagate(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::goals::{load_from_project, save_to_project, GoalCatalog};
    use sledgehammer_discover::propagate::{load_package_seeds, run_propagation};

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for propagate: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--project" | "--exe" | "--package" | "--max-hops" | "--out"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for propagate: {flag}"
            ));
        }
    }

    let project_path = flags
        .get("--project")
        .copied()
        .ok_or("propagate needs --project <dir>")?;
    let exe_path = flags
        .get("--exe")
        .copied()
        .ok_or("propagate needs --exe <game.exe>")?;
    let max_hops = match flags.get("--max-hops").copied() {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| format!("invalid --max-hops '{raw}'"))?,
        None => sledgehammer_discover::object_graph::DEFAULT_MAX_HOPS,
    };

    let exe_bytes = read(exe_path)?;
    let img = image(exe_path, &exe_bytes)?;
    let sha = file_sha256(&exe_bytes);

    let extra_seeds = if let Some(pkg) = flags.get("--package").copied() {
        load_package_seeds(std::path::Path::new(pkg), &img)?
    } else {
        Vec::new()
    };

    let project_dir = std::path::Path::new(project_path);
    let mut catalog = match load_from_project(project_dir)? {
        Some(existing) => existing,
        None => GoalCatalog::new_empty(&sha, None)?,
    };

    let report = run_propagation(&img, &sha, &mut catalog, &extra_seeds, max_hops)?;
    save_to_project(project_dir, &catalog)?;

    if let Some(out_path) = flags.get("--out").copied() {
        write_pretty_json_atomic(out_path, &report)?;
    }

    if json {
        print(&serde_json::json!({
            "schema": report.schema,
            "exe_sha256": report.exe_sha256,
            "verified": report.verified,
            "max_hops": report.max_hops,
            "seeds_count": report.seeds_count,
            "leads_count": report.leads_count,
            "virtual_targets_resolved": report.virtual_targets_resolved,
            "catalog_leads_written": report.catalog_leads_written,
            "by_hop": report.by_hop,
        }))?;
    } else {
        println!(
            "propagate {}: {} seed(s) -> {} lead(s) ({} virtual target(s), {} written to goals.json as Lead)",
            &report.exe_sha256[..12],
            report.seeds_count,
            report.leads_count,
            report.virtual_targets_resolved,
            report.catalog_leads_written
        );
        for (hop, stats) in &report.by_hop {
            println!("  hop {hop}: {} lead(s)", stats.leads);
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn run_import_marks(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::marks::{
        import_marks_to_plan, parse_action_marks, ImportMarksOptions,
    };
    use sledgehammer_discover::run_directions::Directions;
    use sledgehammer_trace::QpcAnchor;

    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut flags = std::collections::BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if flag == "--json" {
            json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!(
                "unexpected positional argument for import-marks: {flag}"
            ));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if !matches!(
            flag,
            "--marks"
                | "--directions"
                | "--trace"
                | "--action"
                | "--out"
                | "--before-ms"
                | "--after-ms"
                | "--min-per-role"
                | "--qpc-start"
        ) || flags.insert(flag, value).is_some()
        {
            return Err(format!(
                "unexpected or duplicate option for import-marks: {flag}"
            ));
        }
    }

    let marks_path = flags
        .get("--marks")
        .copied()
        .ok_or("import-marks needs --marks <session.jsonl>")?;
    let directions_path = flags
        .get("--directions")
        .copied()
        .ok_or("import-marks needs --directions <directions.json>")?;
    let trace_path = flags
        .get("--trace")
        .copied()
        .ok_or("import-marks needs --trace <trace.shtrace>")?;
    let action_id = flags
        .get("--action")
        .copied()
        .ok_or("import-marks needs --action <action_id>")?;
    let out_path = flags
        .get("--out")
        .copied()
        .ok_or("import-marks needs --out <plan.json>")?;

    let marks_bytes = read(marks_path)?;
    let marks = parse_action_marks(&marks_bytes)?;
    let dir_bytes = read(directions_path)?;
    let directions = Directions::parse(&dir_bytes)?;
    let trace_bytes = read(trace_path)?;

    let mut opts = ImportMarksOptions::default();
    if let Some(raw) = flags.get("--before-ms").copied() {
        opts.before_ms = raw
            .parse::<u64>()
            .map_err(|_| format!("invalid --before-ms '{raw}'"))?;
    }
    if let Some(raw) = flags.get("--after-ms").copied() {
        opts.after_ms = raw
            .parse::<u64>()
            .map_err(|_| format!("invalid --after-ms '{raw}'"))?;
    }
    if let Some(raw) = flags.get("--min-per-role").copied() {
        opts.min_per_role = raw
            .parse::<usize>()
            .map_err(|_| format!("invalid --min-per-role '{raw}'"))?;
    }
    if let Some(raw) = flags.get("--qpc-start").copied() {
        let qpc = raw
            .parse::<u64>()
            .map_err(|_| format!("invalid --qpc-start '{raw}'"))?;
        opts.qpc_anchor = Some(QpcAnchor {
            t_ms: 0,
            qpc,
            frequency: marks.header.qpc_frequency,
        });
    }

    let result = import_marks_to_plan(&marks, &directions, &trace_bytes, action_id, &opts)?;
    write_pretty_json_atomic(out_path, &result.plan)?;

    if json {
        print(&serde_json::json!({
            "action": result.action,
            "trace_sha256": result.trace_sha256,
            "trace_had_qpc_anchor": result.trace_had_qpc_anchor,
            "positive_trials": result.positive_trials,
            "negative_trials": result.negative_trials,
            "confounder_trials": result.confounder_trials,
            "out": out_path,
        }))?;
    } else {
        println!(
            "import-marks '{}': {} positive, {} baseline negative, {} confounder trial(s) -> {out_path}",
            result.action,
            result.positive_trials,
            result.negative_trials,
            result.confounder_trials
        );
    }

    Ok(ExitCode::SUCCESS)
}
