//! `directions ...`: the run-directions commands of `sledgehammer-discover` (see
//! `sledgehammer_discover::run_directions`). They read files and start nothing.

use std::process::ExitCode;

use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::run_directions::{
    compile, plan, CompileOptions, Directions, PlanOptions,
};

const USAGE: &str = "usage:
  directions check <directions.json>... [--pack <pack.json>]... [--json]
        load and check run directions (exit 2 if any file fails)
  directions brief <directions.json> [--pack <pack.json>]...
        the rules, states, actions, wishes and values as the text an AI operator reads
  directions plan <directions.json> [--pack <pack.json>]... [--wish <id>]...
        [--repeats N] [--seed N] [--from <state>] [--lead-ms N] [--gap-ms N]
        [--out-plan <plan.json>] [--out-script <play.json>]
        order the wishes into trials (seeded rounds joined by the shortest routes) and
        compile them to a play script for the recorder (-PlayScript); prints counts
  Directions that name an engine pack need that pack with --pack, in every command: a
  title the pack does not list, or one whose hazards refuse discovery probes, has no
  directions.";

#[derive(Default)]
struct Opts {
    positional: Vec<String>,
    packs: Vec<String>,
    wishes: Vec<String>,
    repeats: Option<u32>,
    seed: u64,
    from: Option<String>,
    lead_ms: Option<u64>,
    gap_ms: Option<u64>,
    out_plan: Option<String>,
    out_script: Option<String>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        fn number<T: std::str::FromStr>(flag: &str, v: &str) -> Result<T, String> {
            v.parse()
                .map_err(|_| format!("{flag} needs a non-negative whole number, not {v}"))
        }
        match a.as_str() {
            "--json" => o.json = true,
            "--pack" => o.packs.push(value()?),
            "--wish" => o.wishes.push(value()?),
            "--repeats" => o.repeats = Some(number(a, &value()?)?),
            "--seed" => o.seed = number(a, &value()?)?,
            "--from" => o.from = Some(value()?),
            "--lead-ms" => o.lead_ms = Some(number(a, &value()?)?),
            "--gap-ms" => o.gap_ms = Some(number(a, &value()?)?),
            "--out-plan" => o.out_plan = Some(value()?),
            "--out-script" => o.out_script = Some(value()?),
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option {flag}\n{USAGE}"))
            }
            _ => o.positional.push(a.clone()),
        }
    }
    Ok(o)
}

/// Directions bound to their engine pack: the file, its SHA-256 and the warnings of
/// the pack's hazards for the title.
struct Bound {
    directions: Directions,
    sha256: String,
    warnings: Vec<String>,
}

fn load_packs(paths: &[String]) -> Result<Vec<Pack>, String> {
    paths
        .iter()
        .map(|p| {
            let bytes = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
            Pack::parse(&bytes).map_err(|e| format!("{p}: {e}"))
        })
        .collect()
}

/// Loads one file and binds it to the engine pack it names. Directions that name a
/// pack are refused without it: its hazards decide whether a session may run at all.
fn load(path: &str, packs: &[Pack]) -> Result<Bound, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let directions = Directions::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;
    let warnings = if directions.game.pack.is_empty() {
        Vec::new()
    } else {
        let pack = packs
            .iter()
            .find(|p| p.id == directions.game.pack)
            .ok_or_else(|| {
                format!(
                    "{path}: the directions name engine pack {}: pass --pack <{}.json> so its hazards are checked",
                    directions.game.pack, directions.game.pack
                )
            })?;
        directions
            .check_pack(pack)
            .map_err(|e| format!("{path}: {e}"))?
    };
    Ok(Bound {
        directions,
        sha256: file_sha256(&bytes),
        warnings,
    })
}

fn one(o: &Opts, what: &str) -> Result<Bound, String> {
    match o.positional.as_slice() {
        [path] => load(path, &load_packs(&o.packs)?),
        _ => Err(format!("{what} takes exactly one directions file")),
    }
}

fn write<T: serde::Serialize>(path: &str, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{path}: {e}"))
}

#[derive(serde::Serialize)]
struct Checked {
    path: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack: Option<String>,
    states: usize,
    actions: usize,
    wishes: usize,
    unscripted: usize,
    values: usize,
    warnings: Vec<String>,
}

fn check(args: &[String]) -> Result<ExitCode, String> {
    let o = parse(args)?;
    if o.positional.is_empty() {
        return Err("directions check needs at least one directions file".into());
    }
    let packs = load_packs(&o.packs)?;
    let mut rows = Vec::new();
    for path in &o.positional {
        rows.push(match load(path, &packs) {
            Ok(Bound {
                directions: d,
                warnings,
                ..
            }) => Checked {
                path: path.clone(),
                ok: true,
                error: None,
                id: Some(d.id.clone()),
                version: Some(d.version),
                pack: Some(d.game.pack.clone()).filter(|p| !p.is_empty()),
                states: d.states.len(),
                actions: d.actions.len(),
                wishes: d.wishes.len(),
                unscripted: d.wishes.iter().filter(|w| w.action.is_none()).count(),
                values: d.values.len(),
                warnings,
            },
            Err(e) => Checked {
                path: path.clone(),
                ok: false,
                error: Some(e),
                id: None,
                version: None,
                pack: None,
                states: 0,
                actions: 0,
                wishes: 0,
                unscripted: 0,
                values: 0,
                warnings: Vec::new(),
            },
        });
    }
    if o.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        for r in &rows {
            match (&r.error, &r.id) {
                (Some(e), _) => println!("FAIL {e}"),
                (None, Some(id)) => {
                    println!(
                        "ok   {} v{}: {} states, {} actions, {} wishes ({} with no action yet), {} values{}",
                        id,
                        r.version.unwrap_or_default(),
                        r.states,
                        r.actions,
                        r.wishes,
                        r.unscripted,
                        r.values,
                        r.pack
                            .as_deref()
                            .map_or_else(|| "; no engine pack".to_owned(), |p| format!("; engine pack {p}"))
                    );
                    for w in &r.warnings {
                        println!("     hazard {w}");
                    }
                }
                (None, None) => {}
            }
        }
    }
    Ok(if rows.iter().all(|r| r.ok) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn run_plan(args: &[String]) -> Result<ExitCode, String> {
    let o = parse(args)?;
    let Bound {
        directions: d,
        sha256,
        ..
    } = one(&o, "directions plan")?;
    let made = plan(
        &d,
        &sha256,
        &PlanOptions {
            wishes: o.wishes.clone(),
            repeats: o.repeats,
            seed: o.seed,
            from: o.from.clone(),
        },
    )?;
    let defaults = CompileOptions::default();
    let script = compile(
        &d,
        &made,
        CompileOptions {
            lead_ms: o.lead_ms.unwrap_or(defaults.lead_ms),
            gap_ms: o.gap_ms.unwrap_or(defaults.gap_ms),
        },
    )?;
    let timeline = sledgehammer_trace::script::expand(&script)?;
    if let Some(path) = &o.out_plan {
        write(path, &made)?;
    }
    if let Some(path) = &o.out_script {
        write(path, &script)?;
    }
    println!(
        "{} v{}, seed {}: {} wishes, {} trials ({} on the way between them), about {} s as a script",
        d.id,
        d.version,
        made.seed,
        made.wishes.len(),
        made.trials.len(),
        made.trials
            .iter()
            .filter(|t| t.why == sledgehammer_discover::run_directions::Why::Route)
            .count(),
        timeline.duration_ms.div_ceil(1000)
    );
    if !made.unscripted.is_empty() {
        println!("left out, no action yet: {}", made.unscripted.join(", "));
    }
    if o.out_plan.is_none() && o.out_script.is_none() {
        println!("(nothing written: pass --out-plan <plan.json> and --out-script <play.json>)");
    }
    Ok(ExitCode::SUCCESS)
}

/// Runs `directions <check|brief|plan> ...`.
pub fn run_directions(args: &[String]) -> Result<ExitCode, String> {
    let Some((command, rest)) = args.split_first() else {
        println!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    match command.as_str() {
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        "check" => check(rest),
        "brief" => {
            let o = parse(rest)?;
            let bound = one(&o, "directions brief")?;
            print!("{}", bound.directions.brief());
            if !bound.warnings.is_empty() {
                println!("\n## Hazards of the engine pack\n");
                for w in &bound.warnings {
                    println!("- {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        "plan" => run_plan(rest),
        other => Err(format!("unknown directions command {other}\n{USAGE}")),
    }
}
