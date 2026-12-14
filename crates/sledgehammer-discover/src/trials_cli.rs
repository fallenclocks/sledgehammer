//! `trials ...`: narration trials timed by markers (see
//! `sledgehammer_discover::narration_trials`).

use std::process::ExitCode;

use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::narration_trials::{
    calibrate_snap, confirm, discover, labels, markers, snap, Outcome, Session, Shortlist,
    TrialPlan,
};
use sledgehammer_trace::narration::{parse_transcript, NarrationTranscript};
use sledgehammer_trace::Trace;

const USAGE: &str = "usage:
  trials calibrate --plan <plan.json> --trace <a.shtrace> --transcript <a.srt|.vtt|.json> [--audio-start-ms N]...
        the speaker's own reach (median offset of label to marker, plus or minus 3 MAD),
        to write into the plan before the test sessions
  trials discover --plan <plan.json> (--trace <t> --transcript <s> [--audio-start-ms N])... --out <shortlist.json>
        score every function on the discovery sessions and freeze a short list
  trials confirm --plan <plan.json> --shortlist <shortlist.json> (--trace <t> --transcript <s> [--audio-start-ms N])... [--out <verdict.json>]
        test the frozen list on fresh sessions: confirmed (exit 0) or not confirmed (exit 3)";

struct Loaded {
    trace: Trace,
    sha: String,
    transcript: NarrationTranscript,
}

#[derive(Default)]
struct Opts {
    plan: Option<String>,
    shortlist: Option<String>,
    out: Option<String>,
    sessions: Vec<(String, Option<String>, u64)>,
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
        match a.as_str() {
            "--plan" => o.plan = Some(value()?),
            "--shortlist" => o.shortlist = Some(value()?),
            "--out" => o.out = Some(value()?),
            "--trace" => o.sessions.push((value()?, None, 0)),
            "--transcript" => {
                let v = value()?;
                let last = o
                    .sessions
                    .last_mut()
                    .filter(|s| s.1.is_none())
                    .ok_or("--transcript must follow its --trace")?;
                last.1 = Some(v);
            }
            "--audio-start-ms" => {
                let v = value()?;
                let last = o
                    .sessions
                    .last_mut()
                    .ok_or("--audio-start-ms must follow its --trace")?;
                last.2 = v
                    .parse()
                    .map_err(|_| "--audio-start-ms needs a non-negative integer".to_owned())?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    Ok(o)
}

fn load_plan(o: &Opts) -> Result<TrialPlan, String> {
    let path = o.plan.as_deref().ok_or("needs --plan <plan.json>")?;
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    TrialPlan::parse(&bytes).map_err(|e| format!("{path}: {e}"))
}

fn load_sessions(o: &Opts) -> Result<Vec<Loaded>, String> {
    if o.sessions.is_empty() {
        return Err("needs at least one --trace <t> --transcript <s>".into());
    }
    o.sessions
        .iter()
        .map(|(trace, transcript, start)| {
            let transcript = transcript
                .as_deref()
                .ok_or_else(|| format!("--trace {trace} has no --transcript"))?;
            let bytes = std::fs::read(trace).map_err(|e| format!("{trace}: {e}"))?;
            let sha = file_sha256(&bytes);
            let trace_v = Trace::read(&bytes).map_err(|e| format!("{trace}: {e}"))?;
            let text =
                std::fs::read_to_string(transcript).map_err(|e| format!("{transcript}: {e}"))?;
            let transcript_v =
                parse_transcript(&text, *start, 0).map_err(|e| format!("{transcript}: {e}"))?;
            Ok(Loaded {
                trace: trace_v,
                sha,
                transcript: transcript_v,
            })
        })
        .collect()
}

fn as_sessions(loaded: &[Loaded]) -> Vec<Session<'_>> {
    loaded
        .iter()
        .map(|l| Session {
            trace: &l.trace,
            trace_sha256: l.sha.clone(),
            transcript: &l.transcript,
        })
        .collect()
}

fn write_private<T: serde::Serialize>(path: &str, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{path}: {e}"))
}

/// Runs `trials <calibrate|discover|confirm> ...`.
pub fn run_trials(args: &[String]) -> Result<ExitCode, String> {
    let Some((command, rest)) = args.split_first() else {
        println!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    if matches!(command.as_str(), "help" | "--help" | "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let o = parse(rest)?;
    let plan = load_plan(&o)?;
    let loaded = load_sessions(&o)?;
    match command.as_str() {
        "calibrate" => {
            let mut trials = Vec::new();
            for l in &loaded {
                let s = snap(
                    plan.snap,
                    &labels(&plan, &l.transcript),
                    &markers(&plan, &l.trace),
                );
                println!(
                    "{}: {} trials; dropped {} with no marker, {} with two, {} sharing one",
                    l.sha.get(..12).unwrap_or(&l.sha),
                    s.trials.len(),
                    s.no_marker,
                    s.two_markers,
                    s.shared_marker
                );
                trials.extend(s.trials);
            }
            let reach = calibrate_snap(&trials)?;
            println!(
                "snap: {{ \"center_ms\": {}, \"half_width_ms\": {} }}",
                reach.center_ms, reach.half_width_ms
            );
            Ok(ExitCode::SUCCESS)
        }
        "discover" => {
            let out = o
                .out
                .as_deref()
                .ok_or("trials discover needs --out <shortlist.json>")?;
            let list = discover(&plan, &as_sessions(&loaded))?;
            write_private(out, &list)?;
            println!(
                "plan {}: {} successes, {} negatives, {} competing; threshold {:.3}; {} candidate(s) frozen, {} unstable; lag {} ms",
                &list.plan_sha256[..12],
                list.trials.success,
                list.trials.negative,
                list.trials.competing,
                list.threshold,
                list.candidates.len(),
                list.unstable,
                list.lag_ms
            );
            println!("(the list holds RVAs of this build: keep {out} private; collect the confirmation sessions only now)");
            Ok(ExitCode::SUCCESS)
        }
        "confirm" => {
            let path = o
                .shortlist
                .as_deref()
                .ok_or("trials confirm needs --shortlist <shortlist.json>")?;
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let list: Shortlist =
                serde_json::from_slice(&bytes).map_err(|e| format!("{path}: {e}"))?;
            let verdict = confirm(&plan, &list, &as_sessions(&loaded))?;
            if let Some(out) = &o.out {
                write_private(out, &verdict)?;
            }
            let confirmed = verdict.candidates.iter().filter(|c| c.confirmed).count();
            println!(
                "{}: {:?}; {} of {} candidate(s) confirmed; threshold {:.3}, best rival {:.3}; plan {}",
                verdict.outcome,
                verdict.verdict,
                confirmed,
                verdict.candidates.len(),
                verdict.threshold,
                verdict.best_rival,
                &verdict.plan_sha256[..12]
            );
            Ok(if verdict.verdict == Outcome::Confirmed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            })
        }
        other => Err(format!("unknown trials command {other}\n{USAGE}")),
    }
}
