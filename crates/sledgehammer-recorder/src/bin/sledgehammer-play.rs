//! `sledgehammer-play`: records a game while somebody plays, see docs/PLAY.md.

use std::process::ExitCode;

const USAGE: &str = "\
Usage: sledgehammer-play <game.exe | --pid N> --out <new folder> [options]

Records a running game while you play it as you like. It looks over the game's memory again
and again, takes pictures of the game's window, and writes down what changed and when. Nothing
is loaded into the game. Everything stays in the folder.

Press the marker key when something happens that matters. Hold it to end the recording, best
while the game's world is still loaded. It also ends with the game.

  --voice            Record the microphone too, so that you can say what you do
  --screens-only     Keep pictures and marks without a memory copy (requires game.exe)
  --offload          Cache read-only data on disk and compress quiet pages under RAM pressure
  --key <F1..F24>    The marker key (default F8)
  --every <seconds>  From one look over the memory to the next (default 10)
  --quick <seconds>  From one glance to the next at the places where numbers changed lately
                     (default 1, 0 for none)
  --pictures <seconds>  From one picture to the next (default 3, 0 for none)
  --picture-size <pixels>  Long side of pictures, 640 to 2560 (default 1280)
  --minutes <N>      End by itself (default 240)
  --save <minutes>   From one copy of the memory to the next (default 20)
  --threads <N>      Threads that read the memory (default 2)
  --follow <learned.json>  Mark each jump of the values that an earlier session found

Then: sledgehammer-discover play <folder>";

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("{USAGE}\n\nerror: reading a running game needs Windows");
    ExitCode::FAILURE
}

#[cfg(windows)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("error: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn run(args: &[String]) -> Result<(), String> {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use sledgehammer_recorder::outside::{record, Options};

    let (mut name, mut pid, mut out) = (None, None, None);
    let mut screens_only = false;
    let mut options = Options {
        pid: 0,
        folder: std::path::PathBuf::new(),
        voice: false,
        offload: false,
        every: Duration::from_secs(10),
        quick: Some(Duration::from_secs(1)),
        pictures: Some(Duration::from_secs(3)),
        picture_size: sledgehammer_recorder::shots::DEFAULT_MAX_SIDE,
        key: 0x77,
        longest: Duration::from_secs(240 * 60),
        save: Duration::from_secs(20 * 60),
        threads: 2,
        follow: None,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        let number = |text: &String, most: u64| {
            let n: Option<u64> = text.parse().ok();
            n.filter(|n| *n <= most)
                .ok_or(format!("{arg} needs a number up to {most}"))
        };
        let above = |n: u64| {
            if n == 0 {
                Err(format!("{arg} needs more than 0"))
            } else {
                Ok(n)
            }
        };
        match arg.as_str() {
            "--pid" => pid = Some(number(value()?, u32::MAX.into())? as u32),
            "--out" => out = Some(value()?.into()),
            "--voice" => options.voice = true,
            "--offload" => options.offload = true,
            "--screens-only" => screens_only = true,
            "--key" => {
                let key = value()?.to_ascii_uppercase();
                let n: Option<u32> = key.strip_prefix('F').and_then(|n| n.parse().ok());
                let n = n
                    .filter(|n| (1..=24).contains(n))
                    .ok_or("--key is F1 to F24")?;
                options.key = 0x6F + n;
            }
            "--every" => options.every = Duration::from_secs(above(number(value()?, 600)?)?),
            "--quick" => {
                let seconds = number(value()?, 600)?;
                options.quick = (seconds > 0).then(|| Duration::from_secs(seconds));
            }
            "--picture-size" => {
                options.picture_size = number(value()?, 2560)? as u32;
                if options.picture_size < 640 {
                    return Err("--picture-size must be at least 640".into());
                }
            }
            "--pictures" => {
                let seconds = number(value()?, 600)?;
                options.pictures = (seconds > 0).then(|| Duration::from_secs(seconds));
            }
            "--minutes" => {
                options.longest = Duration::from_secs(above(number(value()?, 1000)?)? * 60);
            }
            "--save" => options.save = Duration::from_secs(above(number(value()?, 1000)?)? * 60),
            "--threads" => options.threads = above(number(value()?, 16)?)? as usize,
            "--follow" => {
                let path = value()?;
                let text = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                let learned = serde_json::from_slice(&text).map_err(|e| format!("{path}: {e}"))?;
                options.follow = Some(learned);
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option '{flag}'")),
            other if name.is_none() => name = Some(other.to_owned()),
            other => return Err(format!("one game at a time, not also '{other}'")),
        }
    }
    options.folder = out.ok_or("it needs --out, a new folder")?;
    options.pid = match (pid, name.as_deref()) {
        (Some(pid), None) => pid,
        (None, Some(name)) => match sledgehammer_emu::process::find(name)?.as_slice() {
            [one] => *one,
            [] => return Err(format!("{name} does not run")),
            many => return Err(format!("several run; pass one of {many:?} as --pid")),
        },
        _ => return Err("it needs the name of the game's program or --pid".into()),
    };
    let stop = AtomicBool::new(false);
    let say = |line: &str| println!("{line}");
    let done = if screens_only {
        let name = name
            .as_deref()
            .ok_or("--screens-only needs the game name")?;
        sledgehammer_recorder::outside::screens(&options, name, &say)?
    } else {
        record(&options, &stop, &say)?
    };
    let s = &done.session;
    let coverage = serde_json::json!({
        "schema": "sledgehammer.capture/1",
        "low_memory": done.low_memory,
        "pictures": done.pictures,
        "marks": done.marks,
        "unavailable": done.unavailable,
        "blank": done.blank,
        "duplicates": done.duplicates,
        "missed_heartbeats": done.missed_heartbeats,
        "trouble": done.trouble,
    });
    std::fs::write(options.folder.join("capture.json"), coverage.to_string())
        .map_err(|e| format!("saving the recording summary: {e}"))?;
    if done.missed_heartbeats > 0 {
        eprintln!("{} monitor updates could not be published. Picture and memory counts are reported separately.", done.missed_heartbeats);
    }
    println!(
        "recorded {}:{:02}: {} looks, {} changes, {} pictures, {} marks",
        s.ms / 60_000,
        s.ms / 1000 % 60,
        s.looks,
        s.changes,
        done.pictures,
        done.marks
    );
    if s.dropped > 0 {
        println!("{} changes were too many and are not kept", s.dropped);
    }
    if s.left_out > 0 {
        println!(
            "{} MB of the game did not fit into memory",
            s.left_out >> 20
        );
    }
    for line in &done.trouble {
        println!("{line}");
    }
    if screens_only {
        println!("screen recording saved in {}", options.folder.display());
        return Ok(());
    }
    println!(
        "next: sledgehammer-discover play \"{}\"",
        options.folder.display()
    );
    Ok(())
}
