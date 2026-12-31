//! Generate a set of independent, synthetic leaf traces and separate outcome
//! markers. No file, address or process from a real title can be supplied.
use serde::Deserialize;
use serde_json::json;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_trace::TraceWriter;
use std::fs;
use std::path::Path;

#[path = "support/shop.rs"]
mod shop;

#[derive(Deserialize)]
struct Protocol {
    roles: Vec<Role>,
}

#[derive(Deserialize)]
struct Role {
    id: String,
    positive: Vec<String>,
    matched_negative: Vec<String>,
    confounder: Vec<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [output, version, split] = args.as_slice() else {
        return Err("expected new folder, version and train or test".into());
    };
    let version: u8 = version.parse()?;
    let start = match split.as_str() {
        "train" => 1,
        "test" => 6,
        _ => return Err("expected train or test".into()),
    };
    let codes: [[u32; 2]; 3] = match version {
        1 => [[0x1020, 0x1080], [0x1040, 0x10a0], [0x1060, 0x10c0]],
        2 => [[0x1180, 0x1140], [0x1120, 0x11a0], [0x1100, 0x1160]],
        _ => return Err("expected synthetic version 1 or 2".into()),
    };
    let rules: Protocol =
        serde_json::from_str(include_str!("../../../scripts/discovery/trials.json"))?;
    let build = file_sha256(&shop::image(version));
    let out = Path::new(output);
    fs::create_dir(out)?;
    fs::create_dir(out.join("traces"))?;
    fs::create_dir(out.join("scoring"))?;
    let mut truth = serde_json::Map::new();
    let mut outcomes = Vec::new();
    let mut events = Vec::new();
    for launch in start..start + 5 {
        let mut writer = TraceWriter::new(Vec::new(), 100, &build)?;
        let mut marks = Vec::new();
        let mut samples = Vec::new();
        let mut tick = 0_u64;
        for (index, role) in rules.roles.iter().enumerate() {
            let [signal, rival] = codes[index];
            truth.insert(role.id.clone(), json!(signal));
            let mut actions: Vec<_> = role
                .positive
                .iter()
                .chain(&role.matched_negative)
                .chain(&role.confounder)
                .collect();
            if launch % 2 == 0 {
                actions.reverse();
            }
            let count = actions.len();
            actions.rotate_left(launch as usize % count);
            for action in actions {
                let trigger = tick + 200;
                let successful = matches!(
                    action.as_str(),
                    "manual_commit" | "restored_state" | "usable_restored" | "usable_new"
                );
                // A request is visible in positives AND controls. Completion is
                // recorded by the independent simulator, not inferred from samples.
                let moments = if successful {
                    vec![rival, signal]
                } else {
                    vec![rival]
                };
                marks.push(json!({"launch":launch,"t_ms":trigger,"outcome":action,
                    "restored_before":action == "usable_restored", "usable":action.starts_with("usable_"),
                    "durable":action == "manual_commit", "state_returned":action == "restored_state"}));
                for dt in 0..7 {
                    let time = tick + dt * 100;
                    let mut hits = vec![(0x11f0, 1)];
                    if dt == 0 {
                        hits.push((0x10e0 + launch, 1));
                    }
                    if let Some(&code) = dt.checked_sub(2).and_then(|i| moments.get(i as usize)) {
                        hits.push((code, 2));
                        samples.push(json!({"launch":launch, "t_ms":time, "function":code}));
                    }
                    let mut leaf = hits.clone();
                    writer.window_with_leaf(time, 8, &mut hits, &mut leaf)?;
                }
                tick += 700;
            }
        }
        let bytes = writer.finish()?;
        let trace = file_sha256(&bytes);
        fs::write(
            out.join("traces").join(format!("launch-{launch}.shtrace")),
            bytes,
        )?;
        for mut marker in marks {
            marker["trace"] = json!(trace);
            outcomes.push(marker);
        }
        events.extend(samples);
    }
    fs::write(
        out.join("events.json"),
        serde_json::to_vec(&json!({
        "schema":"sledgehammer.simulated-events/1","build":build,"events":events}))?,
    )?;
    fs::write(
        out.join("scoring/outcomes.json"),
        serde_json::to_vec(&outcomes)?,
    )?;
    fs::write(
        out.join("scoring/answers.json"),
        serde_json::to_vec(&truth)?,
    )?;
    Ok(())
}
