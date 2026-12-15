//! Create a fictional, offline Desktop learning project in a new directory.
//! The generated image is only read as data and is discarded with the inputs.
use serde_json::json;
use sledgehammer_discover::{
    module_index::ModuleIndex, naming::file_sha256, offline, project::IndexOptions,
};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
};
use sledgehammer_trace::TraceWriter;
use std::{fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let (Some(folder), None) = (args.next(), args.next()) else {
        return Err("Usage: desktop-tour <new project folder>".into());
    };
    create(Path::new(&folder))?;
    println!(
        "Fictional Quest Lab is ready. Press Ctrl+O in Desktop and select the new project folder."
    );
    println!("Search for MenuOpen. In Evidence, compare choice.open_map with choice.open_help.");
    println!("In Investigations, find 0x1000 to review the recorded activity and its citation.");
    Ok(())
}

fn create(out: &Path) -> Result<()> {
    // Claim the leaf exclusively, including when a dangling symlink occupies it.
    fs::create_dir(out).map_err(|e| {
        format!("Choose a new folder inside an existing directory. Could not create it ({e}).")
    })?;
    let temp = tempfile::tempdir()?;
    inputs(temp.path())?;
    let options = offline::Options {
        root: temp.path().join("files"),
        out: out.to_owned(),
        recordings: Some(temp.path().join("recordings")),
        index: IndexOptions {
            observations: Some(temp.path().join("observations.json")),
            ..Default::default()
        },
        ..Default::default()
    };
    let result = offline::run(&options, || false, |_| {})?;
    result.recordings.ok_or("Missing example recordings")??;
    if result.run.partial {
        return Err("The example run was incomplete. Inspect report.html before retrying in a new directory.".into());
    }
    temp.close()?;
    Ok(())
}

fn location(i: u32) -> u32 {
    section_rva(0) + 8 * i
}

fn fictional_image() -> Vec<u8> {
    let mut table = vec![];
    let mut labels = Blob::data(section_rva(1), 0x800);
    labels.put_u32(0, 1);
    for i in 0..40 {
        let start = location(i);
        for n in [start, start + 1, section_rva(1)] {
            table.extend(n.to_le_bytes());
        }
    }
    // Eight catalog names, separate from the 32 unnamed sampling locations.
    for (i, label) in [
        "MenuOpen",
        "MenuClose",
        "MenuSelect",
        "MenuScroll",
        "QuestList",
        "QuestTrack",
        "QuestNotes",
        "QuestReward",
    ]
    .into_iter()
    .enumerate()
    {
        let name = labels.put_cstr(0x100 + 32 * i, label);
        labels.put_u64(0x400 + 16 * i, DEFAULT_IMAGE_BASE + u64::from(name));
        labels.put_u64(
            0x408 + 16 * i,
            DEFAULT_IMAGE_BASE + u64::from(location(32 + i as u32)),
        );
    }
    PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xc3; 320])
        .section(".rdata", SCN_RDATA, labels.bytes)
        .data_directory(3, section_rva(2), table.len() as u32)
        .section(".pdata", SCN_RDATA, table)
        .build_file()
}

fn inputs(dir: &Path) -> Result<()> {
    let files = dir.join("files");
    let recordings = dir.join("recordings");
    fs::create_dir_all(&files)?;
    fs::create_dir(&recordings)?;
    let image = fictional_image();
    let build = file_sha256(&image);
    fs::write(files.join("FictionalQuestLab.exe"), &image)?;
    let module = ModuleIndex::decode(&image)?;
    fs::write(
        recordings.join("harvest-fiction.json"),
        serde_json::to_vec(&module.harvest)?,
    )?;
    for session in 0..2 {
        let mut trace = TraceWriter::new(Vec::new(), 100, &build)?;
        for window in 0..3 {
            let mut leaf: Vec<_> = (0..32)
                .filter(|&i| (i < 16 || i % 2 == session) && window <= i % 3)
                .map(|i| (location(i), 1 + (31 - i + session + window) % 9))
                .collect();
            let mut stack = leaf.iter().map(|&(r, n)| (r, n + 1)).collect::<Vec<_>>();
            trace.window_with_leaf(
                u64::from(window) * 100,
                leaf.iter().map(|v| v.1).sum(),
                &mut stack,
                &mut leaf,
            )?;
        }
        fs::write(
            recordings.join(format!("fictional-{session}.shtrace")),
            trace.finish()?,
        )?;
    }
    observations(dir, &files, &build)
}

fn observations(dir: &Path, files: &Path, build: &str) -> Result<()> {
    let mut records = vec![];
    let mut csv = String::from("choice,action\n");
    for (i, action) in [
        "open_map",
        "close_map",
        "track_quest",
        "read_journal",
        "open_bag",
        "sort_bag",
        "use_item",
        "inspect_item",
        "show_hint",
        "hide_hint",
        "accept_quest",
        "claim_reward",
        "read_letter",
        "mark_trail",
        "open_menu",
        "close_menu",
        "change_theme",
        "open_help",
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("choice.{action}");
        let target = format!("action.{action}");
        csv.push_str(&format!("{key},{target}\n"));
        records.push(json!({
            "id": format!("choice{i}"),
            "source": "menu",
            "subject": key,
            "predicate": "requests",
            "object": target,
            "scope": "quest"
        }));
        // Keep the last two examples unresolved for comparison.
        if i < 16 {
            let selector = format!("0x{:X}", i + 1);
            records.push(json!({
                "id": format!("selector{i}"),
                "source": "menu",
                "subject": target,
                "predicate": "uses_selector",
                "object": selector,
                "scope": "quest.u16"
            }));
            records.push(json!({
                "id": format!("route{i}"),
                "source": "registry",
                "subject": selector,
                "predicate": "routes_to",
                "object": format!("{build}+0x{:X}", location(i as u32)),
                "scope": "quest.u16"
            }));
        }
    }
    fs::write(files.join("choices.csv"), &csv)?;
    // This is a real digest-bound import of synthetic files. The reader's
    // unbound fixture format cannot be used for a published project.
    let facts = json!({
        "schema": "sledgehammer.observations/1",
        "fixture": false,
        "build": build,
        "sources": [
            {
                "id": "menu", "kind": "content", "locator": "choices.csv",
                "sha256": file_sha256(csv.as_bytes()), "reader": "fictional.menu",
                "version": "1", "domain": "quest"
            },
            {
                "id": "registry", "kind": "registration", "locator": "FictionalQuestLab.exe",
                "sha256": build, "reader": "fictional.routes",
                "version": "1", "domain": "quest"
            }
        ],
        "records": records
    });
    fs::write(
        dir.join("observations.json"),
        serde_json::to_vec_pretty(&facts)?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_discover::{evidence, explorer::investigation, project};

    #[test]
    fn refuses_existing_destinations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(create(dir.path()).is_err());
        let file = dir.path().join("keep");
        fs::write(&file, b"keep")?;
        assert!(create(&file).is_err());
        assert!(create(dir.path()).is_err());
        assert_eq!(fs::read(file)?, b"keep");
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(dir.path().join("missing"), &link)?;
            assert!(create(&link).is_err());
        }
        Ok(())
    }

    #[test]
    fn project_remains_browsable_after_inputs_are_removed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("Fictional Quest Lab");
        create(&out)?;
        let active = project::Project::open(&out)?;
        assert_eq!(
            active.main_sha256,
            "60b1de9925e2d6aedbc8affe55be79bfafb7d7d0a8ac83e659f11c281541b810"
        );
        assert_eq!(project::search(&out, "MenuOpen")?.len(), 1);
        let records = active.observations(&out)?;
        let choices = records
            .records()
            .iter()
            .filter(|r| r.predicate == "requests")
            .map(|r| &r.subject)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(choices.len(), 18);
        for (key, expected) in [
            ("choice.open_map", "handler_only"),
            ("choice.open_help", "missing_route"),
        ] {
            let packet =
                evidence::explain(&out, key, &Default::default()).map_err(|e| e.to_string())?;
            assert_eq!(packet.data["outcome"], expected);
        }
        let location = format!("{}+0x1000", active.main_sha256);
        let queue = investigation::query(&out, Some(&location), None, 8)?;
        assert_eq!(queue["total"], 32);
        let item = &queue["items"][0];
        assert_eq!(item["sampling"]["sampled_sessions"], 2);
        assert!(item["direct_citations"]
            .as_array()
            .is_some_and(|list| !list.is_empty()));
        Ok(())
    }
}
