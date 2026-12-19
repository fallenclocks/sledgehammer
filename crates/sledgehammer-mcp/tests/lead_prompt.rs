//! The lead model's starting prompt cannot drift from the tools the server advertises in
//! autopilot mode.

use std::collections::BTreeSet;

use sledgehammer_autopilot::prompt::STARTING_PROMPT;
use sledgehammer_mcp::autopilot::{tools, AUTOPILOT_TOOL_NAMES};
use sledgehammer_mcp::goals_server::OFFLINE_TOOL_NAMES;
use sledgehammer_mcp::{HARVEST_TOOL_NAMES, LIVE_SESSION_TOOL_NAMES, RECIPE_TOOL_NAMES};

/// Every `like_this` word between backticks in `text`.
fn backticked_words(text: &str) -> BTreeSet<String> {
    text.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s)
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_prompt_names_every_autopilot_tool_the_server_advertises() {
    let advertised: Vec<String> = tools()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let mut listed: Vec<&str> = AUTOPILOT_TOOL_NAMES.to_vec();
    listed.sort_unstable();
    let mut got: Vec<&str> = advertised.iter().map(String::as_str).collect();
    got.sort_unstable();
    assert_eq!(got, listed, "the advertised tools and the name list differ");
    let named = backticked_words(STARTING_PROMPT);
    for tool in &advertised {
        assert!(named.contains(tool), "the prompt does not name {tool}");
    }
}

#[test]
fn every_tool_the_prompt_names_exists() {
    let mut known: BTreeSet<String> = OFFLINE_TOOL_NAMES
        .iter()
        .chain(AUTOPILOT_TOOL_NAMES)
        .chain(LIVE_SESSION_TOOL_NAMES)
        .chain(RECIPE_TOOL_NAMES)
        .chain(HARVEST_TOOL_NAMES)
        .map(|s| (*s).to_owned())
        .collect();
    // ... and the fields of a live recipe's steps.
    known.insert("insn_rva".to_owned());
    // The prompt may also name the arguments of the autopilot tools.
    for tool in tools() {
        if let Some(props) = tool["inputSchema"]["properties"].as_object() {
            known.extend(props.keys().cloned());
        }
    }
    for word in backticked_words(STARTING_PROMPT) {
        assert!(
            known.contains(&word),
            "the prompt names `{word}`, which is no tool and no argument of an autopilot tool"
        );
    }
    for tool in [
        "goals_list",
        "autopilot_status",
        "verify_candidates",
        "run_replication",
        "propose_candidate",
        "record_replication",
        "request_approval",
    ] {
        assert!(backticked_words(STARTING_PROMPT).contains(tool), "{tool}");
    }
}

#[test]
fn the_prompt_holds_no_local_path_and_no_name() {
    for bad in [
        "/home/", "/Users/", "/tmp/", "C:\\", "c:\\", "\\\\", "~/", ".exe", "AppData",
    ] {
        assert!(!STARTING_PROMPT.contains(bad), "the prompt holds {bad:?}");
    }
    assert!(!STARTING_PROMPT.contains("http"));
}
