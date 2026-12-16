//! Opt-in stdio server. Only the operator selects the project and snapshot.
use serde_json::{json, Value};
use sledgehammer_discover::{
    activity::{Client, Scope, Tool},
    explorer::investigation,
    naming::file_sha256,
    project::{Project, Status},
};
use std::path::{Path, PathBuf};

const STALE: &str = "Project unavailable, invalid or changed. Review the active revision and regenerate the connection.";
const USAGE: &str =
    "expected <project> [--pin <digest> [--desktop-activity codex|claude|antigravity|local-check]] [--describe | --client-config codex|claude|antigravity]";
const EXPLAIN: &str = "explain_evidence";
const NEXT: &str = "next_experiment";

fn tools() -> Value {
    Value::Array([(EXPLAIN,"List cited evidence and gaps for a page of unnamed sampled locations or disk inventory."),
        (NEXT,"Suggest a controlled test and a competing explanation for the pinned evidence.")].into_iter().map(|(name,description)|json!({
        "name":name,"description":description,"inputSchema":{"type":"object","properties":{"subject":{"type":"string","description":"Exact subject ID returned by this investigation."},"cursor":{"type":"string","description":"Next cursor from the previous page. Omit when selecting a subject."},"limit":{"type":"integer","minimum":1,"maximum":16}},"not":{"required":["subject","cursor"]},"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"openWorldHint":false}
    })).collect())
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Controls {
    hits: u64,
    trials: u64,
}
#[derive(serde::Deserialize, serde::Serialize)]
struct Counts {
    positive: u64,
    positive_trials: u64,
    sessions: u64,
    matched_negative: Option<Controls>,
    confounder: Option<Controls>,
}
#[derive(serde::Deserialize, serde::Serialize)]
struct Split {
    candidate: Option<Counts>,
    rival: Option<Counts>,
    margin: Option<f64>,
    margin_is_lower_bound: bool,
}
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Supported,
    Rejected,
    InsufficientEvidence,
}
#[derive(serde::Deserialize, serde::Serialize)]
struct Pair {
    candidate_rva: u32,
    rival_rva: u32,
    verdict: Verdict,
    plan_sha256: String,
    manual: Option<u64>,
    independent_marker: Option<u64>,
    train: Split,
    test: Split,
}

fn pair_for(row: &Value) -> Result<Value, &'static str> {
    let Some(value) = row.get("paired_comparison") else {
        return Ok(Value::Null);
    };
    let pair: Pair = serde_json::from_value(value.clone()).map_err(|_| STALE)?;
    let id = row["id"].as_str().ok_or(STALE)?;
    let (build, _) = id.split_once('+').ok_or(STALE)?;
    let candidate = format!("{build}+0x{:X}", pair.candidate_rva);
    let rival = format!("{build}+0x{:X}", pair.rival_rva);
    if !sledgehammer_scan::is_valid_sha256(&pair.plan_sha256)
        || candidate == rival
        || (id != candidate && id != rival)
    {
        return Err(STALE);
    }
    let mut result = json!(pair);
    result["citation"] = json!("comparison:held-out");
    result["other_subject"] = json!(if id == candidate { rival } else { candidate });
    Ok(result)
}

// Never copy the full report, free text, links, notes, or underlying errors.
fn subject(row: &Value) -> Result<Value, &'static str> {
    let direct = row["direct_citations"].as_array().ok_or(STALE)?;
    let mut facts = Vec::new();
    for (i, f) in row["evidence"].as_array().ok_or(STALE)?.iter().enumerate() {
        let (arm, group) = match f["kind"].as_str() {
            Some("static" | "string" | "vtable") => ("D", "image"),
            Some("sampling") => ("C", "sampling"),
            Some("global") => ("C", "image"),
            Some("observation") => ("T", "observation"),
            _ => continue,
        };
        let citation = format!("{arm}{}", i + 1);
        if f["id"] != citation {
            return Err(STALE);
        }
        let mut fact = json!({"citation":citation,"source_group":group,"kind":f["kind"],"direct":direct.contains(&f["id"])});
        if group == "sampling" {
            for key in ["leaf_hits", "windows", "stack_hits", "sampled_sessions"] {
                fact[key] = json!(row["sampling"][key].as_u64());
            }
            fact["coverage"] = json!(if fact["leaf_hits"].is_null() {
                "unknown"
            } else {
                "reported"
            });
        }
        facts.push(fact);
    }
    let comparison = row["comparison"]
        .as_str()
        .filter(|v| {
            matches!(
                *v,
                "supported" | "rejected" | "rival" | "insufficient_evidence"
            )
        })
        .unwrap_or("unavailable");
    // investigation::query already checked the build+hex subject against the queue.
    Ok(
        json!({"subject":row["id"],"facts":facts,"comparison":comparison,"paired_comparison":pair_for(row)?,
        "interpretation":match comparison {
            "rejected"=>"Contrary evidence. The candidate failed a prediction.",
            "supported"=>"Association only. An independent state outcome is missing.",
            "rival"=>"Comparator in a paired test. Its designation is not a verdict.",
            _=>"Missing or insufficient comparison evidence. No contradiction established."
        },
        "gap": if direct.is_empty() {"No direct citation. Activity alone cannot identify a role."} else {"Direct cues still need an independent outcome check."}}),
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    subject: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

fn snapshot(dir: &Path, args: &Value) -> Result<Value, &'static str> {
    let selection: Selection =
        serde_json::from_value(args.clone()).map_err(|_| "Invalid selection")?;
    let limit = selection.limit.unwrap_or(16);
    let selected = selection.subject.as_deref();
    let cursor = selection.cursor.as_deref();
    if args
        .as_object()
        .is_none_or(|o| o.values().any(Value::is_null))
        || !(1..=16).contains(&limit)
        || (selected.is_some() && cursor.is_some())
        || selected.is_some_and(|id| id.len() > 75)
        || cursor.is_some_and(|c| c.len() > 85)
    {
        return Err("Choose a subject or cursor and a limit of 1 to 16");
    }
    let project = Project::open(dir).map_err(|_| STALE)?;
    let indexed = project
        .sources
        .iter()
        .filter(|s| s.status == Status::Indexed)
        .count();
    let mut data = json!({"build":project.main_sha256,"revision":project.revision,"import_sha256":null,
        "inventory":{"citation":"inventory","sources":project.sources.len(),"indexed":indexed},
        "subjects":[],"total":0,"scope":"Disk inventory only. No imported comparison or sampled activity available."});
    let publication = investigation::publication(dir, &project).map_err(|_| STALE)?;
    if let Some(report) = &publication {
        data["report_sha256"] = json!(report.entry_sha256);
    }
    if publication.is_some_and(|report| report.recordings) {
        let packet = investigation::query(dir, selected, cursor, limit)
            .map_err(|_| "Invalid selection or stale investigation. Check the pin and report.")?;
        if selected.is_some_and(|id| packet["items"][0]["id"] != id) {
            return Err("Expected an exact subject ID");
        };
        if packet["revision"] != data["revision"]
            || packet["report_sha256"] != data["report_sha256"]
        {
            return Err(STALE);
        }
        data["import_sha256"] = packet["import_sha256"].clone();
        data["total"] = packet["total"].clone();
        data["next"] = packet["next"].clone();
        data["subjects"] = Value::Array(
            packet["items"]
                .as_array()
                .ok_or(STALE)?
                .iter()
                .map(subject)
                .collect::<Result<_, _>>()?,
        );
        data["scope"]=json!("At most 16 unnamed leaf locations per page. Null counts are unknown. Positive and control counts are labeled trial hits, not independent session counts. Hits and windows from one recording are correlated. Image cues share a build. Observation independence is unknown. Leaf coverage may be incomplete. No role or signature is verified.");
    } else if selected.is_some() || cursor.is_some() {
        return Err(STALE);
    }
    let inputs = json!([
        data["build"],
        data["revision"],
        data["import_sha256"],
        data["report_sha256"]
    ]);
    data["pin"] = json!(file_sha256(inputs.to_string().as_bytes()));
    Ok(data)
}

/// A fixed, local evidence view. No developer session or live link exists here.
pub struct Assistant {
    dir: PathBuf,
    data: Value,
    activity: Option<Client>,
}

impl Assistant {
    /// Display label and verified scope for explicitly opted-in stdio sessions.
    pub fn desktop_activity(&self) -> Option<(Scope, Client)> {
        let client = self.activity?;
        Some((
            Scope::new(
                &self.dir,
                self.data["build"].as_str()?,
                self.data["revision"].as_str()?,
                self.data["report_sha256"].as_str(),
            )?,
            client,
        ))
    }

    /// Map only this server's fixed tool allowlist to public activity categories.
    pub fn activity_tool(&self, name: &str) -> Option<Tool> {
        match name {
            EXPLAIN => Some(Tool::ExplainEvidence),
            NEXT => Some(Tool::NextExperiment),
            _ => None,
        }
    }

    fn initialize(&self, params: &Value) -> Value {
        let mut init = super::initialize(params, "assistant-read-only", &tools());
        for k in ["pin", "build", "revision", "import_sha256"] {
            init["serverInfo"][k] = self.data[k].clone();
        }
        init["instructions"]=json!("Cite pin, subject and fact ID for each claim. Separate observations from hypotheses. Do not infer independence, claim approval, or present an experiment as performed.");
        init
    }

    fn call(&self, p: &Value) -> Result<Value, &'static str> {
        if !matches!(p["name"].as_str(), Some(EXPLAIN | NEXT)) {
            return Err("Tool or arguments unavailable in assistant mode");
        }
        let mut data = snapshot(&self.dir, p.get("arguments").unwrap_or(&json!({})))?;
        if data["pin"] != self.data["pin"] {
            return Err(STALE);
        }
        if p["name"] == NEXT {
            let first = &data["subjects"][0];
            let gap = if first.is_null() {
                "Prepare a labeled synthetic recording import and publish the investigation before choosing a candidate."
            } else if first["comparison"] == "rejected" {
                "Retain the failed prediction as contrary evidence. Choose a new rival before collecting fresh trials."
            } else {
                "Freeze the candidate and a rival before inspecting held-out sessions."
            };
            data["proposal"] = json!({"status":"proposal_only","candidate":first["subject"],"rival_location":first["paired_comparison"]["other_subject"],
                "first_step":gap,"rival":"Activity tracks a shared notification rather than the target state change.",
                "test":"In separate synthetic sessions alternate successful changes, identical prompts without change, and idle controls. Record outcomes independently and compare equal before/after windows for both locations on held-out sessions.",
                "contradiction":"Similar activity on no-change prompts weakens the state-change prediction. Missing leaf coverage is inconclusive."});
        }
        Ok(data)
    }

    /// Process a single MCP request, ignoring notifications.
    pub fn handle(&self, msg: &Value) -> Option<Value> {
        let id = msg.get("id")?;
        let p = &msg["params"];
        let result = match msg["method"].as_str() {
            Some("initialize") => self.initialize(p),
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools":tools()}),
            Some("tools/call") => match self.call(p) {
                Ok(v) => {
                    json!({"content":[{"type":"text","text":v.to_string()}],"structuredContent":v})
                }
                Err(e) => json!({"content":[{"type":"text","text":e}],"isError":true}),
            },
            _ => {
                return Some(
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}}),
                )
            }
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }
}

/// Open a pinned server or print an explicit local description/configuration.
/// # Errors
/// Fails closed on invalid options, unavailable evidence or a changed pin.
pub fn launch(args: &[String]) -> Result<Option<Assistant>, &'static str> {
    let (project, rest) = args.split_first().ok_or(USAGE)?;
    let dir = std::path::absolute(project).map_err(|_| STALE)?;
    let data = snapshot(&dir, &json!({}))?;
    let (activity, pinned, rest) = match rest {
        [flag, pin, tail @ ..] if flag == "--pin" => {
            if data["pin"] != *pin {
                return Err(STALE);
            }
            match tail {
                [flag, label, remaining @ ..] if flag == "--desktop-activity" => {
                    let client = match label.as_str() {
                        "codex" => Client::Codex,
                        "claude" => Client::Claude,
                        "antigravity" => Client::Antigravity,
                        "local-check" if remaining.is_empty() => Client::LocalCheck,
                        _ => return Err(USAGE),
                    };
                    (Some((label, client)), true, remaining)
                }
                _ => (None, true, tail),
            }
        }
        _ => (None, false, rest),
    };
    let server = Assistant {
        dir,
        data,
        activity: activity.map(|(_, client)| client),
    };
    match rest {
        // Serving needs the pin the client was configured with. Without one the
        // server would answer from whatever snapshot is current at startup.
        [] if pinned => return Ok(Some(server)),
        [flag] if flag == "--describe" && activity.is_none() => {
            println!("{}", server.initialize(&Value::Null)["serverInfo"])
        }
        [flag, client] if flag == "--client-config" => {
            let exe = std::env::current_exe().map_err(|_| STALE)?;
            let command = exe.to_str().ok_or(STALE)?;
            let path = server.dir.to_str().ok_or(STALE)?;
            if command.chars().chain(path.chars()).any(char::is_control) {
                return Err(STALE);
            }
            let mut args = vec![
                "--assistant-project",
                path,
                "--pin",
                server.data["pin"].as_str().ok_or(STALE)?,
            ];
            if let Some((label, _)) = activity {
                if label != client {
                    return Err(USAGE);
                }
                args.extend(["--desktop-activity", label]);
            }
            let args = json!(args);
            match client.as_str() {
                "codex" => println!(
                    "[mcp_servers.sledgehammer_research]\ncommand = {}\nargs = {args}",
                    json!(command)
                ),
                "antigravity" => println!(
                    "{}",
                    json!({"mcpServers":{"sledgehammer_research":{"command":command,"args":args}}})
                ),
                "claude" => println!(
                    "{}",
                    json!({"mcpServers":{"sledgehammer_research":{"type":"stdio","command":command,"args":args}}})
                ),
                _ => return Err(USAGE),
            }
        }
        _ => return Err(USAGE),
    }
    Ok(None)
}
