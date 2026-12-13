//! Project evidence tools: the same read-only packets as the CLI's
//! `evidence`, `inspect-struct`, `function-evidence` and `slice` commands,
//! plus `audit_consistency`, the CLI's `audit`.
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sledgehammer_discover::audit::{self, Critique, Proposal};
use sledgehammer_discover::evidence::{self, Direction, Page, MAX_LIMIT};

/// An attached project and the exact bytes of its main executable.
pub(crate) struct Attached {
    pub dir: PathBuf,
    pub exe: Vec<u8>,
}

fn text<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is required"))
}

fn page(args: &Value) -> Page {
    Page {
        cursor: args
            .get("cursor")
            .and_then(Value::as_str)
            .map(str::to_owned),
        limit: args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|v| usize::try_from(v).unwrap_or(MAX_LIMIT)),
    }
}

fn packet(result: Result<evidence::Packet, evidence::Error>) -> Result<Value, String> {
    match result {
        Ok(p) => serde_json::to_value(p).map_err(|e| e.to_string()),
        // A typed refusal is an answer, so callers can react to a stale cursor.
        Err(e) => serde_json::to_value(e).map_err(|e| e.to_string()),
    }
}

/// Run one project tool.
pub(crate) fn call(project: &Attached, name: &str, args: &Value) -> Option<Result<Value, String>> {
    let dir: &Path = &project.dir;
    let run = || -> Result<Value, String> {
        match name {
            "structure" => {
                let depth = args
                    .get("depth")
                    .map_or(Ok(2), |d| d.as_u64().ok_or("invalid depth"))?;
                sledgehammer_discover::structure::query(
                    dir,
                    text(args, "function")?,
                    depth as usize,
                    Some(&project.exe),
                    None,
                )
            }
            "investigate" => {
                let optional = |key| args.get(key).map(|_| text(args, key)).transpose();
                let limit = if args.get("limit").is_some() {
                    page(args).limit.ok_or("invalid limit")?
                } else {
                    5
                };
                let result = sledgehammer_discover::explorer::investigation::query(
                    dir,
                    optional("function")?,
                    optional("cursor")?,
                    limit,
                )?;
                if result["build"] != sledgehammer_discover::naming::file_sha256(&project.exe) {
                    return Err("investigation project changed build".into());
                }
                Ok(result)
            }
            "evidence" => packet(evidence::explain(dir, text(args, "query")?, &page(args))),
            "inspect_struct" => packet(evidence::inspect_struct(
                dir,
                text(args, "owner")?,
                &page(args),
            )),
            "function_evidence" => packet(evidence::function_evidence(
                dir,
                text(args, "function")?,
                &page(args),
            )),
            "audit_consistency" => audit_consistency(project, args),
            _ => {
                let site = text(args, "site")?;
                let site = site
                    .strip_prefix("0x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .ok_or("site must be hex like 0x1A2B")?;
                let direction = match args.get("direction").and_then(Value::as_str) {
                    None | Some("definitions") => Direction::Definitions,
                    Some("uses") => Direction::Uses,
                    Some(_) => return Err("direction is definitions or uses".into()),
                };
                let operand = args
                    .get("operand")
                    .and_then(Value::as_str)
                    .unwrap_or("base");
                packet(evidence::slice_dataflow(
                    dir,
                    &project.exe,
                    text(args, "function")?,
                    site,
                    operand,
                    direction,
                    &page(args),
                ))
            }
        }
    };
    matches!(
        name,
        "evidence"
            | "structure"
            | "investigate"
            | "inspect_struct"
            | "function_evidence"
            | "slice_dataflow"
            | "audit_consistency"
    )
    .then(run)
}

fn audit_consistency(project: &Attached, args: &Value) -> Result<Value, String> {
    let proposal: Proposal = serde_json::from_value(
        args.get("proposal")
            .cloned()
            .ok_or("proposal is required")?,
    )
    .map_err(|e| format!("proposal: {e}"))?;
    let critiques: Vec<Critique> = match args.get("critiques") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("critiques: {e}"))?,
    };
    let refused = |e: evidence::Error| serde_json::to_value(e).map_err(|e| e.to_string());
    let contracts = args
        .get("contracts")
        .map(|pair| serde_json::from_value(pair.clone()))
        .transpose()
        .map_err(|e| format!("contracts: {e}"))?;
    let checked = match audit::audit_with_contracts(
        &project.dir,
        Some(&project.exe),
        &proposal,
        contracts.as_ref(),
    ) {
        Ok(a) => a,
        Err(e) => return refused(e),
    };
    if critiques.is_empty() {
        return serde_json::to_value(checked).map_err(|e| e.to_string());
    }
    match audit::review(&project.dir, checked, critiques) {
        Ok(r) => serde_json::to_value(r).map_err(|e| e.to_string()),
        Err(e) => refused(e),
    }
}

/// Tool definitions, listed only when a project is attached.
pub(crate) fn tools() -> Value {
    let paging = json!({
        "cursor": { "type": "string", "description": "next from the previous packet; tied to the project revision" },
        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LIMIT }
    });
    let with = |extra: Value, required: &[&str]| {
        let mut props = paging.clone();
        if let (Some(p), Some(e)) = (props.as_object_mut(), extra.as_object()) {
            p.extend(e.clone());
        }
        json!({ "type": "object", "properties": props, "required": required })
    };
    let function = json!({ "type": "string", "description": "Build-scoped function: <module sha256>+0x<rva>" });
    json!([
        {
            "name":"investigate",
            "description":"Read the current report's unnamed leaf queue in evidence order. Use either a build-scoped function or the last next cursor. Check alternatives independently. No model predictions or approvals.",
            "inputSchema":with(json!({"function":function,"limit":{"type":"integer","minimum":1,"maximum":16}}),&[])
        },
        {
            "name": "evidence",
            "description": "Explain an exact key from the project: outcome, handlers, writers, fields, and every supporting and conflicting fact with its source (supplied or derived). Paged.",
            "inputSchema": with(json!({ "query": { "type": "string" } }), &["query"])
        },
        {
            "name": "structure",
            "description": "Bounded callers and callees, local control flow, and field hypotheses scoped to this function and its helpers. Static evidence only.",
            "inputSchema": {"type":"object","additionalProperties":false,"required":["function"],"properties":{"function":function,"depth":{"type":"integer","minimum":1,"maximum":2}}}
        },
        {
            "name": "inspect_struct",
            "description": "Fields observed on one owner: offset, width, writer and reader functions, overlapping intervals, and whether the owner was named by an observation or inferred. Paged.",
            "inputSchema": with(json!({ "owner": { "type": "string" } }), &["owner"])
        },
        {
            "name": "function_evidence",
            "description": "Observed and derived facts about one function: routes to it, callers, callees and field effects. Paged.",
            "inputSchema": with(json!({ "function": function }), &["function"])
        },
        {
            "name": "slice_dataflow",
            "description": "Bounded slice inside one function: the definitions of the memory operand base at a site, or the memory sites that use a definition. Reports branch ambiguity and cutoffs; never guesses.",
            "inputSchema": with(json!({
                "function": function,
                "site": { "type": "string", "description": "Instruction RVA, hex like 0x1A2B" },
                "direction": { "type": "string", "enum": ["definitions", "uses"] },
                "operand": { "type": "string", "enum": ["base"] }
            }), &["function", "site"])
        },
        {
            "name": "audit_consistency",
            "description": "Check a naming proposal against the project's facts and the module's argument registers, without a model. Each issue is a proven contradiction or missing evidence, with the differing fact IDs. Optional critiques can only keep or worsen the outcome. consistent_with_packet is never an approval.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "proposal": {
                        "type": "object",
                        "description": "subject (<sha256>+0x<rva>), status (inferred_role|subsystem_only|unknown), label, tags, support, against, alternative, next_check, signature (fn(ptr, f32) -> void), fields (owner+0x28:u16)"
                    },
                    "contracts": {
                        "type": "object",
                        "description": "Optional revision-bound comparison of reviewed and proposed native contracts. Agreement never authorizes use.",
                        "required": ["subject", "revision", "contract_revision", "reviewed", "proposed"]
                    },
                    "critiques": {
                        "type": "array",
                        "description": "Optional critic results: subject, outcome (contradicted|needs_evidence|consistent_with_packet), facts, reason, next_observation",
                        "items": { "type": "object" }
                    }
                },
                "required": ["proposal"]
            }
        }
    ])
}
