//! Read-only access to a published investigation. This server has no game
//! image, name book, live connection or user-selectable filesystem tools.
use serde_json::{json, Value};
use sledgehammer_discover::{
    explorer::investigation,
    next_session::{recommend, Known, Policy, Stage},
};
use std::{collections::BTreeMap, io::Read, path::PathBuf};

/// Only the operator can supply a comparison plan and recording root.
pub struct Research {
    project: PathBuf,
    identity: Value,
    comparison: Option<(PathBuf, Vec<u8>)>,
    discovery: bool,
}

fn identity(v: &Value) -> Value {
    json!([v["build"], v["revision"], v["import_sha256"]])
}

impl Research {
    /// Start from the current report. No EXE or live inputs are accepted.
    ///
    /// # Errors
    /// Returns an error for stale inputs, missing options or incompatible modes.
    pub fn open(args: &[String]) -> Result<Self, String> {
        let mut opts = BTreeMap::new();
        for pair in args.chunks(2) {
            if pair.len() != 2
                || !matches!(
                    pair[0].as_str(),
                    "--project" | "--comparison" | "--recordings" | "--differential"
                )
                || pair[1].starts_with("--")
                || pair[1].is_empty()
                || opts
                    .insert(pair[0].as_str(), PathBuf::from(&pair[1]))
                    .is_some()
            {
                return Err(
                    "expected --project <dir> [--recordings <dir> (--differential|--comparison) <plan.json>]".into(),
                );
            }
        }
        let project = opts.remove("--project").ok_or("missing --project")?;
        let discovery = opts.contains_key("--differential");
        if let Some(plan) = opts.remove("--differential") {
            if opts.insert("--comparison", plan).is_some() {
                return Err(
                    "select either discovery or held-out comparison per research session".into(),
                );
            }
        }
        let comparison = match (opts.remove("--recordings"), opts.remove("--comparison")) {
            (None, None) => None,
            (Some(folder), Some(plan)) => {
                const MAX: usize = 16 << 20;
                let mut bytes = Vec::new();
                std::fs::File::open(plan)
                    .and_then(|f| f.take((MAX + 1) as u64).read_to_end(&mut bytes))
                    .map_err(|e| e.to_string())?;
                if bytes.len() > MAX {
                    return Err("research plan exceeds 16 MiB".into());
                }
                Some((folder, bytes))
            }
            _ => return Err("supply --recordings with --comparison or --differential".into()),
        };
        let identity = identity(&investigation::query(&project, None, None, 1)?);
        Ok(Self {
            project,
            identity,
            comparison,
            discovery,
        })
    }
    fn tools(&self) -> Vec<Value> {
        let mut tools = super::evidence::tools()
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["name"] == "investigate")
            .cloned()
            .collect::<Vec<_>>();
        tools.push(json!({"name":"plan_test","description":"Suggest a matched comparison between two proposed explanations. No recording or approval.",
            "inputSchema":{"type":"object","additionalProperties":false,"required":["function","hypothesis","alternative"],
            "properties":{"function":{"type":"string"},"hypothesis":{"type":"string","maxLength":200},
            "alternative":{"type":"string","maxLength":200}}}}));
        if self.discovery {
            tools.push(json!({"name":"diff_traces","description":"Rank leaf locations on the operator-selected training plan only. No function identity or approval.",
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false}}))
        } else if self.comparison.is_some() {
            tools.push(json!({"name":"compare_recordings","description":"Score the fixed operator-supplied comparison against the matching recording import. Association only.",
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false}}))
        }
        tools
    }
    fn query(
        &self,
        subject: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Value, String> {
        let packet = investigation::query(&self.project, subject, cursor, limit)?;
        if identity(&packet) != self.identity {
            return Err("project inputs changed, restart research".into());
        }
        Ok(packet)
    }
    fn call(&self, params: &Value) -> Result<Value, String> {
        let args = &params["arguments"];
        let text = |key| {
            args.get(key)
                .map(|v| v.as_str().ok_or("expected text"))
                .transpose()
        };
        match params["name"].as_str() {
            Some("investigate") => {
                let limit = args
                    .get("limit")
                    .map_or(Ok(5), |v| v.as_u64().ok_or("invalid limit"))?;
                self.query(text("function")?, text("cursor")?, limit as usize)
            }
            Some("plan_test") => {
                let subject = text("function")?.ok_or("expected function")?;
                let packet = self.query(Some(subject), None, 1)?;
                let role = |key| {
                    text(key)?
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && s.chars().count() <= 200)
                        .map(str::to_owned)
                        .ok_or("expected a short explanation")
                };
                let (hypothesis, alternative) = (role("hypothesis")?, role("alternative")?);
                if hypothesis.eq_ignore_ascii_case(&alternative) {
                    return Err("need distinct explanations".into());
                }
                let next = recommend(
                    &Known {
                        supported: false,
                        unindexed_harvest: false,
                        usable_harvest: false,
                        credible_links: 0,
                        stage: Stage::None,
                        world_systems_missing: false,
                        competing_roles: vec![hypothesis, alternative],
                        pass_gains: vec![],
                        blocked: None,
                        covered: vec!["Leaf activity".into()],
                        missing: vec!["An independent outcome".into()],
                    },
                    &Policy::default(),
                );
                Ok(
                    json!({"function":packet["items"][0]["id"],"recommendation":next,
                    "next_check":packet["items"][0]["next_check"],
                    "requirements":"Freeze a rival location and prediction. Use independent leaf sessions and at least five usable positives, matched negatives and confounders per split.",
                    "status":"proposal_only"}),
                )
            }
            Some(name @ ("diff_traces" | "compare_recordings"))
                if self.discovery == (name == "diff_traces")
                    && (args.is_null() || args.as_object().is_some_and(|a| a.is_empty())) =>
            {
                let (folder, plan) = self.comparison.as_ref().ok_or("no operator plan")?;
                self.query(None, None, 1)?;
                let evaluate = if self.discovery {
                    investigation::discover
                } else {
                    investigation::compare
                };
                let result = evaluate(&self.project, folder, plan)?;
                self.query(None, None, 1)?;
                Ok(result)
            }
            _ => Err("tool or arguments unavailable in read-only research mode".into()),
        }
    }
    /// Process one stdio MCP message. The allowlist is enforced on every call.
    pub fn handle(&self, msg: &Value) -> Option<Value> {
        let id = msg.get("id")?;
        let params = &msg["params"];
        let result = match msg["method"].as_str() {
            Some("initialize") => {
                let mut v = super::initialize(params);
                v["instructions"]=json!("Investigate sampled locations. Keep a competing explanation and test predictions on independent evidence. These tools cannot assign names, prove behavior or modify the game.");
                v
            }
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools":self.tools()}),
            Some("tools/call") => match self.call(params) {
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
