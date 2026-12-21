//! Strict, redacted folder-only discovery tools.
use super::{error, success, Active};
use serde_json::{json, Value};

pub(super) fn tools(local_context: bool) -> [Value; 3] {
    let module_desc = if local_context {
        "Search a listed native companion by registry name, RTTI class, string, role, API, origin or address, or inspect a numeric RVA (returns strings, vtable slots, and registry names in local-context mode). Pass module_sha256 to pin the module. Omit query to list functions. Results belong only to that companion and cannot be used as main EXE addresses."
    } else {
        "Search a listed native companion by role, API, origin or address, or inspect a numeric RVA. Pass module_sha256 to pin the module. Omit query to list functions. Results belong only to that companion and cannot be used as main EXE addresses."
    };
    [
        json!({"name":"game_focus","description":"Focus a goal ID or private single-line question (up to 512 bytes). May create a local goal. Review rivals and abstentions before proposing a main EXE candidate.",
            "inputSchema":{"type":"object","properties":{"question":{"type":"string","minLength":1,"maxLength":512}},"required":["question"],"additionalProperties":false}}),
        json!({"name":"game_module","description":module_desc,
            "inputSchema":{"type":"object","properties":{
                "module_id":{"type":"string","minLength":1},
                "module_sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},
                "query":{"type":"string","maxLength":256},
                "rva":{"type":"integer","minimum":0,"maximum":u32::MAX},
                "limit":{"type":"integer","minimum":1,"maximum":32}
            },"required":["module_id"],"additionalProperties":false}}),
        json!({"name":"game_inventory","description":"Page through current capabilities and prior-build hypotheses. Continue at next_offset until null. Hypotheses require independent verification.",
            "inputSchema":{"type":"object","properties":{"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":50}},"additionalProperties":false}}),
    ]
}

fn number(args: &Value, key: &str, default: usize) -> Option<usize> {
    match args.get(key) {
        None => Some(default),
        Some(value) => usize::try_from(value.as_u64()?).ok(),
    }
}

impl Active {
    pub(super) fn focus(&mut self, args: &Value) -> Value {
        let Some(question) = args["question"].as_str() else {
            return error("Provide a question or goal ID.");
        };
        match self
            .ready
            .focus_with_context(&mut self.goals.workspace, question, self.local_context)
        {
            Ok(report) => success(&report),
            Err(_) => error("Cannot focus this goal. Use a known goal ID or a single-line question of up to 512 bytes and check game_start {}."),
        }
    }

    pub(super) fn module(&self, args: &Value) -> Value {
        let Some(id) = args["module_id"].as_str() else {
            return error("Choose a native companion module_id from game_start.");
        };
        let modules = self.ready.modules();
        if let Some(pin) = args.get("module_sha256") {
            if !pin
                .as_str()
                .is_some_and(|sha| modules.matches_digest(id, sha))
            {
                return error("Companion digest mismatch. Refresh game_start and game_focus.");
            }
        }
        let result = if let Some(rva) = args.get("rva") {
            if args.get("query").is_some() || args.get("limit").is_some() {
                return error("Inspect with module_id, rva and optional module_sha256.");
            }
            rva.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .and_then(|rva| {
                    if self.local_context {
                        modules.inspect_local(id, rva)
                    } else {
                        modules.inspect(id, rva)
                    }
                })
        } else {
            let Some(limit @ 1..=32) = number(args, "limit", 16) else {
                return error("Use a limit between 1 and 32.");
            };
            let query = match args.get("query") {
                None => "",
                Some(Value::String(s)) if s.len() <= 256 && !s.chars().any(char::is_control) => s,
                _ => return error("Use a single-line query of up to 256 bytes."),
            };
            if self.local_context {
                modules.search_local(id, query, limit)
            } else {
                modules.search(id, query, limit)
            }
        };
        match result {
            Some(data) => success(&data),
            None => {
                error("Choose a listed native module and a valid function RVA for that module.")
            }
        }
    }

    pub(super) fn inventory(&self, args: &Value) -> Value {
        let (Some(offset), Some(limit @ 1..=50)) =
            (number(args, "offset", 0), number(args, "limit", 20))
        else {
            return error("Use a nonnegative offset and a limit between 1 and 50.");
        };
        match self.ready.inventory() {
            Ok(inventory) => success(&inventory.page(offset, limit)),
            Err(_) => error("Cannot refresh capabilities. Check game_start {}."),
        }
    }
}
