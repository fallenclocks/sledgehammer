//! The `live_*` tools: value scans and hardware watchpoints in the running game, over
//! the recorder's live link (see `sledgehammer_recorder::protocol`).
//!
//! Typical use: the developer plays; the model scans for the ammo count shown on screen
//! (`live_scan` with a type), asks them to fire once, narrows (`live_scan` with
//! `decreased`), confirms with `live_write`, then `live_watch`es what is left and asks
//! them to fire again. `live_hits` names the functions that wrote it, innermost first,
//! and those observations cannot certify a proposed role.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};

use serde_json::{json, Value};
use sledgehammer_recorder::memscan::ValueType;
use sledgehammer_recorder::protocol::PIPE_NAME;
use sledgehammer_scan::rtti::undecorate_type_name;
use sledgehammer_scan::Rva;

use crate::{evidence_name, hex, Session};

/// Sends one request and returns the reply. Replaceable for tests.
pub type LiveLink = Box<dyn FnMut(&Value) -> Result<Value, String> + Send>;

/// State of the live tools in a session.
pub(crate) struct Live {
    link: LiveLink,
    /// `Some(true)` once the game's build matched this EXE.
    checked: Option<bool>,
    /// What the watched values are stored as, to show old and new values.
    watch_type: ValueType,
    /// Function starts a watchpoint caught.
    pub(crate) seen: HashSet<u32>,
}

impl Default for Live {
    fn default() -> Self {
        Self::with_link(pipe_link(PIPE_NAME.to_owned()))
    }
}

impl Live {
    pub(crate) fn with_link(link: LiveLink) -> Self {
        Self {
            link,
            checked: None,
            watch_type: ValueType::I32,
            seen: HashSet::new(),
        }
    }
}

/// The named-pipe link to `\\.\pipe\<name>` (Windows; elsewhere every call fails).
pub fn pipe_link(name: String) -> LiveLink {
    Box::new(move |req: &Value| {
        let path = format!(r"\\.\pipe\{name}");
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "no game with the live link at {path} ({e}). The developer starts the game with Record-<game>.cmd; the link is up while the recording runs"
                )
            })?;
        let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        line.push(b'\n');
        f.write_all(&line).map_err(|e| e.to_string())?;
        let mut reply = String::new();
        BufReader::new(f)
            .read_line(&mut reply)
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&reply).map_err(|e| format!("bad reply from the game: {e}"))
    })
}

fn addr_value(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let s = s.trim();
            s.strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .map_or_else(|| s.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        }
        _ => None,
    }
}

fn type_arg(args: &Value) -> Result<Option<ValueType>, String> {
    match args.get("type") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|_| format!("type must be u8, i16, i32, i64, f32 or f64, not {v}")),
    }
}

fn filter_arg(args: &Value) -> Result<Value, String> {
    let op = args
        .get("op")
        .and_then(Value::as_str)
        .ok_or("op is required")?;
    let num = |k: &str| {
        args.get(k)
            .and_then(Value::as_f64)
            .ok_or_else(|| format!("{op} needs {k} (a number)"))
    };
    Ok(match op {
        "exact" | "increased_by" | "decreased_by" => json!({ "op": op, "value": num("value")? }),
        "range" => json!({ "op": "range", "value": [num("min")?, num("max")?] }),
        "any" | "changed" | "unchanged" | "increased" | "decreased" => json!({ "op": op }),
        other => return Err(format!("unknown op {other}")),
    })
}

fn decode(ty: ValueType, bits: u64) -> f64 {
    ty.decode(&bits.to_le_bytes())
}

impl Session {
    /// Replaces how the live tools reach the game (tests; another pipe name).
    pub fn set_live_link(&mut self, link: LiveLink) {
        self.live = Live::with_link(link);
    }

    fn ask(&mut self, req: &Value) -> Result<Value, String> {
        if self.live.checked.is_none() {
            let st = (self.live.link)(&json!({ "cmd": "status" }))?;
            let sha = st.get("exe_sha256").and_then(Value::as_str).unwrap_or("");
            self.live.checked = Some(sha.eq_ignore_ascii_case(&self.exe_sha256));
        }
        if self.live.checked == Some(false) {
            self.live.checked = None;
            return Err(
                "the running game is a different build from this EXE; open the matching EXE".into(),
            );
        }
        let reply = (self.live.link)(req)?;
        if reply.get("ok") == Some(&json!(true)) {
            Ok(reply)
        } else {
            self.live.checked = None;
            Err(reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("the game refused the request")
                .to_owned())
        }
    }

    pub(crate) fn live_status(&mut self) -> Result<Value, String> {
        self.live.checked = None;
        self.ask(&json!({ "cmd": "status" }))
    }

    pub(crate) fn live_scan(&mut self, args: &Value) -> Result<Value, String> {
        let filter = filter_arg(args)?;
        let req = match type_arg(args)? {
            Some(ty) => {
                let mut r = json!({ "cmd": "scan_first", "ty": ty, "filter": filter });
                if let Some(t) = args.get("tolerance").and_then(Value::as_f64) {
                    r["tolerance"] = json!(t);
                }
                self.live.watch_type = ty;
                r
            }
            None => json!({ "cmd": "scan_next", "filter": filter }),
        };
        let mut r = self.ask(&req)?;
        r["next"] = json!(match r.get("candidates").and_then(Value::as_u64) {
            Some(0) => "nothing left: start again with a type, a wider range or another type (health is often f32)",
            Some(1..=4) => "few enough: check them with live_candidates (and live_write to be sure), then live_watch them",
            _ => "ask the player to change the value (fire, take damage, spend money), then narrow with live_scan without a type",
        });
        Ok(r)
    }

    pub(crate) fn live_candidates(&mut self, args: &Value) -> Result<Value, String> {
        let (limit, offset) = crate::page(args);
        self.ask(&json!({ "cmd": "candidates", "offset": offset, "limit": limit }))
    }

    pub(crate) fn live_write(&mut self, args: &Value) -> Result<Value, String> {
        let addr = args
            .get("addr")
            .and_then(addr_value)
            .ok_or("addr is required")?;
        let ty = type_arg(args)?.unwrap_or(self.live.watch_type);
        let value = args
            .get("value")
            .and_then(Value::as_f64)
            .ok_or("value is required")?;
        self.ask(&json!({ "cmd": "write", "addr": addr, "ty": ty, "value": value }))
    }

    pub(crate) fn live_watch(&mut self, args: &Value) -> Result<Value, String> {
        if args.get("stop").and_then(Value::as_bool) == Some(true) {
            return self.ask(&json!({ "cmd": "unwatch" }));
        }
        let ty = type_arg(args)?.unwrap_or(self.live.watch_type);
        let kind = args.get("kind").and_then(Value::as_str).unwrap_or("write");
        if kind != "write" && kind != "access" {
            return Err("kind must be write or access".into());
        }
        let addrs: Vec<u64> = args
            .get("addrs")
            .and_then(Value::as_array)
            .ok_or("addrs (1 to 4 addresses) is required")?
            .iter()
            .map(|v| addr_value(v).ok_or_else(|| format!("bad address {v}")))
            .collect::<Result<_, _>>()?;
        let specs: Vec<Value> = addrs
            .iter()
            .map(|a| json!({ "addr": a, "len": ty.size(), "kind": kind }))
            .collect();
        self.live.watch_type = ty;
        let mut r = self.ask(&json!({ "cmd": "watch", "specs": specs }))?;
        r["next"] = json!("ask the player to do the action again, then call live_hits");
        Ok(r)
    }

    pub(crate) fn live_hits(&mut self) -> Result<Value, String> {
        let r = self.ask(&json!({ "cmd": "hits" }))?;
        let ty = self.live.watch_type;
        let hits: Vec<Value> = r
            .get("hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|h| {
                let functions: Vec<Value> = h
                    .get("functions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|f| match f.as_u64().and_then(|f| u32::try_from(f).ok()) {
                        Some(f) => {
                            self.live.seen.insert(f);
                            let mut v = json!({ "rva": hex(Rva(f)) });
                            if let Some(n) = self.book.get(Rva(f)) {
                                v["name"] = json!(n.name);
                                v["evidence"] = json!(evidence_name(n.evidence));
                            }
                            v
                        }
                        None => Value::Null,
                    })
                    .collect();
                let bits = |k: &str| h.get(k).and_then(Value::as_u64).unwrap_or(0);
                let mut v = json!({
                    "watch": h.get("slot"),
                    "count": h.get("count"),
                    "functions": functions,
                    "old": decode(ty, bits("old_bits")),
                    "new": decode(ty, bits("last_bits")),
                });
                if let Some(a) = h.get("access").filter(|a| a.is_object()) {
                    let mut a = a.clone();
                    if let Some(c) = a.get("class").and_then(Value::as_str) {
                        a["class"] = json!(undecorate_type_name(c));
                    }
                    for k in ["insn_rva", "global_rva", "vtable_rva"] {
                        if let Some(r) = a.get(k).and_then(Value::as_u64) {
                            a[k] = json!(format!("{r:#x}"));
                        }
                    }
                    if let Some(o) = a.get("offset").and_then(Value::as_i64) {
                        a["offset"] = json!(format!("{o:#x}"));
                    }
                    v["access"] = a;
                }
                v
            })
            .collect();
        Ok(json!({
            "state": r.get("state"),
            "hits": hits,
            "legend": "each hit is one call path that touched the watched value: functions[0] did the access, the rest are its callers. The first function is often a shared setter; the callers tell damage from healing. access: the instruction that did it; form field = [object + offset] (class = the object's RTTI class when it has a vtable), array = [base + index*scale + offset] (one entity's slot in a per-property array), global = a global of the EXE. Name the data too (Ped field +0x280 = health) in the reasoning. These observations do not certify a proposed role",
        }))
    }
}

/// The tool definitions.
pub(crate) fn tools() -> Value {
    let types = json!({ "type": "string", "enum": ["u8", "i16", "i32", "i64", "f32", "f64"] });
    json!([
        {
            "name": "live_status",
            "description": "Is the game running with the live link (started by Record-<game>.cmd), is it this EXE's build, and what scan or watch is in progress.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "live_scan",
            "description": "Find where the running game keeps a value by how it changes. With type: a new scan (op exact with value, range with min and max, or any). Without type: narrow the last scan (op exact, changed, unchanged, increased, decreased, increased_by or decreased_by). Ask the player to change the value between scans.",
            "inputSchema": { "type": "object", "properties": {
                "type": types,
                "op": { "type": "string", "enum": ["exact", "range", "any", "changed", "unchanged", "increased", "decreased", "increased_by", "decreased_by"] },
                "value": { "type": "number" },
                "min": { "type": "number" },
                "max": { "type": "number" },
                "tolerance": { "type": "number", "description": "How close floats must be to count as equal (default 0.01)" }
            }, "required": ["op"] }
        },
        {
            "name": "live_candidates",
            "description": "Addresses left in the scan, with their value at the last scan and now, and whether they are in the EXE's globals or on the heap.",
            "inputSchema": { "type": "object", "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 200 }, "offset": { "type": "integer", "minimum": 0 } } }
        },
        {
            "name": "live_write",
            "description": "Write a value to confirm a candidate (set the ammo to 99 and ask the player whether the screen shows it). Single-player only; changes the running game.",
            "inputSchema": { "type": "object", "properties": { "addr": { "type": "string" }, "type": types, "value": { "type": "number" } }, "required": ["addr", "value"] }
        },
        {
            "name": "live_watch",
            "description": "Hardware watchpoints on up to 4 addresses (replacing any): every write (or access) is caught with the writing function and its callers. stop: true disarms.",
            "inputSchema": { "type": "object", "properties": {
                "addrs": { "type": "array", "items": { "type": "string" }, "maxItems": 4 },
                "type": types,
                "kind": { "type": "string", "enum": ["write", "access"] },
                "stop": { "type": "boolean" }
            } }
        },
        {
            "name": "live_hits",
            "description": "What touched the watched addresses: each distinct call path, how often, old and new values, with names where known.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}
