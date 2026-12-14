//! The `live_*` tools: value scans and hardware watchpoints in the running game, over
//! the recorder's live link (see `sledgehammer_recorder::protocol`).
//!
//! Typical use: the developer plays; the model scans for the ammo count shown on screen
//! (`live_scan` with a type), asks them to fire once, narrows (`live_scan` with
//! `decreased`), confirms with `live_write`, then `live_watch`es what is left and asks
//! them to fire again. `live_hits` names the functions that wrote it, innermost first,
//! and those observations cannot certify a proposed role.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};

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
    /// `true` when an explicit live link was attached via `--live-pipe` or `set_live_link`.
    pub(crate) link_configured: bool,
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
            link_configured: false,
        }
    }

    pub(crate) fn can_promote(&self) -> bool {
        self.link_configured || self.checked == Some(true) || !self.seen.is_empty()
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

const LOCAL_OBS_DIR: &str = ".sledgehammer-local";

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn resolve_local_observation_path(
    raw: Option<&Value>,
    exe_sha256: &str,
) -> Result<PathBuf, String> {
    let rel_segs: Vec<OsString> = match raw {
        None | Some(Value::Null) => {
            let prefix = exe_sha256.get(..16).unwrap_or(exe_sha256);
            vec![OsString::from(format!(
                "watchpoint-observations-{prefix}.json"
            ))]
        }
        Some(Value::String(s)) => {
            if s.trim().is_empty() || s.contains('\0') {
                return Err("out_path must be a non-empty valid file path".into());
            }
            if s.starts_with('/') || s.starts_with('\\') || s.contains(':') {
                return Err(
                    "out_path must stay inside .sledgehammer-local/ (absolute paths and drive prefixes are rejected)"
                        .into(),
                );
            }
            let mut segs: Vec<OsString> = Vec::new();
            for comp in Path::new(s).components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => segs.push(seg.to_os_string()),
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(
                            "out_path must stay strictly inside .sledgehammer-local/ (traversal, root, and prefix components are rejected)"
                                .into(),
                        );
                    }
                }
            }
            let tail = if segs
                .first()
                .and_then(|first| first.to_str())
                .is_some_and(|first| first.eq_ignore_ascii_case(LOCAL_OBS_DIR))
            {
                &segs[1..]
            } else {
                &segs[..]
            };
            if tail.is_empty() {
                return Err("out_path must include a filename inside .sledgehammer-local/".into());
            }
            tail.to_vec()
        }
        Some(v) => return Err(format!("out_path must be a string, not {v}")),
    };

    let base = Path::new(LOCAL_OBS_DIR);
    let base_exists = match std::fs::symlink_metadata(base) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(".sledgehammer-local/ must not be a symlink or reparse point".into());
            }
            if !meta.is_dir() {
                return Err(".sledgehammer-local exists and is not a directory".into());
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("failed to inspect .sledgehammer-local/: {e}")),
    };

    let mut cur = base.to_path_buf();
    let mut deepest_existing_dir = base_exists.then(|| base.to_path_buf());
    for (idx, seg) in rel_segs.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == rel_segs.len();
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(format!(
                        "refusing symlink or reparse point in out_path: {}",
                        cur.display()
                    ));
                }
                if is_last {
                    if meta.is_dir() || !meta.is_file() {
                        return Err(format!(
                            "out_path exists and is not a regular file: {}",
                            cur.display()
                        ));
                    }
                } else {
                    if !meta.is_dir() {
                        return Err(format!(
                            "out_path parent is not a directory: {}",
                            cur.display()
                        ));
                    }
                    deepest_existing_dir = Some(cur.clone());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "failed to inspect out_path component '{}': {e}",
                    cur.display()
                ));
            }
        }
    }

    if let (true, Some(parent)) = (base_exists, deepest_existing_dir.as_ref()) {
        let base_canon = std::fs::canonicalize(base)
            .map_err(|e| format!("failed to resolve .sledgehammer-local/: {e}"))?;
        let parent_canon = std::fs::canonicalize(parent)
            .map_err(|e| format!("failed to resolve out_path parent: {e}"))?;
        if !parent_canon.starts_with(&base_canon) {
            return Err("out_path escaped .sledgehammer-local/".into());
        }
    }

    let mut resolved = base.to_path_buf();
    for seg in rel_segs {
        resolved.push(seg);
    }
    Ok(resolved)
}

fn rva_arg_value(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        Value::String(s) => {
            let s = s.trim();
            s.strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .map_or_else(|| s.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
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
        self.live.link_configured = true;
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

    pub(crate) fn live_promote_watchpoint(&mut self, args: &Value) -> Result<Value, String> {
        let id = args
            .get("id")
            .and_then(Value::as_str)
            .ok_or("id (string) is required")?;
        let insn_rva = args
            .get("insn_rva")
            .and_then(rva_arg_value)
            .ok_or("insn_rva (hex RVA like 0x1A2B30) is required")?;
        let access = match args.get("access") {
            None | Some(Value::Null) => "write",
            Some(Value::String(s)) => s.as_str(),
            Some(v) => return Err(format!("access must be a string, not {v}")),
        };
        let hit_count = match args.get("hit_count") {
            None | Some(Value::Null) => 1u32,
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v >= 1)
                .ok_or("hit_count must be an integer >= 1")?,
            Some(v) => return Err(format!("hit_count must be an integer >= 1, not {v}")),
        };
        let domain = match args.get("domain") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(v) => return Err(format!("domain must be a string, not {v}")),
        };
        let out_path = resolve_local_observation_path(args.get("out_path"), &self.exe_sha256)?;

        #[cfg(windows)]
        {
            let image = sledgehammer_scan::PeImage::from_file_bytes(&self.exe_bytes)
                .map_err(|e| e.to_string())?;
            let obs = sledgehammer_recorder::watch_promote::promote_watchpoint_hit(
                &image,
                &self.exe_sha256,
                id,
                domain,
                insn_rva,
                access,
                hit_count,
            )?;
            let mut batch =
                sledgehammer_recorder::watch_promote::WatchpointObservationBatch::load_or_new(
                    &out_path,
                    &self.exe_sha256,
                )?;
            batch.upsert(obs.clone());
            batch.save(&out_path)?;
            self.live.seen.insert(obs.fn_rva);
            Ok(json!({
                "id": obs.id,
                "domain": obs.domain,
                "exe_sha256": self.exe_sha256,
                "fn_rva": hex(Rva(obs.fn_rva)),
                "insn_rva": hex(Rva(obs.insn_rva)),
                "offset": format!("{:#x}", obs.offset),
                "offset_bytes": obs.offset,
                "width": obs.width,
                "access": obs.access,
                "hit_count": obs.hit_count,
                "signature": obs.signature,
                "field_insn": {
                    "status": "verified",
                    "verified": true,
                    "resolved_offset": format!("{:#x}", obs.offset),
                },
                "out_path": out_path.display().to_string(),
                "observations": batch.observations.len(),
            }))
        }
        #[cfg(not(windows))]
        {
            let _ = (id, insn_rva, access, hit_count, domain, out_path);
            Err("live_promote_watchpoint requires Windows build of sledgehammer-recorder".into())
        }
    }
}

/// The tool definitions.
pub(crate) fn tools(include_promote: bool) -> Value {
    let types = json!({ "type": "string", "enum": ["u8", "i16", "i32", "i64", "f32", "f64"] });
    let mut list = vec![
        json!({
            "name": "live_status",
            "description": "Is the game running with the live link (started by Record-<game>.cmd), is it this EXE's build, and what scan or watch is in progress.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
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
        }),
        json!({
            "name": "live_candidates",
            "description": "Addresses left in the scan, with their value at the last scan and now, and whether they are in the EXE's globals or on the heap.",
            "inputSchema": { "type": "object", "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 200 }, "offset": { "type": "integer", "minimum": 0 } } }
        }),
        json!({
            "name": "live_write",
            "description": "Write a value to confirm a candidate (set the ammo to 99 and ask the player whether the screen shows it). Single-player only; changes the running game.",
            "inputSchema": { "type": "object", "properties": { "addr": { "type": "string" }, "type": types, "value": { "type": "number" } }, "required": ["addr", "value"] }
        }),
        json!({
            "name": "live_watch",
            "description": "Hardware watchpoints on up to 4 addresses (replacing any): every write (or access) is caught with the writing function and its callers. stop: true disarms.",
            "inputSchema": { "type": "object", "properties": {
                "addrs": { "type": "array", "items": { "type": "string" }, "maxItems": 4 },
                "type": types,
                "kind": { "type": "string", "enum": ["write", "access"] },
                "stop": { "type": "boolean" }
            } }
        }),
        json!({
            "name": "live_hits",
            "description": "What touched the watched addresses: each distinct call path, how often, old and new values, with names where known.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ];
    if include_promote {
        list.push(json!({
            "name": "live_promote_watchpoint",
            "description": "Promote a live watchpoint access instruction RVA into a verified Signature::FieldInsn observation and persist it to a private WatchpointObservationBatch JSON file for offline auto-bind review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Target field identifier, e.g. player.health" },
                    "insn_rva": { "type": "string", "description": "Instruction RVA from live_hits.access.insn_rva, hex like 0x1A2B30" },
                    "access": { "type": "string", "enum": ["write", "read", "read_write", "access"] },
                    "hit_count": { "type": "integer", "minimum": 1 },
                    "domain": { "type": "string", "description": "Optional capability domain like cap.player" },
                    "out_path": { "type": "string", "description": "Optional relative filename or sub-path confined strictly inside .sledgehammer-local/" }
                },
                "required": ["id", "insn_rva"]
            }
        }));
    }
    Value::Array(list)
}

#[cfg(all(test, windows))]
mod tests {
    use serde_json::{json, Value};
    use sledgehammer_recorder::watch_promote::{
        WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
    };
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

    use crate::research::Research;
    use crate::Session;

    fn fixture_exe_with_pdata() -> (Vec<u8>, u32, u32) {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let mut text = Blob::code(text_rva, 0x200);
        let mut rdata = Blob::data(rdata_rva, 0x100);
        rdata.put(0x10, &[0x01, 0x04, 0x00, 0x00]);
        let fn_rva = text.put(0x20, &[0x8B, 0x81, 0x30, 0x01, 0x00, 0x00, 0xC3]);
        let mut pdata = Blob::data(pdata_rva, 12);
        pdata.put_u32(0, fn_rva);
        pdata.put_u32(4, fn_rva + 7);
        pdata.put_u32(8, rdata_rva + 0x10);
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, 12)
            .build_file();
        (bytes, fn_rva, fn_rva)
    }

    struct LocalCleanup {
        files: Vec<std::path::PathBuf>,
        dirs: Vec<std::path::PathBuf>,
    }

    impl Drop for LocalCleanup {
        fn drop(&mut self) {
            for f in &self.files {
                let _ = std::fs::remove_file(f);
            }
            for d in self.dirs.iter().rev() {
                let _ = std::fs::remove_dir(d);
            }
            let _ = std::fs::remove_dir(super::LOCAL_OBS_DIR);
        }
    }

    #[test]
    fn live_promote_watchpoint_promotes_and_writes_batch_while_research_blocks_it() {
        let (exe, fn_rva, insn_rva) = fixture_exe_with_pdata();
        let tmp = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        let rel_out = format!("mcp-test-watchpoints-{pid}.json");
        let rel_out_prefixed = format!(".sledgehammer-local/mcp-test-watchpoints-{pid}-b.json");
        let junc_name = format!("mcp-test-junc-{pid}");
        let junc_path = std::path::Path::new(super::LOCAL_OBS_DIR).join(&junc_name);
        let mut cleanup = LocalCleanup {
            files: vec![
                std::path::Path::new(super::LOCAL_OBS_DIR).join(&rel_out),
                std::path::Path::new(super::LOCAL_OBS_DIR)
                    .join(format!("mcp-test-watchpoints-{pid}-b.json")),
            ],
            dirs: vec![junc_path.clone()],
        };

        let mut session = Session::open(&exe, None).unwrap();
        // Before live link is configured, base tool count remains 13 and Session::call blocks promote.
        let list_idle = session
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .unwrap();
        assert_eq!(list_idle["result"]["tools"].as_array().unwrap().len(), 13);
        let call_offline = session
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "live_promote_watchpoint",
                    "arguments": { "id": "player.health", "insn_rva": format!("{insn_rva:#x}") }
                }
            }))
            .unwrap();
        assert_eq!(call_offline["result"]["isError"], true);

        // Attaching a live link exposes live_promote_watchpoint in tools/list.
        let sha = session.exe_sha256().to_owned();
        let sha_for_rec = sha.clone();
        session.set_live_link(Box::new(move |_| {
            Ok(json!({ "ok": true, "exe_sha256": sha }))
        }));
        let list_live = session
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .unwrap();
        let promote_tool = list_live["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "live_promote_watchpoint")
            .unwrap();
        assert_eq!(
            promote_tool["inputSchema"]["properties"]["access"]["enum"],
            json!(["write", "read", "read_write", "access"])
        );

        let reply = session
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "live_promote_watchpoint",
                    "arguments": {
                        "id": "player.health",
                        "insn_rva": format!("{insn_rva:#x}"),
                        "access": "write",
                        "hit_count": 3,
                        "domain": "cap.player",
                        "out_path": rel_out,
                    }
                }
            }))
            .unwrap();
        assert!(reply["result"]["isError"].is_null(), "{reply}");
        let sc = &reply["result"]["structuredContent"];
        assert_eq!(sc["fn_rva"], format!("{fn_rva:#x}"));
        assert_eq!(sc["offset"], "0x130");
        assert_eq!(sc["offset_bytes"], 0x130);
        assert_eq!(sc["width"], 4);
        assert_eq!(sc["field_insn"]["status"], "verified");
        assert_eq!(sc["signature"]["kind"], "field_insn");

        let expected_out = std::path::Path::new(super::LOCAL_OBS_DIR).join(&rel_out);
        let batch =
            WatchpointObservationBatch::load_or_new(&expected_out, session.exe_sha256()).unwrap();
        assert_eq!(batch.schema, WATCHPOINT_OBSERVATION_SCHEMA);
        assert_eq!(batch.observations.len(), 1);
        assert_eq!(batch.observations[0].id, "player.health");
        assert_eq!(batch.observations[0].hit_count, 3);

        // Leading ".sledgehammer-local/" is accepted without doubling the prefix.
        let reply_prefixed = session
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "live_promote_watchpoint",
                    "arguments": {
                        "id": "player.health",
                        "insn_rva": format!("{insn_rva:#x}"),
                        "access": "read_write",
                        "hit_count": 4,
                        "out_path": rel_out_prefixed,
                    }
                }
            }))
            .unwrap();
        assert!(
            reply_prefixed["result"]["isError"].is_null(),
            "{reply_prefixed}"
        );
        assert!(std::path::Path::new(super::LOCAL_OBS_DIR)
            .join(format!("mcp-test-watchpoints-{pid}-b.json"))
            .is_file());

        // Path traversal, drive-qualified, absolute, UNC, empty-name, and colon paths fail closed.
        let bad_paths = [
            "../escape.json".to_owned(),
            ".sledgehammer-local/../escape.json".to_owned(),
            r"C:\Windows\Temp\evil.json".to_owned(),
            tmp.path().join("evil.json").display().to_string(),
            r"\\server\share\evil.json".to_owned(),
            "C:evil.json".to_owned(),
            ".sledgehammer-local".to_owned(),
            "sub:stream.json".to_owned(),
        ];
        for (idx, bad) in bad_paths.iter().enumerate() {
            let err_reply = session
                .handle(&json!({
                    "jsonrpc": "2.0",
                    "id": 100 + idx,
                    "method": "tools/call",
                    "params": {
                        "name": "live_promote_watchpoint",
                        "arguments": {
                            "id": "player.health",
                            "insn_rva": format!("{insn_rva:#x}"),
                            "out_path": bad,
                        }
                    }
                }))
                .unwrap();
            assert_eq!(err_reply["result"]["isError"], true, "must reject {bad}");
        }
        assert!(!tmp.path().join("evil.json").exists());

        // NTFS junction inside .sledgehammer-local/ pointing outside is rejected fail-closed.
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_path.display().to_string(),
                &tmp.path().display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        cleanup.files.push(tmp.path().join("junction-evil.json"));
        let junc_reply = session
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 200,
                "method": "tools/call",
                "params": {
                    "name": "live_promote_watchpoint",
                    "arguments": {
                        "id": "player.health",
                        "insn_rva": format!("{insn_rva:#x}"),
                        "out_path": format!("{junc_name}/junction-evil.json"),
                    }
                }
            }))
            .unwrap();
        assert_eq!(junc_reply["result"]["isError"], true, "{junc_reply}");
        assert!(!tmp.path().join("junction-evil.json").exists());

        // --research-only mode never exposes or allows live_promote_watchpoint.
        let root = tmp.path().join("install");
        let project = tmp.path().join("project");
        let rec = tmp.path().join("sessions");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&rec).unwrap();
        std::fs::write(root.join("game.exe"), &exe).unwrap();
        let mut writer =
            sledgehammer_trace::TraceWriter::new(Vec::new(), 100, &sha_for_rec).unwrap();
        let mut hits = [(fn_rva, 1)];
        writer
            .window_with_leaf(0, 1, &mut hits.clone(), &mut hits)
            .unwrap();
        std::fs::write(rec.join("0.shtrace"), writer.finish().unwrap()).unwrap();
        let run = sledgehammer_discover::project::run(
            &root,
            &project,
            &sledgehammer_discover::project::IndexOptions::default(),
            false,
            false,
            false,
        )
        .unwrap();
        let data = sledgehammer_discover::recordings::analyze(Some(&project), &rec, None).unwrap();
        sledgehammer_discover::explorer::publish(
            &project,
            sledgehammer_discover::explorer::Inputs {
                run: &run,
                recordings: Some(Ok(&data)),
                pilot_results: None,
                comparison: None,
                differential: None,
                investigator: None,
                import_ms: 0,
                reviewed: None,
                reserve: 0,
            },
            || false,
        )
        .unwrap();
        let research =
            Research::open(&["--project".into(), project.display().to_string()]).unwrap();
        let r_tools: Vec<Value> = research
            .handle(&json!({ "id": 1, "method": "tools/list" }))
            .unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert!(!r_tools
            .iter()
            .any(|t| t["name"] == "live_promote_watchpoint"));
        let r_call = research
            .handle(&json!({
                "id": 2,
                "method": "tools/call",
                "params": { "name": "live_promote_watchpoint", "arguments": {} }
            }))
            .unwrap();
        assert_eq!(r_call["result"]["isError"], true);
    }
}
