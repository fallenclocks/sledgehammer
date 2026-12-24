//! The `live_*` tools: value scans and hardware watchpoints in the running game, over
//! the recorder's live link (see `sledgehammer_recorder::protocol`).
//!
//! Typical use: the developer plays; the model scans for the ammo count shown on screen
//! (`live_scan` with a type), asks them to fire once, narrows (`live_scan` with
//! `decreased`), confirms with `live_write`, then `live_watch`es what is left and asks
//! them to fire again. `live_hits` names the functions that wrote it, innermost first,
//! and those observations cannot certify a proposed role.
//!
//! `live_promote_watchpoint` turns an access the server itself relayed from `live_hits`
//! into a private observation. It takes no facts from its caller: the instruction, its
//! form, the watched address and the hit count all come from the recorded hit. The
//! observation proves the locator; its label stays `ai_proposed`.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_recorder::memscan::ValueType;
use sledgehammer_recorder::protocol::{Access, WatchSpec, PIPE_NAME};
use sledgehammer_recorder::watch_promote::RecordedHit;
use sledgehammer_scan::rtti::undecorate_type_name;
use sledgehammer_scan::Rva;

use crate::known_screens::KnownScreens;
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
    /// Value type per named scan slot (for multi-slot concurrent live_scan).
    scan_types: HashMap<String, ValueType>,
    /// Function starts a watchpoint caught.
    pub(crate) seen: HashSet<u32>,
    /// `true` when an explicit live link was attached via `--live-pipe` or `set_live_link`.
    pub(crate) link_configured: bool,
    /// Accesses the game reported since the current watch was armed, by instruction RVA
    /// (one per watched slot the instruction touched). Promotion reads only these.
    recorded: HashMap<u32, Vec<RecordedHit>>,
    /// The game session the link reached (process id and module base), from `status`.
    game_session: Option<String>,
    /// Autopilot never falls back to standalone end, even if verification failed.
    pub(crate) guarded_only: bool,
    pub(crate) verified_end: Option<Value>,
    /// When the game last answered anything but `status`: a picture, an input, a scan.
    pub(crate) touched: Option<Instant>,
    /// Screens the reads of this game process agreed on.
    pub(crate) screens: KnownScreens,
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
            scan_types: HashMap::new(),
            seen: HashSet::new(),
            link_configured: false,
            recorded: HashMap::new(),
            game_session: None,
            guarded_only: false,
            verified_end: None,
            touched: None,
            screens: KnownScreens::default(),
        }
    }

    pub(crate) fn can_promote(&self) -> bool {
        self.link_configured || self.checked == Some(true) || !self.seen.is_empty()
    }
}

/// How long a request waits for a pipe that is not there. A recorder that listens again
/// only once it has closed the last connection has no pipe for a moment after every
/// answer, so a request sent right after another must not take that for "no game".
const PIPE_GONE_WAIT: Duration = Duration::from_millis(500);
/// How long a request waits while the game answers another client.
const PIPE_BUSY_WAIT: Duration = Duration::from_secs(5);
/// The pause between two tries to open the pipe.
const PIPE_RETRY: Duration = Duration::from_millis(5);
/// Windows' `ERROR_PIPE_BUSY`: every instance of the pipe is taken.
const ERROR_PIPE_BUSY: i32 = 231;

fn pipe_is_busy(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_PIPE_BUSY)
}

/// Calls `open` until it succeeds, for as long as the pipe is only busy or between two
/// clients: `gone_wait` when it was never seen, `busy_wait` once it was seen busy. Any
/// other error, and one that outlasts the wait, is returned as it is.
fn open_when_free<T>(
    mut open: impl FnMut() -> std::io::Result<T>,
    gone_wait: Duration,
    busy_wait: Duration,
) -> std::io::Result<T> {
    let started = Instant::now();
    let mut seen_busy = false;
    loop {
        let e = match open() {
            Ok(f) => return Ok(f),
            Err(e) => e,
        };
        let busy = pipe_is_busy(&e);
        seen_busy |= busy;
        let wait = if seen_busy { busy_wait } else { gone_wait };
        if !(busy || e.kind() == ErrorKind::NotFound) || started.elapsed() >= wait {
            return Err(e);
        }
        std::thread::sleep(PIPE_RETRY);
    }
}

/// One connection to the game, written once and read once.
trait Conn: std::io::Read + Write {}

impl<T: std::io::Read + Write> Conn for T {}

/// Opens the link at `path` as a file: the named pipe on Windows.
fn open_file(path: &str) -> std::io::Result<Box<dyn Conn>> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    Ok(Box::new(f))
}

/// Opens the link at `path`: a Unix socket there is connected to (the simulated game of
/// the tests listens on one), anything else is opened as a file.
#[cfg(unix)]
fn open_link(path: &str) -> std::io::Result<Box<dyn Conn>> {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        return Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?));
    }
    open_file(path)
}

/// Opens the link at `path`: the named pipe.
#[cfg(not(unix))]
fn open_link(path: &str) -> std::io::Result<Box<dyn Conn>> {
    open_file(path)
}

/// The named-pipe link to `\\.\pipe\<name>`.
///
/// On Windows that is the recorder's named pipe. Elsewhere the same name is a path in
/// the working folder: a Unix socket there is connected to (the simulated game of the
/// end-to-end tests listens on one), anything else is opened as a file, so with nothing
/// there every call says no game is there.
///
/// The game answers one client at a time, one request per connection. A request waits
/// a moment for its turn before it reports that no game is there.
pub fn pipe_link(name: String) -> LiveLink {
    path_link(pipe_path(&name))
}

/// The pipe's path, `\\.\pipe\<name>`: on Windows the named pipe, elsewhere a file name
/// in the working folder.
fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// The link at `path`, as [`pipe_link`] describes it.
fn path_link(path: String) -> LiveLink {
    Box::new(move |req: &Value| {
        let mut f = open_when_free(|| open_link(&path), PIPE_GONE_WAIT, PIPE_BUSY_WAIT)
        .map_err(|e| {
            if pipe_is_busy(&e) {
                format!(
                    "the game's live link at {path} is still answering another request ({e}). Ask again in a moment"
                )
            } else {
                format!(
                    "no game with the live link at {path} ({e}). The developer starts the game with Record-<game>.cmd; the link is up while the recording runs"
                )
            }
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

pub(crate) const LOCAL_OBS_DIR: &str = ".sledgehammer-local";

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || has_reparse_attribute(meta)
}

#[cfg(windows)]
fn has_reparse_attribute(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn has_reparse_attribute(_meta: &std::fs::Metadata) -> bool {
    false
}

pub(crate) fn resolve_local_observation_path(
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

    pub(crate) fn ask(&mut self, req: &Value) -> Result<Value, String> {
        if self.live.checked.is_none() {
            let st = (self.live.link)(&json!({ "cmd": "status" }))?;
            let sha = st.get("exe_sha256").and_then(Value::as_str).unwrap_or("");
            self.live.checked = Some(sha.eq_ignore_ascii_case(&self.exe_sha256));
            let session = match (st.get("pid"), st.get("module_base")) {
                (Some(pid), Some(base)) if !pid.is_null() && !base.is_null() => Some(format!(
                    "{}:{}",
                    pid.as_u64()
                        .map_or_else(|| pid.to_string(), |p| p.to_string()),
                    base.as_str()
                        .map_or_else(|| base.to_string(), str::to_owned)
                )),
                _ => None,
            };
            if session != self.live.game_session {
                // Another game process: hits recorded in the old one mean nothing here.
                self.live.recorded.clear();
                self.live.game_session = session;
            }
        }
        if self.live.checked == Some(false) {
            self.live.checked = None;
            return Err(
                "the running game is a different build from this EXE; open the matching EXE".into(),
            );
        }
        let reply = (self.live.link)(req);
        if req["cmd"] != "status" {
            self.live.touched = Some(Instant::now());
        }
        let reply = reply?;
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
        let mut status = self.ask(&json!({ "cmd": "status" }))?;
        // These are private driver/recorder handoff fields, never tool output.
        if let Some(fields) = status.as_object_mut() {
            fields.remove("launch_id");
        }
        if let Some(fields) = status.get_mut("session").and_then(Value::as_object_mut) {
            fields.remove("attachment_id");
        }
        Ok(status)
    }

    /// One request on the live link as it is, without the build check: the Autopilot
    /// session driver checks the build itself while the game boots. The next live tool
    /// checks the build again.
    pub(crate) fn link_request(&mut self, req: &Value) -> Result<Value, String> {
        self.live.checked = None;
        (self.live.link)(req)
    }

    pub(crate) fn live_scan(&mut self, args: &Value) -> Result<Value, String> {
        let near = match args.get("near") {
            None | Some(Value::Null) => None,
            Some(v) => Some(addr_value(v).ok_or_else(|| format!("bad near address {v}"))?),
        };
        let near_radius = match args.get("near_radius") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| (4096..=4 * 1024 * 1024).contains(n))
                    .ok_or_else(|| "near_radius must be 4096..=4194304 bytes".to_owned())?,
            ),
        };

        // Single-pass batch mode: seed up to 8 named slots in one read over memory.
        if let Some(batch) = args.get("batch").and_then(Value::as_array) {
            if batch.is_empty() || batch.len() > 8 {
                return Err("batch must contain 1..=8 scan queries".into());
            }
            let mut queries = Vec::with_capacity(batch.len());
            let mut slot_types = Vec::with_capacity(batch.len());
            for item in batch {
                let slot = item
                    .get("slot")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("each batch item requires a non-empty slot name")?;
                let ty = type_arg(item)?.ok_or("each batch item requires type")?;
                let filter = filter_arg(item)?;
                let mut q = json!({ "slot": slot, "ty": ty, "filter": filter });
                if let Some(t) = item.get("tolerance").and_then(Value::as_f64) {
                    q["tolerance"] = json!(t);
                }
                queries.push(q);
                slot_types.push((slot.to_owned(), ty));
            }
            let mut req = json!({ "cmd": "scan_batch", "queries": queries });
            if let Some(a) = near {
                req["near"] = json!(a);
            }
            if let Some(rad) = near_radius {
                req["near_radius"] = json!(rad);
            }
            let mut r = self.ask(&req)?;
            for (slot, ty) in slot_types {
                self.live.scan_types.insert(slot, ty);
                self.live.watch_type = ty;
            }
            r["next"] = json!(
                "narrow any slot with live_scan { slot, op } after changing that stat, or list with live_candidates { slot }"
            );
            return Ok(r);
        }

        let slot = args
            .get("slot")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let filter = filter_arg(args)?;
        let req = match type_arg(args)? {
            Some(ty) => {
                let mut r = json!({ "cmd": "scan_first", "ty": ty, "filter": filter });
                if let Some(t) = args.get("tolerance").and_then(Value::as_f64) {
                    r["tolerance"] = json!(t);
                }
                if let Some(s) = slot {
                    r["slot"] = json!(s);
                }
                if let Some(a) = near {
                    r["near"] = json!(a);
                }
                if let Some(rad) = near_radius {
                    r["near_radius"] = json!(rad);
                }
                self.live.watch_type = ty;
                self.live
                    .scan_types
                    .insert(slot.unwrap_or("default").to_owned(), ty);
                r
            }
            None => {
                let mut r = json!({ "cmd": "scan_next", "filter": filter });
                if let Some(s) = slot {
                    r["slot"] = json!(s);
                    if let Some(&ty) = self.live.scan_types.get(s) {
                        self.live.watch_type = ty;
                    }
                }
                r
            }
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
        let mut req = json!({ "cmd": "candidates", "offset": offset, "limit": limit });
        if let Some(s) = args
            .get("slot")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req["slot"] = json!(s);
        }
        self.ask(&req)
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
            let r = self.ask(&json!({ "cmd": "unwatch" }))?;
            self.live.recorded.clear();
            return Ok(r);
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
        // A new watch: hits recorded for the old one are no longer promotable.
        self.live.recorded.clear();
        r["next"] = json!("ask the player to do the action again, then call live_hits");
        Ok(r)
    }

    /// Keeps every hit that carries a decoded access, with the watched address and length
    /// of its slot as the game's own watch state reports them.
    fn record_hits(&mut self, r: &Value) {
        let specs: Vec<Option<WatchSpec>> = r
            .get("state")
            .and_then(|s| s.get("specs"))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let Some(hits) = r.get("hits").and_then(Value::as_array) else {
            return;
        };
        for h in hits {
            let (Some(slot), Some(access)) = (
                h.get("slot")
                    .and_then(Value::as_u64)
                    .and_then(|s| usize::try_from(s).ok()),
                h.get("access")
                    .and_then(|a| serde_json::from_value::<Access>(a.clone()).ok()),
            ) else {
                continue;
            };
            let Some(Some(spec)) = specs.get(slot) else {
                continue;
            };
            let count = h.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
            let list = self.live.recorded.entry(access.insn_rva).or_default();
            let fresh = RecordedHit {
                watched_addr: spec.addr,
                watched_len: spec.len,
                kind: spec.kind,
                count,
                access,
                session: self.live.game_session.clone(),
            };
            // One instruction reaches the same slot by several call paths: the game
            // counts each path, so the slot's total is their sum. Counts only grow
            // between two calls, so keep the larger of the stored and the new total.
            let path_total: u64 = hits
                .iter()
                .filter(|o| {
                    o.get("slot").and_then(Value::as_u64) == Some(slot as u64)
                        && o.get("access")
                            .and_then(|a| a.get("insn_rva"))
                            .and_then(Value::as_u64)
                            == Some(u64::from(fresh.access.insn_rva))
                })
                .filter_map(|o| o.get("count").and_then(Value::as_u64))
                .sum();
            match list
                .iter_mut()
                .find(|e| e.watched_addr == fresh.watched_addr && e.access == fresh.access)
            {
                Some(e) => e.count = e.count.max(path_total.max(count)),
                None => list.push(RecordedHit {
                    count: path_total.max(count),
                    ..fresh
                }),
            }
        }
    }

    /// Reads the game's registries from its descriptor objects. Read-only: nothing is
    /// named from it until a reviewer decides.
    pub(crate) fn live_registries(&mut self, args: &Value) -> Result<Value, String> {
        let mut req = json!({ "cmd": "registries" });
        for key in ["min_objects", "limit"] {
            if let Some(n) = args.get(key).and_then(Value::as_u64) {
                req[key] = json!(n);
            }
        }
        let mut r = self.ask(&req)?;
        r["next"] = json!(
            "each group is objects behind one vtable read as name and function (RVA) or name and offset, grade registry_name; rejected groups say why no reading was unanimous"
        );
        Ok(r)
    }

    /// Runs the `loaded_image` walk recipes of the engine packs that recognise this
    /// EXE in the running game, each twice (the two reads must agree), and writes the
    /// rows to a private `pack-run` report under `.sledgehammer-local/`. Answers with
    /// counts only.
    pub(crate) fn live_pack_run(&mut self, args: &Value) -> Result<Value, String> {
        use sledgehammer_discover::engine_pack::apply::{
            live_walk_result, needs, Needs, PackRun, PACK_RUN_SCHEMA,
        };
        use sledgehammer_discover::engine_pack::pack::Body;
        use sledgehammer_discover::engine_pack::recipe::Rows;

        if self.packs.is_empty() {
            return Err(
                "no engine pack recognises this EXE: start sledgehammer-mcp with --pack <pack.json>"
                    .into(),
            );
        }
        let wanted = args
            .get("recipe")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let rows_of = |reply: Value| -> Result<Rows, String> {
            serde_json::from_value(reply).map_err(|e| format!("bad walk reply from the game: {e}"))
        };
        let packs = self.packs.clone();
        let mut runs = Vec::new();
        let mut summary = Vec::new();
        for pack in &packs {
            let mut recipes = Vec::new();
            for recipe in pack.recipes.iter().filter(|r| {
                needs(r) == Needs::Loaded && wanted.as_deref().is_none_or(|w| w == r.id)
            }) {
                let Body::Walk {
                    steps, invariants, ..
                } = &recipe.body
                else {
                    continue;
                };
                let req = json!({ "cmd": "walk", "steps": steps, "invariants": invariants });
                let first = self.ask(&req).and_then(rows_of);
                let second = match &first {
                    Ok(_) => self.ask(&req).and_then(rows_of),
                    Err(_) => Err("not read: the first read failed".into()),
                };
                let result = live_walk_result(recipe, first, second);
                summary.push(json!({
                    "pack": pack.id,
                    "recipe": result.recipe,
                    "role": result.role,
                    "grade": result.grade,
                    "rows": result.rows.len(),
                    "error": result.error,
                }));
                recipes.push(result);
            }
            if !recipes.is_empty() {
                runs.push(PackRun {
                    schema: PACK_RUN_SCHEMA.into(),
                    pack: pack.id.clone(),
                    version: pack.version,
                    build: self.exe_sha256.clone(),
                    recipes,
                });
            }
        }
        if runs.is_empty() {
            return Err(wanted.map_or_else(
                || "the recognising packs have no loaded_image walk recipe; disk recipes run with `sledgehammer-discover pack run`".to_owned(),
                |w| format!("no loaded_image walk recipe with id {w} in the recognising packs"),
            ));
        }
        let prefix = self
            .exe_sha256
            .get(..16)
            .unwrap_or(&self.exe_sha256)
            .to_owned();
        let default_name = format!("pack-run-live-{prefix}.json");
        let raw = args
            .get("out_path")
            .cloned()
            .unwrap_or_else(|| json!(default_name));
        let path = resolve_local_observation_path(Some(&raw), &self.exe_sha256)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let body = serde_json::to_vec_pretty(&runs).map_err(|e| e.to_string())?;
        std::fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(json!({
            "recipes": summary,
            "report": path.display().to_string(),
            "next": "rows hold RVAs of this build: the report stays private. Each recipe ran twice in the game and both reads had to agree and pass every invariant; controls and backtests still need disk images (`pack verify`)",
        }))
    }

    pub(crate) fn live_hits(&mut self) -> Result<Value, String> {
        let r = self.ask(&json!({ "cmd": "hits" }))?;
        self.record_hits(&r);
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

    /// Read-only live structural summary of an object at `base` (`64..=1024` bytes),
    /// typically `access.base` from `live_hits`, to inspect sibling fields and vtable RVA.
    pub(crate) fn live_probe_object(&mut self, args: &Value) -> Result<Value, String> {
        let base = args
            .get("base")
            .and_then(addr_value)
            .ok_or("base (an object address from live_hits) is required")?;
        let mut req = json!({ "cmd": "probe_object", "base": base });
        if let Some(v) = args.get("size").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (64..=1024).contains(n))
                .ok_or_else(|| "size must be 64 to 1024 bytes".to_owned())?;
            req["size"] = json!(n);
        }
        self.ask(&req)
    }

    /// Read-only live structural delta-diff of an object at `base` (and optional 1-hop heap
    /// child components). Call once to store a baseline, perform one gameplay action, then
    /// call again to see only the offsets that changed (with ready-to-watch `watch_addr`).
    pub(crate) fn live_probe_diff(&mut self, args: &Value) -> Result<Value, String> {
        let base = args
            .get("base")
            .and_then(addr_value)
            .ok_or("base (an object address from live_hits) is required")?;
        let mut req = json!({ "cmd": "probe_diff", "base": base });
        if let Some(v) = args.get("size").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (64..=1024).contains(n))
                .ok_or_else(|| "size must be 64 to 1024 bytes".to_owned())?;
            req["size"] = json!(n);
        }
        if let Some(label) = args
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req["label"] = json!(label);
        }
        if let Some(follow) = args.get("follow_pointers").and_then(Value::as_bool) {
            req["follow_pointers"] = json!(follow);
        }
        if let Some(v) = args.get("max_children").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| *n <= 16)
                .ok_or_else(|| "max_children must be 0 to 16".to_owned())?;
            req["max_children"] = json!(n);
        }
        if let Some(reset) = args.get("reset").and_then(Value::as_bool) {
            req["reset"] = json!(reset);
        }
        if let Some(upd) = args.get("update_baseline").and_then(Value::as_bool) {
            req["update_baseline"] = json!(upd);
        }
        self.ask(&req)
    }

    /// Read-only bounded static root pointer-chain finder (Wave 4C): walks writable
    /// main-module `.data`/`.bss` roots up to 1..=3 pointer hops to anchor a live heap
    /// target address back to a stable static global (`[exe+rva] + off0 -> ... == target`).
    pub(crate) fn live_pointer_path(&mut self, args: &Value) -> Result<Value, String> {
        use sledgehammer_recorder::protocol::{
            MAX_POINTER_DEPTH, MAX_POINTER_MAX_OFFSET, MAX_POINTER_RESULTS, MIN_POINTER_MAX_OFFSET,
        };
        let target = args.get("target").and_then(addr_value).ok_or(
            "target (a live heap/object address from live_candidates or live_hits) is required",
        )?;
        let mut req = json!({ "cmd": "pointer_path", "target": target });
        if let Some(v) = args.get("max_depth").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (1..=u64::from(MAX_POINTER_DEPTH)).contains(n))
                .ok_or_else(|| format!("max_depth must be 1 to {MAX_POINTER_DEPTH}"))?;
            req["max_depth"] = json!(n);
        }
        if let Some(v) = args.get("max_offset").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| {
                    (u64::from(MIN_POINTER_MAX_OFFSET)..=u64::from(MAX_POINTER_MAX_OFFSET))
                        .contains(n)
                })
                .ok_or_else(|| {
                    format!(
                        "max_offset must be {MIN_POINTER_MAX_OFFSET} to {MAX_POINTER_MAX_OFFSET}"
                    )
                })?;
            req["max_offset"] = json!(n);
        }
        if let Some(v) = args.get("max_results").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (1..=MAX_POINTER_RESULTS as u64).contains(n))
                .ok_or_else(|| format!("max_results must be 1 to {MAX_POINTER_RESULTS}"))?;
            req["max_results"] = json!(n);
        }
        self.ask(&req)
    }

    pub(crate) fn live_promote_watchpoint(&mut self, args: &Value) -> Result<Value, String> {
        for forbidden in ["access", "hit_count"] {
            if args.get(forbidden).is_some_and(|v| !v.is_null()) {
                return Err(format!(
                    "{forbidden} is taken from the recorded hit and cannot be passed"
                ));
            }
        }
        let id = args
            .get("id")
            .and_then(Value::as_str)
            .ok_or("id (string) is required")?;
        let insn_rva = args
            .get("insn_rva")
            .and_then(rva_arg_value)
            .ok_or("insn_rva (hex RVA like 0x1A2B30) is required")?;
        let domain = match args.get("domain") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(v) => return Err(format!("domain must be a string, not {v}")),
        };
        let out_path = resolve_local_observation_path(args.get("out_path"), &self.exe_sha256)?;

        let candidates = self.live.recorded.get(&insn_rva).cloned().ok_or(
            "no recorded hit at this instruction since the watch was armed: \
             live_watch the value, have the player change it, call live_hits, then promote",
        )?;
        let image = sledgehammer_scan::PeImage::from_file_bytes(&self.exe_bytes)
            .map_err(|e| e.to_string())?;
        // The instruction may have touched more than one watched slot (two candidates
        // of one scan): promote from the first recorded hit that passes every check.
        let mut first_err = None;
        let mut promoted = None;
        for hit in &candidates {
            match sledgehammer_recorder::watch_promote::promote_recorded_hit(
                &image,
                &self.exe_sha256,
                id,
                domain,
                hit,
            ) {
                Ok(obs) => {
                    promoted = Some(obs);
                    break;
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        let obs = promoted.ok_or_else(|| first_err.unwrap_or_default())?;
        let mut batch =
            sledgehammer_recorder::watch_promote::WatchpointObservationBatch::load_or_new(
                &out_path,
                &self.exe_sha256,
            )?;
        batch.upsert(obs.clone());
        batch.save(&out_path)?;
        let stored = batch
            .observations
            .iter()
            .find(|o| o.id == obs.id)
            .cloned()
            .unwrap_or(obs);
        self.live.seen.insert(stored.fn_rva);
        Ok(json!({
            "id": stored.id,
            "domain": stored.domain,
            "exe_sha256": self.exe_sha256,
            "fn_rva": hex(Rva(stored.fn_rva)),
            "insn_rva": hex(Rva(stored.insn_rva)),
            "offset": format!("{:#x}", stored.offset),
            "offset_bytes": stored.offset,
            "width": stored.width,
            "access": stored.access,
            "signature": stored.signature,
            "locator": {
                "status": "observed",
                "hits": stored.hit_count,
                "sessions": stored.sessions,
                "owner_class": stored.owner_class.as_deref().map(undecorate_type_name),
            },
            "label": { "evidence": stored.label_evidence.word() },
            "note": "the watchpoint shows where this field is, not what it is: the label stays a proposal until other recorded evidence supports it, and auto-bind leaves it out until then",
            "out_path": out_path.display().to_string(),
            "observations": batch.observations.len(),
        }))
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
            "description": "Find where the running game keeps a value by how it changes. With type: a new scan (op exact with value, range with min and max, or any). Without type: narrow the last scan (op exact, changed, unchanged, increased, decreased, increased_by or decreased_by). Supports optional named `slot` for concurrent multi-stat scans, optional `near` + `near_radius` for fast locality-first scans around a known heap object, and optional `batch` (1..=8 queries) to seed multiple named slots in a single memory pass.",
            "inputSchema": { "type": "object", "properties": {
                "type": types,
                "op": { "type": "string", "enum": ["exact", "range", "any", "changed", "unchanged", "increased", "decreased", "increased_by", "decreased_by"] },
                "value": { "type": "number" },
                "min": { "type": "number" },
                "max": { "type": "number" },
                "tolerance": { "type": "number", "description": "How close floats must be to count as equal (default 0.01)" },
                "slot": { "type": "string", "description": "Optional named scan slot (default 'default') so multiple HUD stats can be tracked concurrently" },
                "near": { "type": ["string", "integer"], "description": "Optional center address (hex or int) to scan only [near - near_radius, near + near_radius) in milliseconds" },
                "near_radius": { "type": "integer", "minimum": 4096, "maximum": 4194304, "description": "Half-width in bytes when near is set (default 65536)" },
                "batch": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "description": "Optional array of { slot, type, op, value?, min?, max?, tolerance? } queries scanned together in a single memory pass",
                    "items": {
                        "type": "object",
                        "properties": {
                            "slot": { "type": "string" },
                            "type": types,
                            "op": { "type": "string", "enum": ["exact", "range", "any"] },
                            "value": { "type": "number" },
                            "min": { "type": "number" },
                            "max": { "type": "number" },
                            "tolerance": { "type": "number" }
                        },
                        "required": ["slot", "type", "op"]
                    }
                }
            } }
        }),
        json!({
            "name": "live_candidates",
            "description": "Addresses left in the scan (or named `slot`), with their value at the last scan and now, and whether they are in the EXE's globals or on the heap.",
            "inputSchema": { "type": "object", "properties": { "slot": { "type": "string", "description": "Optional named scan slot (default 'default')" }, "limit": { "type": "integer", "minimum": 1, "maximum": 200 }, "offset": { "type": "integer", "minimum": 0 } } }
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
            "name": "live_registries",
            "description": "Read the running game's registries from memory: objects behind a vtable of the game module, grouped by vtable (with the RTTI class where there is one), each group read as name and function or name and field offset when every object agrees. Works on protected builds. Read-only.",
            "inputSchema": { "type": "object", "properties": {
                "min_objects": { "type": "integer", "description": "Fewest objects that make a group (default 4)" },
                "limit": { "type": "integer", "description": "Most entries listed per group (default and at most 200)" }
            } }
        }),
        json!({
            "name": "live_pack_run",
            "description": "Run the loaded_image walk recipes of the engine packs that recognise this EXE (--pack) in the running game: each recipe reads a copy of the game module as it is mapped now, twice, and both reads must agree and pass every invariant. Writes the rows to a private report under .sledgehammer-local/ and answers with counts. Read-only.",
            "inputSchema": { "type": "object", "properties": {
                "recipe": { "type": "string", "description": "Only this recipe ID (default: every loaded_image walk)" },
                "out_path": { "type": "string", "description": "Report path inside .sledgehammer-local/ (default pack-run-live-<build>.json)" }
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
            "description": "Record a field the game was seen touching: takes an instruction from live_hits (access.insn_rva) since the current watch was armed, checks that it addressed the watched bytes as [object + offset] and that the EXE file agrees with what the game ran, and saves a FieldInsn locator to a private observation file. The locator is observed; the id you give it is a proposal (ai_proposed), and auto-bind leaves it out until other recorded evidence supports it. The access kind and hit count come from the recorded hit and cannot be passed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Proposed field identifier, e.g. player.health" },
                    "insn_rva": { "type": "string", "description": "Instruction RVA from live_hits.access.insn_rva, hex like 0x1A2B30" },
                    "domain": { "type": "string", "description": "Optional capability domain like cap.player" },
                    "out_path": { "type": "string", "description": "Optional relative filename or sub-path confined strictly inside .sledgehammer-local/" }
                },
                "required": ["id", "insn_rva"]
            }
        }));
        list.push(json!({
            "name": "live_probe_object",
            "description": "Read-only live structural summary of an object in memory (base + 0..size, 64..=1024 bytes), typically from a live_hits access.base pointer. Returns its vtable RVA (when inside the game module) plus non-zero pointer and plausible i32/f32 scalar sibling fields by offset (never raw byte dumps or strings).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": { "type": ["string", "integer"], "description": "Live object base address (hex string like 0x181368b5b50 or integer from live_hits.access.base[1])" },
                    "size": { "type": "integer", "minimum": 64, "maximum": 1024, "description": "Byte span to inspect (default 512, clamped to 64..=1024)" }
                },
                "required": ["base"]
            }
        }));
        list.push(json!({
            "name": "live_probe_diff",
            "description": "Read-only live structural delta-diff of an object at `base` (64..=1024 bytes) plus optional 1-hop heap child components (default 8). Call once before a gameplay action to store a baseline under `label`, perform one action (sprint, cast, spend, take damage), then call again to see only the numeric slots (i32/f32) and pointer swaps that changed, with ready-to-watch `watch_addr` values (never raw bytes or strings).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": { "type": ["string", "integer"], "description": "Live object base address (hex string or integer from live_hits.access.base[1])" },
                    "size": { "type": "integer", "minimum": 64, "maximum": 1024, "description": "Root object byte span (default 512, clamped to 64..=1024)" },
                    "label": { "type": "string", "description": "Optional baseline label (default 'default')" },
                    "follow_pointers": { "type": "boolean", "description": "Also diff up to max_children 1-hop readable heap child components (default true)" },
                    "max_children": { "type": "integer", "minimum": 0, "maximum": 16, "description": "Max 1-hop heap child pointers to follow (default 8)" },
                    "reset": { "type": "boolean", "description": "Discard any prior baseline for label and store a fresh one (default false)" },
                    "update_baseline": { "type": "boolean", "description": "Advance stored baseline to the latest snapshot after diffing (default true)" }
                },
                "required": ["base"]
            }
        }));
        list.push(json!({
            "name": "live_pointer_path",
            "description": "Read-only bounded static root pointer-chain finder: walks writable main-module .data/.bss roots up to 1..=3 pointer hops to locate verified static pointer chains ([exe+root_rva] + off0 -> ... == target) reaching a live heap object or stat address. Returns root_rva and deref offsets ready for live_probe_memory / probe_field (never raw dumps or strings).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": ["string", "integer"], "description": "Live address to anchor back to a static module global (hex string or integer)" },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 3, "description": "Max pointer dereference depth (default 2, max 3)" },
                    "max_offset": { "type": "integer", "minimum": 64, "maximum": 16384, "description": "Max positive struct byte offset per hop (default 4096, max 16384)" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 32, "description": "Max verified chains to return (default 16, max 32)" }
                },
                "required": ["target"]
            }
        }));
    }
    Value::Array(list)
}

#[cfg(test)]
mod promote_tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{json, Value};
    use sledgehammer_recorder::watch_promote::{
        WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
    };
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

    use crate::Session;

    /// One function, `mov eax, [rcx + 0x130]; ret`, covered by `.pdata`.
    pub(super) fn fixture_exe_with_pdata() -> (Vec<u8>, u32, u32) {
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

    /// Removes test files under `.sledgehammer-local/` on drop.
    pub(super) struct LocalCleanup {
        pub(super) files: Vec<std::path::PathBuf>,
        pub(super) dirs: Vec<std::path::PathBuf>,
    }

    impl Drop for LocalCleanup {
        fn drop(&mut self) {
            for f in &self.files {
                let _ = std::fs::remove_file(f);
            }
            for d in self.dirs.iter().rev() {
                let _ = std::fs::remove_dir(d);
            }
            // `.sledgehammer-local/` itself stays (it is ignored by git): tests run in
            // parallel, and removing it here pulled it out from under a test that was
            // still writing its observation file.
        }
    }

    pub(super) const OBJ: u64 = 0x2_0000_1000;

    /// What the game does, as far as these tests need: it reports its build, keeps the
    /// armed specs, and answers `hits` with what `hits_for` makes of them.
    pub(super) struct FakeGame {
        pub(super) specs: Arc<Mutex<Vec<Value>>>,
        pub(super) hits: Arc<Mutex<Vec<Value>>>,
    }

    pub(super) fn fake_game(session: &mut Session) -> FakeGame {
        let sha = session.exe_sha256().to_owned();
        let specs = Arc::new(Mutex::new(Vec::<Value>::new()));
        let hits = Arc::new(Mutex::new(Vec::<Value>::new()));
        let (sp, hi) = (Arc::clone(&specs), Arc::clone(&hits));
        session.set_live_link(Box::new(move |req: &Value| {
            Ok(match req["cmd"].as_str().unwrap_or("") {
                "status" => json!({
                    "ok": true, "exe_sha256": sha, "pid": 4242, "module_base": "0x140000000"
                }),
                "watch" => {
                    *sp.lock().unwrap() = req["specs"].as_array().cloned().unwrap_or_default();
                    hi.lock().unwrap().clear();
                    json!({ "ok": true, "armed": 1 })
                }
                "unwatch" => {
                    sp.lock().unwrap().clear();
                    json!({ "ok": true, "armed": 0 })
                }
                "hits" => json!({
                    "ok": true,
                    "state": { "specs": *sp.lock().unwrap(), "totals": [], "dropped": 0,
                               "threads": 1, "rearmed": 0, "over_budget": [] },
                    "hits": *hi.lock().unwrap(),
                }),
                _ => json!({ "ok": true }),
            })
        }));
        FakeGame { specs, hits }
    }

    /// A hit on slot 0 by `mov eax, [rcx + disp]` at `insn_rva`, `rcx = base`.
    pub(super) fn field_hit(insn_rva: u32, base: u64, disp: i64, count: u64) -> Value {
        json!({
            "slot": 0, "count": count, "frames": [insn_rva + 6], "functions": [insn_rva],
            "last_bits": 0, "old_bits": 0,
            "access": {
                "insn_rva": insn_rva, "text": "mov eax,[rcx+130h]", "form": "field",
                "base": ["rcx", base], "scale": 1, "offset": disp,
                "class": ".?AVPlayer@game@@", "vtable_rva": 0x2_0000
            }
        })
    }

    pub(super) fn call(session: &mut Session, name: &str, args: Value) -> Value {
        session
            .handle(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
            .unwrap()["result"]
            .clone()
    }

    /// Arms an access watch on `OBJ + 0x130` and has the game report `hits`.
    pub(super) fn watch_and_hit(session: &mut Session, game: &FakeGame, hits: Vec<Value>) {
        let r = call(
            session,
            "live_watch",
            json!({ "addrs": [format!("{:#x}", OBJ + 0x130)], "type": "i32", "kind": "access" }),
        );
        assert!(r["isError"].is_null(), "{r}");
        assert_eq!(game.specs.lock().unwrap().len(), 1);
        *game.hits.lock().unwrap() = hits;
        let r = call(session, "live_hits", json!({}));
        assert!(r["isError"].is_null(), "{r}");
    }

    fn out_file(tag: &str) -> (String, std::path::PathBuf) {
        let rel = format!("mcp-promote-{tag}-{}.json", std::process::id());
        let path = std::path::Path::new(super::LOCAL_OBS_DIR).join(&rel);
        (rel, path)
    }

    #[test]
    fn an_engine_pack_hazard_refuses_the_live_tools() {
        let (exe, _, _) = fixture_exe_with_pdata();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("engine.marker"), b"").unwrap();
        let pack = |titles: &str| {
            sledgehammer_discover::engine_pack::Pack::parse(
                format!(
                    r#"{{"schema":"sledgehammer.engine-pack/1","id":"marker","version":1,
                    "maintained_in":"x","recognise":[{{"signal":"install_file","suffix":"engine.marker","weight":1}}],
                    "min_recognition":1,"sources":[],"hashes":[],"recipes":[],"hazards":[],
                    "titles":[{titles}],"oracles":[]}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        // The pack recognises the game but does not list it: probes are refused.
        let mut session = Session::open(&exe, None).unwrap();
        let _game = fake_game(&mut session);
        session
            .apply_pack_hazards(&[pack("")], "game.exe", None, Some(dir.path()))
            .unwrap();
        let r = call(&mut session, "live_status", json!({}));
        assert_eq!(r["isError"], true, "{r}");
        assert!(
            r.to_string()
                .contains("engine pack marker forbids discovery probes"),
            "{r}"
        );
        // Listed, with no hazard: the live tools work.
        let mut session = Session::open(&exe, None).unwrap();
        let _game = fake_game(&mut session);
        let listed = r#"{"id":"game","exe":"game.exe","role":"rehearsal","note":""}"#;
        session
            .apply_pack_hazards(&[pack(listed)], "game.exe", None, Some(dir.path()))
            .unwrap();
        assert!(session.probes_refused().is_none());
        let r = call(&mut session, "live_status", json!({}));
        assert!(!r.to_string().contains("forbids discovery probes"), "{r}");
    }

    #[test]
    fn promotion_without_a_recorded_hit_is_an_error_and_writes_nothing() {
        let (exe, _, insn_rva) = fixture_exe_with_pdata();
        let (rel, path) = out_file("none");
        let _cleanup = LocalCleanup {
            files: vec![path.clone()],
            dirs: vec![],
        };
        let mut session = Session::open(&exe, None).unwrap();
        let _game = fake_game(&mut session);
        let r = call(
            &mut session,
            "live_promote_watchpoint",
            json!({ "id": "player.health", "insn_rva": format!("{insn_rva:#x}"), "out_path": rel }),
        );
        assert_eq!(r["isError"], true, "{r}");
        assert!(r.to_string().contains("no recorded hit"), "{r}");
        assert!(!path.exists());
    }

    #[test]
    fn promotion_needs_a_recorded_field_hit_at_that_instruction() {
        let (exe, fn_rva, insn_rva) = fixture_exe_with_pdata();
        let (rel, path) = out_file("field");
        let _cleanup = LocalCleanup {
            files: vec![path.clone()],
            dirs: vec![],
        };
        let mut session = Session::open(&exe, None).unwrap();
        let game = fake_game(&mut session);
        // Two call paths through the same instruction: 3 + 2 hits.
        watch_and_hit(
            &mut session,
            &game,
            vec![
                field_hit(insn_rva, OBJ, 0x130, 3),
                field_hit(insn_rva, OBJ, 0x130, 2),
            ],
        );

        let other = call(
            &mut session,
            "live_promote_watchpoint",
            json!({ "id": "player.health", "insn_rva": format!("{:#x}", insn_rva + 6), "out_path": rel }),
        );
        assert_eq!(other["isError"], true, "{other}");
        assert!(!path.exists());

        let r = call(
            &mut session,
            "live_promote_watchpoint",
            json!({ "id": "player.health", "insn_rva": format!("{insn_rva:#x}"),
                    "domain": "cap.player", "out_path": rel }),
        );
        assert!(r["isError"].is_null(), "{r}");
        let sc = &r["structuredContent"];
        assert_eq!(sc["fn_rva"], format!("{fn_rva:#x}"));
        assert_eq!(sc["offset"], "0x130");
        assert_eq!(sc["width"], 4);
        assert_eq!(sc["access"], "access");
        assert_eq!(sc["signature"]["kind"], "field_insn");
        assert_eq!(sc["locator"]["status"], "observed");
        assert_eq!(sc["locator"]["hits"], 5);
        assert_eq!(sc["locator"]["sessions"], 1);
        assert_eq!(sc["label"]["evidence"], "ai_proposed");
        let text = sc.to_string();
        assert!(!text.contains("verified"), "{text}");
        assert!(sc.get("field_insn").is_none());

        let batch = WatchpointObservationBatch::load_or_new(&path, session.exe_sha256()).unwrap();
        assert_eq!(batch.schema, WATCHPOINT_OBSERVATION_SCHEMA);
        let o = &batch.observations[0];
        assert_eq!(o.hit_count, 5);
        assert_eq!(o.watched_len, Some(4));
        assert_eq!(o.owner_class.as_deref(), Some(".?AVPlayer@game@@"));
        assert_eq!(o.session_ids, vec!["4242:0x140000000".to_owned()]);
        assert!(o.label_evidence.is_suggestion());
    }

    #[test]
    fn promotion_refuses_a_hit_on_another_field() {
        let (exe, _, insn_rva) = fixture_exe_with_pdata();
        let (rel, path) = out_file("other");
        let _cleanup = LocalCleanup {
            files: vec![path.clone()],
            dirs: vec![],
        };
        let mut session = Session::open(&exe, None).unwrap();
        let game = fake_game(&mut session);
        // The instruction touched OBJ + 8 + 0x130, which overlaps nothing we armed.
        watch_and_hit(
            &mut session,
            &game,
            vec![field_hit(insn_rva, OBJ + 8, 0x130, 1)],
        );
        let r = call(
            &mut session,
            "live_promote_watchpoint",
            json!({ "id": "player.health", "insn_rva": format!("{insn_rva:#x}"), "out_path": rel }),
        );
        assert_eq!(r["isError"], true, "{r}");
        assert!(r.to_string().contains("another field"), "{r}");
        assert!(!path.exists());
    }

    #[test]
    fn caller_supplied_access_or_hit_count_is_an_error() {
        let (exe, _, insn_rva) = fixture_exe_with_pdata();
        let (rel, path) = out_file("args");
        let _cleanup = LocalCleanup {
            files: vec![path.clone()],
            dirs: vec![],
        };
        let mut session = Session::open(&exe, None).unwrap();
        let game = fake_game(&mut session);
        watch_and_hit(
            &mut session,
            &game,
            vec![field_hit(insn_rva, OBJ, 0x130, 1)],
        );
        for (k, v) in [("access", json!("write")), ("hit_count", json!(3))] {
            let mut args = json!({ "id": "player.health", "insn_rva": format!("{insn_rva:#x}"),
                                   "out_path": rel });
            args[k] = v;
            let r = call(&mut session, "live_promote_watchpoint", args);
            assert_eq!(r["isError"], true, "{r}");
            assert!(r.to_string().contains("cannot be passed"), "{r}");
        }
        assert!(!path.exists());

        let tools = session
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .unwrap();
        let promote = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "live_promote_watchpoint")
            .unwrap()
            .clone();
        let props = &promote["inputSchema"]["properties"];
        assert!(props.get("access").is_none() && props.get("hit_count").is_none());
        assert!(!promote["description"]
            .as_str()
            .unwrap()
            .contains("verified"));
    }

    #[test]
    fn arming_a_new_watch_forgets_earlier_hits() {
        let (exe, _, insn_rva) = fixture_exe_with_pdata();
        let (rel, path) = out_file("rearm");
        let _cleanup = LocalCleanup {
            files: vec![path.clone()],
            dirs: vec![],
        };
        let mut session = Session::open(&exe, None).unwrap();
        let game = fake_game(&mut session);
        watch_and_hit(
            &mut session,
            &game,
            vec![field_hit(insn_rva, OBJ, 0x130, 1)],
        );
        let r = call(
            &mut session,
            "live_watch",
            json!({ "addrs": ["0x30000000"], "type": "i32", "kind": "write" }),
        );
        assert!(r["isError"].is_null(), "{r}");
        let r = call(
            &mut session,
            "live_promote_watchpoint",
            json!({ "id": "player.health", "insn_rva": format!("{insn_rva:#x}"), "out_path": rel }),
        );
        assert_eq!(r["isError"], true, "{r}");
        assert!(r.to_string().contains("no recorded hit"), "{r}");

        // Stopping the watch forgets them as well.
        watch_and_hit(
            &mut session,
            &game,
            vec![field_hit(insn_rva, OBJ, 0x130, 1)],
        );
        let r = call(&mut session, "live_watch", json!({ "stop": true }));
        assert!(r["isError"].is_null(), "{r}");
        let r = call(
            &mut session,
            "live_promote_watchpoint",
            json!({ "id": "player.health", "insn_rva": format!("{insn_rva:#x}"), "out_path": rel }),
        );
        assert_eq!(r["isError"], true, "{r}");
        assert!(!path.exists());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use serde_json::{json, Value};
    use sledgehammer_recorder::watch_promote::{
        WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
    };

    use super::promote_tests::{
        fake_game, field_hit, fixture_exe_with_pdata, watch_and_hit, LocalCleanup, OBJ,
    };
    use crate::research::Research;
    use crate::Session;

    #[test]
    fn live_promote_watchpoint_stays_inside_the_local_folder_and_research_blocks_it() {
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
        // Before live link is configured, base tool count is 22 and Session::call blocks promote.
        let list_idle = session
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .unwrap();
        assert_eq!(list_idle["result"]["tools"].as_array().unwrap().len(), 22);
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
        let sha_for_rec = session.exe_sha256().to_owned();
        let game = fake_game(&mut session);
        let list_live = session
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .unwrap();
        assert!(list_live["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "live_promote_watchpoint"));
        watch_and_hit(
            &mut session,
            &game,
            vec![field_hit(insn_rva, OBJ, 0x130, 3)],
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
        assert_eq!(sc["locator"]["status"], "observed");
        assert_eq!(sc["label"]["evidence"], "ai_proposed");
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

#[cfg(test)]
mod pack_run_tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{json, Value};
    use sledgehammer_discover::engine_pack::Pack;

    use super::promote_tests::{fixture_exe_with_pdata, LocalCleanup};
    use crate::Session;

    const PACK: &str = r#"{
      "schema": "sledgehammer.engine-pack/1",
      "id": "fixture-live",
      "version": 2,
      "maintained_in": "fallenclocks/sledgehammer",
      "recognise": [{ "signal": "image_string", "text": "anything", "weight": 1 }],
      "min_recognition": 1,
      "sources": [],
      "hashes": [],
      "recipes": [
        {
          "id": "live.table", "role": "console_commands", "domain": "console",
          "origin": ["own"], "grade": "registry_hash",
          "body": { "kind": "walk", "read_from": "loaded_image", "steps": [
            { "step": "string_ref", "text": "register console commands" },
            { "step": "table", "stride": 8, "count": { "by": "fixed", "rows": 2 }, "max_rows": 4 },
            { "step": "column", "name": "word", "at": 0, "kind": "u32" }
          ], "invariants": [{ "check": "min_rows", "rows": 1 }] },
          "note": "Fixture."
        },
        {
          "id": "disk.table", "role": "console_commands", "domain": "console",
          "origin": ["own"], "grade": "registry_hash",
          "body": { "kind": "walk", "read_from": "disk_image", "steps": [
            { "step": "string_ref", "text": "x" },
            { "step": "table", "stride": 8, "count": { "by": "fixed", "rows": 1 }, "max_rows": 4 },
            { "step": "column", "name": "word", "at": 0, "kind": "u32" }
          ], "invariants": [{ "check": "min_rows", "rows": 1 }] },
          "note": "Runs from disk, never through the link."
        }
      ],
      "hazards": [],
      "titles": [],
      "oracles": []
    }"#;

    fn session(walk_replies: Vec<Value>) -> (Session, Arc<Mutex<Vec<Value>>>) {
        let (exe, _, _) = fixture_exe_with_pdata();
        let mut s = Session::open(&exe, None).unwrap();
        let sha = s.exe_sha256().to_owned();
        let sent: Arc<Mutex<Vec<Value>>> = Arc::default();
        let log = Arc::clone(&sent);
        let replies = Arc::new(Mutex::new(walk_replies));
        s.set_live_link(Box::new(move |req: &Value| {
            log.lock().unwrap().push(req.clone());
            Ok(match req["cmd"].as_str().unwrap() {
                "status" => json!({ "ok": true, "exe_sha256": sha }),
                "walk" => replies.lock().unwrap().remove(0),
                _ => json!({ "ok": false, "error": "no" }),
            })
        }));
        s.packs = vec![Pack::parse(PACK.as_bytes()).unwrap()];
        (s, sent)
    }

    fn call(s: &mut Session, args: Value) -> Value {
        s.handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "live_pack_run", "arguments": args } }))
            .unwrap()["result"]
            .clone()
    }

    fn rows(words: &[u64]) -> Value {
        json!({ "ok": true, "columns": ["word"], "rows": words.iter().map(|w| json!([{ "number": w }])).collect::<Vec<_>>(), "unreadable_bytes": 0 })
    }

    #[test]
    fn a_loaded_walk_runs_twice_in_the_game_and_writes_a_private_report() {
        let rel = format!("mcp-test-pack-run-{}-a.json", std::process::id());
        let _cleanup = LocalCleanup {
            files: vec![std::path::Path::new(".sledgehammer-local").join(&rel)],
            dirs: vec![],
        };
        let (mut s, sent) = session(vec![rows(&[7, 9]), rows(&[7, 9])]);
        let r = call(&mut s, json!({ "out_path": rel }));
        assert!(r["isError"].is_null(), "{r}");
        let v = &r["structuredContent"];
        assert_eq!(v["recipes"].as_array().unwrap().len(), 1, "{v}");
        assert_eq!(v["recipes"][0]["recipe"], "live.table");
        assert_eq!(v["recipes"][0]["rows"], 2);
        assert!(v["recipes"][0]["error"].is_null());
        // Counts only in the answer: no RVAs or cell values.
        assert!(!v.to_string().contains("\"number\""));
        let walks: Vec<Value> = sent
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["cmd"] == "walk")
            .cloned()
            .collect();
        assert_eq!(walks.len(), 2);
        assert_eq!(walks[0]["steps"][0]["step"], "string_ref");
        let report: Value = serde_json::from_slice(
            &std::fs::read(std::path::Path::new(".sledgehammer-local").join(&rel)).unwrap(),
        )
        .unwrap();
        assert_eq!(report[0]["schema"], "sledgehammer.pack-run/1");
        assert_eq!(report[0]["build"], s.exe_sha256());
        assert_eq!(report[0]["recipes"][0]["rows"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn two_reads_that_disagree_give_no_rows() {
        let rel = format!("mcp-test-pack-run-{}-b.json", std::process::id());
        let _cleanup = LocalCleanup {
            files: vec![std::path::Path::new(".sledgehammer-local").join(&rel)],
            dirs: vec![],
        };
        let (mut s, _) = session(vec![rows(&[7, 9]), rows(&[7, 9, 11])]);
        let v = call(&mut s, json!({ "out_path": rel }))["structuredContent"].clone();
        assert_eq!(v["recipes"][0]["rows"], 0);
        assert!(v["recipes"][0]["error"]
            .as_str()
            .unwrap()
            .contains("repeat"));
    }

    #[test]
    fn a_failed_invariant_in_the_game_is_reported_and_not_repeated() {
        let rel = format!("mcp-test-pack-run-{}-c.json", std::process::id());
        let _cleanup = LocalCleanup {
            files: vec![std::path::Path::new(".sledgehammer-local").join(&rel)],
            dirs: vec![],
        };
        let (mut s, sent) = session(vec![
            json!({ "ok": false, "error": "invariant min_rows: 0 rows" }),
        ]);
        let v = call(&mut s, json!({ "out_path": rel }))["structuredContent"].clone();
        assert!(v["recipes"][0]["error"]
            .as_str()
            .unwrap()
            .contains("min_rows"));
        let walks = sent
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["cmd"] == "walk")
            .count();
        assert_eq!(walks, 1);
    }

    #[test]
    fn without_a_recognising_pack_or_with_a_refusing_one_nothing_reaches_the_game() {
        let (mut s, sent) = session(vec![]);
        s.packs.clear();
        let r = call(&mut s, json!({}));
        assert_eq!(r["isError"], true);
        assert!(r["content"][0]["text"].as_str().unwrap().contains("--pack"));
        let (mut s, sent2) = session(vec![]);
        s.probes_refused = Some("engine pack forbids discovery probes".into());
        let r = call(&mut s, json!({}));
        assert_eq!(r["isError"], true);
        assert!(sent.lock().unwrap().is_empty());
        assert!(sent2.lock().unwrap().is_empty());
        let (mut s, _) = session(vec![]);
        let r = call(&mut s, json!({ "recipe": "disk.table" }));
        assert!(r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("disk.table"));
    }
}

#[cfg(test)]
mod pipe_tests {
    use std::cell::Cell;
    use std::io::{Error, ErrorKind};
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::{open_when_free, pipe_is_busy, pipe_link, ERROR_PIPE_BUSY};

    const GONE: Duration = Duration::from_millis(30);
    const BUSY: Duration = Duration::from_millis(500);
    /// For a pipe that does open: a slow machine must not run out of time first.
    const PLENTY: Duration = Duration::from_secs(60);

    /// An opener that fails with each of `errors` in turn and then succeeds, and the
    /// count of its calls.
    fn opener(errors: Vec<Error>) -> (impl FnMut() -> std::io::Result<u32>, Rc<Cell<u32>>) {
        let tries = Rc::new(Cell::new(0));
        let seen = Rc::clone(&tries);
        let mut errors = errors.into_iter();
        let open = move || {
            seen.set(seen.get() + 1);
            errors.next().map_or(Ok(7), Err)
        };
        (open, tries)
    }

    fn gone() -> Error {
        Error::from(ErrorKind::NotFound)
    }

    fn busy() -> Error {
        Error::from_raw_os_error(ERROR_PIPE_BUSY)
    }

    #[test]
    fn a_request_sent_right_after_another_waits_for_the_pipe() {
        // What a client sees after an answer: the old instance is still closing (busy),
        // then no instance exists (gone), then the game listens again.
        let (open, tries) = opener(vec![busy(), busy(), gone(), gone()]);
        assert_eq!(open_when_free(open, PLENTY, PLENTY).unwrap(), 7);
        assert_eq!(tries.get(), 5);
        // A pipe that was only gone is waited for as well.
        let (open, tries) = opener(vec![gone(), gone(), gone()]);
        assert_eq!(open_when_free(open, PLENTY, PLENTY).unwrap(), 7);
        assert_eq!(tries.get(), 4);
        // And one that is there is opened once.
        let (open, tries) = opener(vec![]);
        assert_eq!(open_when_free(open, PLENTY, PLENTY).unwrap(), 7);
        assert_eq!(tries.get(), 1);
    }

    #[test]
    fn no_game_is_reported_after_the_short_wait_and_a_busy_one_after_the_long_wait() {
        let started = Instant::now();
        let e = open_when_free(|| Err::<u32, _>(gone()), GONE, BUSY).unwrap_err();
        let took = started.elapsed();
        assert_eq!(e.kind(), ErrorKind::NotFound);
        assert!(!pipe_is_busy(&e));
        assert!(took >= GONE && took < BUSY, "{took:?}");

        let started = Instant::now();
        let e = open_when_free(|| Err::<u32, _>(busy()), GONE, BUSY).unwrap_err();
        assert!(pipe_is_busy(&e));
        assert!(started.elapsed() >= BUSY);

        // A pipe that was seen busy exists: when it is then gone for a moment, the
        // request keeps the long wait.
        let started = Instant::now();
        let mut first = true;
        let e = open_when_free(
            || {
                Err::<u32, _>(if std::mem::take(&mut first) {
                    busy()
                } else {
                    gone()
                })
            },
            GONE,
            BUSY,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound);
        assert!(started.elapsed() >= BUSY);
    }

    #[test]
    fn any_other_error_is_not_tried_again() {
        let (open, tries) = opener(vec![Error::from(ErrorKind::PermissionDenied), gone()]);
        let e = open_when_free(open, GONE, BUSY).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied);
        assert_eq!(tries.get(), 1);
    }

    #[test]
    fn the_link_says_no_game_when_nothing_listens() {
        let name = format!("sledgehammer-live-nobody-{}", std::process::id());
        let mut link = pipe_link(name.clone());
        let started = Instant::now();
        let e = link(&json!({ "cmd": "status" })).unwrap_err();
        assert!(e.starts_with("no game with the live link at"), "{e}");
        assert!(e.contains(&name), "{e}");
        assert!(started.elapsed() < Duration::from_secs(4), "{e}");
    }

    /// Away from Windows the pipe's name is a path; a Unix socket there is the game.
    #[cfg(unix)]
    #[test]
    fn a_unix_socket_at_the_pipe_path_answers_one_request_per_connection() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        use serde_json::Value;

        use super::{path_link, pipe_path};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(pipe_path("sledgehammer-live"));
        let listener = UnixListener::bind(&path).unwrap();
        let game = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for n in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                let mut out = stream;
                writeln!(out, "{}", json!({ "ok": true, "cmd": req["cmd"], "n": n })).unwrap();
                // One request per connection: the client closes once it has the answer.
                let mut more = String::new();
                assert_eq!(reader.read_line(&mut more).unwrap(), 0, "{more}");
                seen.push(req);
            }
            seen
        });
        let mut link = path_link(path.to_str().unwrap().to_owned());
        assert_eq!(
            link(&json!({ "cmd": "status" })).unwrap(),
            json!({ "ok": true, "cmd": "status", "n": 0 })
        );
        let read = link(&json!({ "cmd": "read", "addr": 16, "ty": "i32" })).unwrap();
        assert_eq!(read["n"], 1, "{read}");
        let seen = game.join().unwrap();
        assert_eq!(
            seen,
            vec![
                json!({ "cmd": "status" }),
                json!({ "cmd": "read", "addr": 16, "ty": "i32" })
            ]
        );

        // The game is gone and its socket is left behind: no game, at once.
        assert!(path.exists());
        let started = Instant::now();
        let e = link(&json!({ "cmd": "status" })).unwrap_err();
        assert!(e.starts_with("no game with the live link at"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(1), "{e}");
    }

    /// Anything at the pipe path that is no socket is opened as a file, as before.
    #[cfg(unix)]
    #[test]
    fn a_plain_file_at_the_pipe_path_is_no_socket() {
        use super::{path_link, pipe_path};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(pipe_path("sledgehammer-live"));
        std::fs::write(&path, b"").unwrap();
        let mut link = path_link(path.to_str().unwrap().to_owned());
        // The request is written into the file and the empty rest of it is no reply.
        let e = link(&json!({ "cmd": "status" })).unwrap_err();
        assert!(e.starts_with("bad reply from the game"), "{e}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"cmd\":\"status\"}\n"
        );
    }
}
