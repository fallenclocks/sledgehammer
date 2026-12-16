//! Explicit local imports. Assistant preview and framework check invoke installed siblings.
mod assistant;
pub(crate) mod checker;
use crate::data::{clipped, paged, read, GridRow, Request, Results, View, LIMIT};
use serde_json::{json, Value};
use sledgehammer_discover::{activity::Scope, naming::file_sha256, project::Project};
use sledgehammer_scan::package::{Dependency, Package, Requirements, Symbol};
use std::{collections::BTreeMap, path::Path};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    pub desktop_activity: bool,
    pub requirements: String,
    pub framework: String,
    pub example_release: Option<u32>,
    pub parent: String,
    pub filter: String,
    pub key: String,
    pub signature: String,
    pub floor: String,
}

fn file(name: &str) -> Result<Vec<u8>, String> {
    let path = Path::new(name.trim());
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    read(
        parent,
        Path::new(path.file_name().ok_or("Select a JSON file")?),
        8 << 20,
    )
}

fn value(pkg: &Package, s: &Symbol) -> String {
    let d = Dependency {
        key: Some(s.key.clone()),
        id: None,
        kind: s.kind,
        domain: s.domain.clone(),
        contract_revision: s.contract_revision,
        contract_sha256: None,
        optional: false,
    };
    match pkg.lookup(&pkg.manifest().library, &d) {
        Ok(n) => format!("0x{n:X}"),
        Err(reason) => reason.into(),
    }
}

fn key_bytes(key: &str) -> Result<[u8; 32], String> {
    let key = key.trim();
    if key.len() != 64 || !key.is_ascii() {
        return Err("Expected a trusted 64-character hex public key".into());
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&key[2 * i..2 * i + 2], 16).map_err(|_| "Invalid public key")?;
    }
    Ok(out)
}

fn pair(dir: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let dir = Path::new(dir.trim());
    Ok((
        read(dir, Path::new("manifest.json"), 16 << 20)?,
        read(dir, Path::new("table.shrt"), 64 << 20)?,
    ))
}

fn versioned(q: &Request, mut result: Results, version: String) -> Result<Results, String> {
    if q.version
        .as_ref()
        .is_some_and(|previous| previous != &version)
    {
        return Err(
            "The imported files or settings changed. Run the review again from the first page."
                .into(),
        );
    }
    result.version = Some(version);
    Ok(result)
}

fn on_page(index: usize, at: usize) -> bool {
    (at..at.saturating_add(LIMIT)).contains(&index)
}

fn package(q: &Request, p: &Project) -> Result<Results, String> {
    let o = &q.options;
    let requirements = file(&o.requirements)?;
    let req: Requirements = serde_json::from_slice(&requirements).map_err(|e| e.to_string())?;
    let (bytes, table) = pair(&q.input)?;
    let previous = (!o.parent.trim().is_empty())
        .then(|| pair(&o.parent))
        .transpose()?;
    let digest = previous.as_ref().map(|(bytes, _)| file_sha256(bytes));
    let signed = !o.key.is_empty() || !o.signature.is_empty() || !o.floor.is_empty();
    let signature = signed.then(|| file(&o.signature)).transpose()?;
    let pkg = if let Some(signature) = &signature {
        let policy = sledgehammer_scan::package::PublisherPolicy {
            public_key: key_bytes(&o.key)?,
            minimum_release: if o.floor.is_empty() {
                None
            } else {
                Some(
                    o.floor
                        .trim()
                        .parse()
                        .map_err(|_| "Invalid release floor")?,
                )
            },
            expected_parent: digest.as_deref(),
        };
        Package::open_verified(
            &bytes,
            &table,
            &req.library,
            &p.main_sha256,
            &policy,
            signature,
        )?
    } else {
        Package::open(&bytes, &table, &req.library, &p.main_sha256)?
    };
    let report = pkg.check(&req)?;
    let m = pkg.manifest();
    if let Some(expected) = o.example_release {
        if m.release != expected || m.library != "demo.health" {
            return Err("Wrong package for this example release".into());
        }
    }
    let advisory = (!o.framework.trim().is_empty())
        .then(|| file(&o.framework))
        .transpose()?;
    let preview = advisory
        .as_deref()
        .map(|raw| crate::framework::Preview::read(raw, &bytes, m))
        .transpose()?;
    // Bind the bytes used by the validators, including optional files and policy.
    let fingerprint = json!([
        file_sha256(&requirements),
        file_sha256(&bytes),
        file_sha256(&table),
        digest,
        previous.as_ref().map(|(_, data)| file_sha256(data)),
        advisory.as_deref().map(file_sha256),
        signature.as_deref().map(file_sha256),
        o.key,
        o.floor,
        o.filter,
        o.example_release
    ]);
    let version = file_sha256(fingerprint.to_string().as_bytes());
    let parent = previous
        .map(|(bytes, table)| pkg.open_parent(&bytes, &table))
        .transpose()?;
    let mut ids = BTreeMap::new();
    let mut keys = BTreeMap::new();
    for s in &m.symbols {
        ids.insert(s.id, s);
        keys.insert(&s.key, s);
    }
    let mut addresses = BTreeMap::new();
    let mut prior = BTreeMap::new();
    if let Some(b) = &parent {
        for old in &b.manifest().symbols {
            if old.kind != sledgehammer_scan::TargetKind::FieldOffset
                && old.status == sledgehammer_scan::package::Status::Available
            {
                addresses
                    .entry(value(b, old))
                    .or_insert_with(Vec::new)
                    .push(old);
            }
            prior.insert(old.id, old);
        }
    }
    let mut grid = Vec::new();
    let mut rows = Vec::new();
    let filter = q.options.filter.trim().to_lowercase();
    let mut matched = 0;
    for f in &report.features {
        let start = rows.len();
        for dep in &f.dependencies {
            let sym = dep
                .id
                .and_then(|id| ids.get(&id))
                .or_else(|| dep.key.as_ref().and_then(|key| keys.get(key)))
                .copied();
            let key = sym.map_or_else(
                || {
                    dep.key
                        .clone()
                        .unwrap_or_else(|| format!("#{}", dep.id.unwrap_or_default()))
                },
                |s| format!("{}   #{}", s.key, s.id),
            );
            if !format!("{} {key}", f.name).to_lowercase().contains(&filter) {
                continue;
            }
            let mut detail = String::new();
            if let Some(s) = sym {
                detail = format!(
                    "{:?}   ·   {}   ·   contract {}\nCurrent value   {}",
                    s.kind,
                    s.domain,
                    s.contract_revision,
                    dep.reason
                        .map_or_else(|| value(&pkg, s), |why| format!("Unavailable ({why})"))
                );
                if let Some(b) = &parent {
                    if let Some(old) = prior.get(&s.id) {
                        let before = value(b, old);
                        let changed = old.contract_sha256 != s.contract_sha256
                            || old.contract_revision != s.contract_revision
                            || old.kind != s.kind
                            || old.domain != s.domain;
                        let now = value(&pkg, s);
                        let movement = if dep.reason.is_none()
                            && old.status == sledgehammer_scan::package::Status::Held
                            && s.status == sledgehammer_scan::package::Status::Available
                        {
                            "Restored after hold"
                        } else if dep.reason.is_some()
                            || old.status != sledgehammer_scan::package::Status::Available
                        {
                            "Availability or requirements changed"
                        } else if before == now {
                            "Same value"
                        } else if s.kind == sledgehammer_scan::TargetKind::FieldOffset {
                            "Field offset changed"
                        } else {
                            "Address moved"
                        };
                        detail += &format!(
                            "\nPrevious value   {before}   ·   contract {}\n{}   ·   {}",
                            old.contract_revision,
                            movement,
                            if changed {
                                "Contract changed"
                            } else {
                                "Same contract"
                            }
                        );
                    } else {
                        detail += "\nNew identity";
                    }
                    // Shared addresses count even if this identity stayed in place.
                    if s.status == sledgehammer_scan::package::Status::Available
                        && s.kind != sledgehammer_scan::TargetKind::FieldOffset
                    {
                        if let Some(old) = addresses
                            .get(&value(&pkg, s))
                            .and_then(|list| list.iter().find(|a| a.id != s.id))
                        {
                            detail += &format!("\nAddress reused from {}   #{}", old.key, old.id);
                        }
                    }
                }
            }
            if let Some(preview) = &preview {
                let declaration =
                    sym.map_or("No framework declaration", |s| preview.declaration(&s.key));
                detail = format!("Framework (advisory)   {declaration}\n{detail}");
            }
            if on_page(rows.len(), q.offset) {
                let status = if f.enabled { "Enabled" } else { "Withheld" };
                let availability = dep
                    .reason
                    .map_or_else(|| "Available".to_owned(), |reason| reason.to_string());
                grid.push(GridRow {
                    cells: vec![clipped(&f.name), clipped(&key), status.into()],
                    key: Some(sym.map_or_else(|| key.clone(), |item| item.key.clone())),
                    facts: vec![
                        (
                            "Dependency".into(),
                            if dep.optional { "Optional" } else { "Required" }.into(),
                        ),
                        ("Availability".into(), availability),
                        ("Feature".into(), status.into()),
                    ],
                });
            }
            rows.push((
                format!(
                    "{}   ·   {}\n{key}   ·   {}   ·   {}",
                    clipped(&f.name),
                    if f.enabled { "Enabled" } else { "Withheld" },
                    if dep.optional { "Optional" } else { "Required" },
                    match dep.reason {
                        Some(reason) if dep.optional =>
                            format!("{reason} (optional, does not block this feature)"),
                        Some(reason) => format!("{reason} (required, blocks this feature)"),
                        None => "Available".into(),
                    }
                ),
                detail,
            ));
        }
        matched += usize::from(start != rows.len());
    }
    let mut result = paged(rows.len(), q.offset, rows.into_iter());
    result.grid = grid;
    result.summary = vec![
        ("Library".into(), m.library.clone()),
        ("Release".into(), m.release.to_string()),
        ("Matching features".into(), matched.to_string()),
    ];
    result.headline = format!(
        "{}   ·   release {}   ·   {} of {} features enabled",
        m.library,
        m.release,
        report.features.iter().filter(|f| f.enabled).count(),
        report.features.len()
    );
    result.note = format!(
        "Showing {} features and {} dependencies. Enabled count covers all features. {} {}",
        matched,
        result.total,
        if signed {
            "Publisher signature verified against the supplied key."
        } else {
            "Unsigned local preview. Publisher identity is unverified."
        },
        if parent.is_some() {
            "Parent digest checked."
        } else {
            "No parent selected."
        }
    );
    if o.example_release.is_some() {
        let outcome = |key: &str| {
            report
                .features
                .iter()
                .find(|f| f.name == key)
                .map(|f| if f.enabled { "enabled" } else { "withheld" })
                .ok_or("Missing example feature")
        };
        result.headline = format!(
            "Reading {}   ·   Writing {}\n{}",
            outcome("health.get")?,
            outcome("health.set")?,
            result.headline
        );
    }
    if let Some(preview) = preview {
        result.note.push('\n');
        result.note.push_str(&preview.note);
    }
    versioned(q, result, version)
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing {key}"))
}

fn doctor(v: &Value, at: usize) -> Result<Results, String> {
    if v["schema_version"] != 1 {
        return Err("Expected framework doctor schema version 1".into());
    }
    let mut counts = BTreeMap::from([("fail", 0usize), ("warn", 0), ("info", 0), ("ok", 0)]);
    let mut grid = Vec::new();
    let mut rows = vec![];
    for c in v["checks"].as_array().ok_or("Missing checks")? {
        let status = text(c, "status")?;
        *counts.get_mut(status).ok_or("Unknown diagnostic status")? += 1;
        let list = |key: &str| -> Result<String, String> {
            match c.get(key) {
                None => Ok(String::new()),
                Some(a) => a
                    .as_array()
                    .ok_or("Invalid check details")?
                    .iter()
                    .map(|x| x.as_str().ok_or_else(|| "Invalid detail".to_owned()))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|s| s.join("\n")),
            }
        };
        if on_page(rows.len(), at) {
            let id = text(c, "id")?;
            grid.push(GridRow {
                cells: vec![clipped(text(c, "title")?), status.to_uppercase()],
                key: Some(clipped(id)),
                facts: vec![
                    ("Check ID".into(), clipped(id)),
                    ("Codes".into(), clipped(&list("codes")?)),
                    ("Suggested steps".into(), clipped(&list("fix")?)),
                ],
            });
        }
        rows.push((
            clipped(&format!(
                "{}   ·   {}   ·   {}\n{}",
                status.to_uppercase(),
                text(c, "id")?,
                list("codes")?,
                text(c, "title")?
            )),
            clipped(&format!(
                "Suggested steps\n{}\n\nPrivate details\n{}",
                list("fix")?,
                list("details")?
            )),
        ));
    }
    if rows.is_empty()
        || counts.iter().any(|(k, n)| v["summary"][*k] != *n)
        || v["ok"] != (counts["fail"] == 0)
    {
        return Err("Inconsistent doctor summary".into());
    }
    let mut result = paged(rows.len(), at, rows.into_iter());
    result.grid = grid;
    result.summary = ["fail", "warn", "ok", "info"]
        .map(|status| (status.to_uppercase(), counts[status].to_string()))
        .into();
    result.headline = format!(
        "{} failed   ·   {} warnings   ·   {} passed",
        counts["fail"], counts["warn"], counts["ok"]
    );
    result.note="Unverified framework diagnostics. This format does not establish a match with the open project. Review repair instructions before acting.".into();
    Ok(result)
}

fn behavior(v: &Value, p: &Project, at: usize) -> Result<Results, String> {
    if v["schema"] != "sledgehammer.behavior-review/1"
        || v["new_build"] != p.main_sha256
        || !sledgehammer_scan::is_valid_sha256(text(v, "old_build")?)
    {
        return Err("Stale or unsupported behavior queue".into());
    }
    let mut grid = Vec::new();
    let mut rows = vec![];
    let mut actions = std::collections::BTreeSet::new();
    let mut identities = std::collections::BTreeSet::new();
    for row in v["rows"]
        .as_array()
        .filter(|r| !r.is_empty())
        .ok_or("Missing rows")?
    {
        if !actions.insert(text(row, "action")?) {
            return Err("Duplicate action".into());
        }
        let mut supported = true;
        let mut info = String::new();
        for (side, build) in [("v1", "old_build"), ("v2", "new_build")] {
            let e = &row["evidence"][side];
            let binding = if side == "v1" { "old" } else { "proposed" };
            let id = row[binding]["id"]
                .as_u64()
                .filter(|id| *id > 0)
                .ok_or("Invalid identity")?;
            if !identities.insert((side, id))
                || row[binding]["rva"] != e["candidate"]["rva"]
                || e["candidate"]["rva"] == e["rival"]["rva"]
            {
                return Err("Inconsistent behavior identity".into());
            }
            let verdict = text(e, "verdict")?;
            if !matches!(verdict, "supported" | "rejected" | "insufficient_evidence")
                || !["commitment", "test_sha256"].iter().all(|k| {
                    e[*k]
                        .as_str()
                        .is_some_and(sledgehammer_scan::is_valid_sha256)
                })
            {
                return Err("Invalid experiment evidence".into());
            }
            supported &= verdict == "supported";
            if e["build"] != v[build] {
                return Err("Mixed behavior builds".into());
            }
            info += &format!("{side}   ·   {}\n", text(e, "verdict")?);
            for role in ["candidate", "rival"] {
                let s = &e[role];
                let hits = s["positive"].as_u64().ok_or("Missing hits")?;
                let total = s["positive_trials"].as_u64().ok_or("Missing trials")?;
                let controls = s["controls"].as_object().ok_or("Missing controls")?;
                for c in controls.values() {
                    if c.as_array().is_none_or(|items| items.len() != 2)
                        || c[0].as_u64().ok_or("Invalid control hits")?
                            > c[1].as_u64().ok_or("Invalid control trials")?
                    {
                        return Err("Invalid controls".into());
                    }
                }
                if hits > total || (verdict == "supported" && (total == 0 || controls.is_empty())) {
                    return Err("Invalid trial counts".into());
                }
                info += &format!(
                    "{role}   0x{:X}   ·   {hits}/{total} positive   ·   controls {}\n",
                    s["rva"].as_u64().ok_or("Missing location")?,
                    s["controls"]
                );
            }
        }
        let status = text(row, "disposition")?;
        if status == "retained"
            && (!supported
                || row["migrated"] != row["proposed"]
                || row["old"]["id"] != row["proposed"]["id"]
                || row["reason"] == "ambiguous"
                || !row["needed_review"].is_null())
        {
            return Err("Conflicting retained disposition".into());
        }
        if status == "held" {
            text(row, "needed_review")?;
        }
        if !matches!(status, "held" | "retained") {
            return Err("Unknown disposition".into());
        }
        if on_page(rows.len(), at) {
            let action = clipped(text(row, "action")?);
            grid.push(GridRow {
                cells: vec![
                    action.clone(),
                    if status == "held" { "Held" } else { "Retained" }.into(),
                ],
                key: Some(action),
                facts: vec![
                    ("Reason".into(), clipped(text(row, "reason")?)),
                    (
                        "Next review".into(),
                        clipped(
                            row["needed_review"]
                                .as_str()
                                .unwrap_or("Check the current contract independently"),
                        ),
                    ),
                ],
            });
        }
        rows.push((
            clipped(&format!(
                "{}   ·   {status}\n{}",
                text(row, "action")?,
                row["needed_review"]
                    .as_str()
                    .unwrap_or("Check the current contract independently")
            )),
            clipped(&format!(
                "{}\n{}\nPrevious {}\nProposed {}",
                text(row, "reason")?,
                info,
                row["old"],
                row["proposed"]
            )),
        ));
    }
    let mut result = paged(rows.len(), at, rows.into_iter());
    result.grid = grid;
    result.headline = format!("{} behavior reviews", result.total);
    result.note =
        "Imported benchmark claims only. A retained association does not approve a native call."
            .into();
    Ok(result)
}

pub fn load(q: &Request, p: &Project, scope: Option<&Scope>) -> Result<Results, String> {
    match q.view {
        View::Package => package(q, p),
        View::Assistant => assistant::load(q, p, scope),
        View::Doctor | View::Behavior => {
            let raw = file(&q.input)?;
            let v: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let result = if q.view == View::Doctor {
                doctor(&v, q.offset)?
            } else {
                behavior(&v, p, q.offset)?
            };
            versioned(q, result, file_sha256(&raw))
        }
        _ => unreachable!(),
    }
}

// Review this digest alongside changes to the two assistant tool schemas.
const SCHEMA: &str = "0ac278c52d7d6d795118fc14e8a3f1e0fdd8ab1726465f209747209e1e2a46ff";
fn validate<'a>(v: &'a Value, p: &Project) -> Result<&'a str, String> {
    let pin = text(v, "pin")?;
    let source = text(v, "sourceRevision")?;
    if v["version"] != env!("CARGO_PKG_VERSION")
        || !(source == "unknown"
            || (source.len() == 40 && source.bytes().all(|b| b.is_ascii_hexdigit())))
        || v["name"] != "sledgehammer-mcp"
        || v["mode"] != "assistant-read-only"
        || v["schemaDigest"] != SCHEMA
        || v["allowedTools"] != json!(["explain_evidence", "next_experiment"])
        || v["build"] != p.main_sha256
        || v["revision"] != p.revision
        || !sledgehammer_scan::is_valid_sha256(pin)
    {
        return Err(
            "Unexpected assistant schema, tools or project. Install matching builds and reload."
                .into(),
        );
    }
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_publisher_keys_are_refused() {
        assert!(key_bytes(&"00".repeat(32)).is_ok());
        assert!(key_bytes(&"zz".repeat(32)).is_err());
        assert!(key_bytes("").is_err());
    }
    #[test]
    fn doctor_rejects_wrong_counts_and_versions() {
        let mut v = json!({"schema_version":1,"ok":false,"summary":{"fail":1,"ok":0,"warn":0,"info":0},"checks":[{"id":"proxy","title":"Missing","status":"fail","codes":["FX-1"],"fix":["Repair"]}]});
        let r = doctor(&v, 0).unwrap();
        assert!(r.rows[0].0.contains("FX-1"));
        assert!(r.rows[0].1.contains("Repair"));
        v["ok"] = json!(true);
        assert!(doctor(&v, 0).is_err());
        v["ok"] = json!(false);
        v["schema_version"] = json!(2);
        assert!(doctor(&v, 0).is_err());
    }
    #[test]
    fn behavior_decisions_keep_their_review_details() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let project = Project::open(&root).unwrap();
        let old = "a".repeat(64);
        let sample = |rva| json!({"positive":0,"positive_trials":0,"controls":{},"rva":rva});
        let evidence = |build: &str| json!({"verdict":"insufficient_evidence","build":build,"commitment":"c".repeat(64),"test_sha256":"b".repeat(64),"candidate":sample(1),"rival":sample(2)});
        let queue = json!({"schema":"sledgehammer.behavior-review/1","old_build":old,"new_build":project.main_sha256,
            "rows":[{"action":"inspect","disposition":"held","reason":"ambiguous","needed_review":"Collect samples","old":{"id":1,"rva":1},"proposed":{"id":2,"rva":1},
            "evidence":{"v1":evidence(&old),"v2":evidence(&project.main_sha256)}}]});
        let results = behavior(&queue, &project, 0).unwrap();
        assert_eq!(results.grid[0].cells, ["inspect", "Held"]);
        assert_eq!(results.grid[0].facts[1].1, "Collect samples");
        assert!(results.rows[0].0.contains("Collect samples"));
    }

    #[test]
    fn diagnostics_pages_are_aligned_and_reject_replaced_files() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        let p = Project::open(&root).unwrap();
        let path = tmp.path().join("doctor.json");
        let checks = (0..9)
            .map(|i| json!({"id":i.to_string(),"status":"ok","title":format!("Check {i}")}))
            .collect::<Vec<_>>();
        let mut report = json!({"schema_version":1,"ok":true,"summary":{"fail":0,"warn":0,"info":0,"ok":9},"checks":checks});
        std::fs::write(&path, report.to_string()).unwrap();
        let mut q = Request::open(root);
        q.input = path.display().to_string();
        q.view = View::Doctor;
        let first = load(&q, &p, None).unwrap();
        assert_eq!(first.grid.len(), first.rows.len());
        q.offset = LIMIT;
        q.version = first.version;
        let second = load(&q, &p, None).unwrap();
        assert_eq!(second.grid.len(), 1);
        assert_eq!(second.grid[0].cells, ["Check 8", "OK"]);
        assert_eq!(second.grid[0].key.as_deref(), Some("8"));
        report["checks"][0]["title"] = "Changed".into();
        std::fs::write(path, report.to_string()).unwrap();
        assert!(load(&q, &p, None).unwrap_err().contains("changed"));
    }

    #[test]
    fn refuse_stale_scope_or_unexpected_tools() {
        let dir = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(dir.path(), 0);
        let p = Project::open(&root).unwrap();
        let mut v = json!({"sourceRevision":"unknown","version":env!("CARGO_PKG_VERSION"),"pin":"a".repeat(64),"name":"sledgehammer-mcp","mode":"assistant-read-only","schemaDigest":SCHEMA,"allowedTools":["explain_evidence","next_experiment"],"build":p.main_sha256,"revision":p.revision});
        validate(&v, &p).unwrap();
        for k in [
            "version",
            "sourceRevision",
            "build",
            "revision",
            "schemaDigest",
            "allowedTools",
            "mode",
        ] {
            let old = v[k].take();
            assert!(validate(&v, &p).is_err());
            v[k] = old;
        }
        assert!(behavior(
            &json!({"schema":"sledgehammer.behavior-review/1","new_build":"0".repeat(64)}),
            &p,
            0
        )
        .is_err());
    }

    #[test]
    fn repinned_parent_with_changed_contract_is_refused() {
        use sledgehammer_discover::shrt_writer::{encode, ShrtRecord};
        use std::fs;
        let temp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(temp.path(), 0);
        let project = Project::open(&root).unwrap();
        let mut q = Request::open(root);
        let requirements = temp.path().join("requirements.json");
        fs::write(&requirements,json!({"library":"demo.health","features":[{"name":"stats","dependencies":[{"id":75,"kind":"field_offset","domain":"stats","contract_revision":1}]}]}).to_string()).unwrap();
        q.options.requirements = requirements.display().to_string();
        let mut parent = None;
        for release in 1..=2 {
            let dir = temp.path().join(release.to_string());
            fs::create_dir(&dir).unwrap();
            let payload = encode(
                &key_bytes(&project.main_sha256).unwrap(),
                release,
                &[ShrtRecord {
                    id: 1,
                    name: Some("health.value".into()),
                    kind: sledgehammer_scan::TargetKind::FieldOffset,
                    value: 32,
                    quarantined: false,
                    icf_shared: false,
                    hook: None,
                    domain: Some("stats".into()),
                    prologue: None,
                }],
            )
            .unwrap();
            let manifest=json!({"schema":"sledgehammer.address-package/1","library":"demo.health","release":release,"parent_sha256":parent,
                "build":project.main_sha256,"database_sha256":"0".repeat(64),"target":"x86_64-pc-windows-msvc","payload_sha256":file_sha256(&payload),
                "symbols":[{"key":"health.value","id":75,"kind":"field_offset","domain":"stats","contract_revision":1,"status":"available","owner":"Health","width":4,"record_sha256":null,"contract_sha256":release.to_string().repeat(64)}]}).to_string();
            fs::write(dir.join("manifest.json"), &manifest).unwrap();
            fs::write(dir.join("table.shrt"), payload).unwrap();
            parent = Some(file_sha256(manifest.as_bytes()));
            q.input = dir.display().to_string();
            let result = package(&q, &project).unwrap();
            assert_eq!(
                result.grid[0].cells,
                ["stats", "health.value   #75", "Enabled"]
            );
            assert_eq!(result.grid[0].key.as_deref(), Some("health.value"));
            q.version = result.version;
            q.options.filter = "stats".into();
            assert!(package(&q, &project).unwrap_err().contains("changed"));
            q.options.filter.clear();
            q.version = None;
        }
        q.options.parent = temp.path().join("1").display().to_string();
        assert!(package(&q, &project)
            .unwrap_err()
            .contains("incompatible parent identity"));
    }
}
