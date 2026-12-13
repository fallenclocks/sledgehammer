//! Opt-in, developer-only readers for fingerprinted installation metadata.
//! Readers receive bytes, never paths. The host supplies provenance and validates
//! the entire result before returning any observations. See docs/READERS.md.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::inventory::Kind;
use crate::naming::file_sha256;
use crate::observations::{Limits, Observations, Record, Source};
use crate::project::{self, Project, Status};

/// A content declaration. Neither variant can claim a native route or a write.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Declaration {
    /// The requested action references a scoped selector.
    Selector {
        /// Content choice.
        key: String,
        /// Declared action.
        request: String,
        /// Registry including integer width, for example `events.u16`.
        registry: String,
        /// Hexadecimal selector.
        selector: String,
    },
    /// The requested action ends at a data record.
    Content {
        /// Content choice.
        key: String,
        /// Declared action.
        request: String,
        /// Destination record.
        content_only: String,
    },
}

/// Implement in trusted Rust code. Propagate the first decoding or sink error.
pub trait Reader {
    /// Stable reader name and version for source identity.
    fn identity(&self) -> (&'static str, &'static str);
    /// Accepted inventory extension without the period.
    fn extension(&self) -> &'static str;
    /// Decode a complete bounded input without opening any other files.
    ///
    /// # Errors
    /// Reject malformed or unsupported data, including trailing garbage.
    fn decode(
        &self,
        bytes: &[u8],
        emit: &mut dyn FnMut(Declaration) -> Result<(), String>,
    ) -> Result<(), String>;
}

/// Strict UTF-8 JSON Lines, one declaration per line.
pub struct JsonLines;

impl Reader for JsonLines {
    fn identity(&self) -> (&'static str, &'static str) {
        ("jsonl", "1")
    }

    fn extension(&self) -> &'static str {
        "jsonl"
    }

    fn decode(
        &self,
        bytes: &[u8],
        emit: &mut dyn FnMut(Declaration) -> Result<(), String>,
    ) -> Result<(), String> {
        let input = std::str::from_utf8(bytes).map_err(|_| "expected UTF-8 metadata")?;
        for (i, line) in input.lines().enumerate() {
            let invalid = || format!("invalid JSON Lines declaration on line {}", i + 1);
            // Serde can also deserialize positional arrays into structs.
            if !line.trim_start().starts_with('{') {
                return Err(invalid());
            }
            emit(serde_json::from_str(line).map_err(|_| invalid())?)?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Exchange<'a> {
    schema: &'static str,
    fixture: bool,
    build: &'a str,
    sources: [Source; 1],
    records: Vec<Record>,
}

/// Read one exact inventory occurrence from a quiescent installation. The
/// selected project supplies the build. Re-index with the serialized result
/// to recheck both build and metadata before activation.
///
/// # Errors
/// Rejects unsupported, changed, malformed, empty or oversized sources.
pub fn read(
    root: &Path,
    project: &Project,
    locator: &str,
    domain: &str,
    reader: &dyn Reader,
) -> Result<Observations, String> {
    let limits = Limits::default();
    let path = Path::new(locator);
    if locator.contains(['\\', ':'])
        || locator.split('/').any(|p| matches!(p, "" | "." | ".."))
        || locator.split('/').count() > limits.depth
        || locator.len() > limits.field_bytes
        || domain.len() > limits.field_bytes
        || !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(reader.extension()))
    {
        return Err("unsupported metadata path or domain".into());
    }
    let digest = project
        .sources
        .iter()
        .find(|s| s.locator == locator && s.kind == Kind::Metadata && s.status == Status::Metadata)
        .and_then(|s| s.sha256.as_deref())
        .ok_or("expected an indexed metadata file")?;
    let bytes = project::read_private(root, path, limits.bytes as u64)
        .map_err(|_| "unreadable or oversized metadata file")?;
    if file_sha256(&bytes) != digest {
        return Err("metadata changed since indexing".into());
    }
    let (name, version) = reader.identity();
    let source = Source {
        id: "1".into(),
        kind: "content".into(),
        locator: locator.into(),
        sha256: digest.into(),
        reader: name.into(),
        version: version.into(),
        domain: domain.into(),
        member: None,
    };
    let mut records = Vec::new();
    // Bound repeated fields (especially a long domain) before serialization.
    let mut remaining = limits.bytes;
    let mut exceeded = false;
    let mut emit = |subject: &str, predicate: &str, object: &str, scope: &str| {
        let size = subject.len() + predicate.len() + object.len() + scope.len();
        if exceeded || records.len() + 1 >= limits.entries || size > remaining {
            exceeded = true;
            return Err("metadata expansion limit exceeded".to_owned());
        }
        remaining -= size;
        records.push(Record {
            id: records.len().to_string(),
            source: source.id.clone(),
            subject: subject.into(),
            predicate: predicate.into(),
            object: object.into(),
            scope: scope.into(),
        });
        Ok(())
    };
    reader.decode(&bytes, &mut |row| match row {
        Declaration::Selector {
            key,
            request,
            registry,
            selector,
        } => {
            emit(&key, "requests", &request, domain)?;
            emit(&request, "uses_selector", &selector, &registry)
        }
        Declaration::Content {
            key,
            request,
            content_only,
        } => {
            emit(&key, "requests", &request, domain)?;
            emit(&request, "content_only", &content_only, domain)
        }
    })?;
    // An adapter accidentally swallowing a sink error must never publish a prefix.
    if exceeded {
        return Err("metadata expansion limit exceeded".into());
    }
    if records.is_empty() {
        return Err("no metadata declarations".into());
    }
    let exchange = Exchange {
        schema: "sledgehammer.observations/1",
        fixture: false,
        build: &project.main_sha256,
        sources: [source],
        records,
    };
    let encoded = serde_json::to_vec(&exchange).map_err(|e| e.to_string())?;
    Observations::read(
        encoded.as_slice(),
        exchange.build,
        &project::verified_sources(&project.sources),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observations::Outcome;
    use crate::project::{index, IndexOptions};
    use sledgehammer_scan::testing::call_graph_game;
    use std::fs;

    const ROW: &str = r#"{"key":"hello","request":"wave","registry":"vm.u16","selector":"0xa"}"#;

    #[test]
    fn exchange_reopens_with_verified_identity_and_scoped_facts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("install");
        let out = tmp.path().join("project");
        fs::create_dir_all(root.join("data")).unwrap();
        fs::write(root.join("main.exe"), call_graph_game().file).unwrap();
        let locator = "data/actions.jsonl";
        let source = root.join(locator);
        let local = r#"{"key":"look","request":"show","content_only":"map"}"#;
        fs::write(&source, format!("{ROW}\r\n{local}\n{ROW}\n")).unwrap();
        index(&root, &out, &IndexOptions::default()).unwrap();
        let project = Project::open(&out).unwrap();
        let load = |path| read(&root, &project, path, "events", &JsonLines);
        let set = load(locator).unwrap();
        assert_eq!(set.len(), 4);
        assert_eq!(set.sources()[0].locator, locator);
        assert_eq!(set.sources()[0].reader, "jsonl");
        assert_eq!(set.query("hello").outcome, Outcome::MissingRoute);
        assert_eq!(set.query("hello").evidence[1].object, "0x000A");
        assert_eq!(set.query("look").outcome, Outcome::ContentOnly);
        assert!(!set.query("look").exportable);

        let exchange = tmp.path().join("exchange.json");
        fs::write(&exchange, serde_json::to_vec(&set).unwrap()).unwrap();
        let options = IndexOptions {
            observations: Some(exchange),
            ..Default::default()
        };
        assert_eq!(index(&root, &out, &options).unwrap().observations, 4);
        let reopened = Project::open(&out).unwrap().observations(&out).unwrap();
        assert_eq!(set.records(), reopened.records());
        assert_eq!(set.sources(), reopened.sources());

        for path in ["../actions.jsonl", "data/missing.jsonl", "main.exe"] {
            assert!(load(path).is_err());
        }
        fs::write(&source, ROW).unwrap();
        assert!(load(locator).unwrap_err().contains("changed"));
        assert!(index(&root, &out, &options).is_err());
    }

    #[test]
    fn rejects_invalid_rows_without_echoing_input() {
        for invalid in [
            "",
            "private",
            r#"["a","b","c"]"#,
            r#"{"key":"a","request":"b","registry":"vm.u8"}"#,
            r#"{"key":"a","request":"b","content_only":"c","source":"private"}"#,
            r#"{"key":"a","request":"b","content_only":"c","registry":"vm.u8","selector":"0x1"}"#,
            r#"{"key":"a","key":"x","request":"b","content_only":"c"}"#,
        ] {
            let bytes = format!("{ROW}\n{invalid}\n");
            let err = JsonLines
                .decode(bytes.as_bytes(), &mut |_| Ok(()))
                .unwrap_err();
            assert_eq!(err, "invalid JSON Lines declaration on line 2");
        }
        assert!(JsonLines.decode(&[0xff], &mut |_| Ok(())).is_err());
    }

    #[test]
    fn no_partial_result_after_validation_or_expansion_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("install");
        let out = tmp.path().join("project");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("main.exe"), call_graph_game().file).unwrap();
        fs::write(
            root.join("bad.jsonl"),
            format!("{ROW}\n{}", ROW.replace("0xa", "0x10000")),
        )
        .unwrap();
        fs::write(root.join("empty.jsonl"), "").unwrap();
        fs::write(root.join("many.jsonl"), format!("{ROW}\n").repeat(32_768)).unwrap();
        index(&root, &out, &IndexOptions::default()).unwrap();
        let project = Project::open(&out).unwrap();
        for (locator, reason) in [
            ("bad.jsonl", "overflow"),
            ("empty.jsonl", "no metadata"),
            ("many.jsonl", "limit"),
        ] {
            let err = read(&root, &project, locator, "events", &JsonLines).unwrap_err();
            assert!(err.contains(reason), "{err}");
        }
    }
}
