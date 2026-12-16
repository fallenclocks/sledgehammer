//! Optional framework declarations are checked after package compatibility.
//! They cannot authorize a dependency or establish publisher identity.
use serde_json::Value;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::{
    is_valid_sha256,
    package::{Manifest, Status},
};
use std::collections::BTreeMap;

pub struct Preview {
    pub note: String,
    declarations: BTreeMap<String, &'static str>,
}

impl Preview {
    pub fn declaration(&self, key: &str) -> &'static str {
        self.declarations
            .get(key)
            .copied()
            .unwrap_or("No framework declaration")
    }

    pub fn read(bytes: &[u8], manifest_bytes: &[u8], m: &Manifest) -> Result<Self, String> {
        let v: Value =
            serde_json::from_slice(bytes).map_err(|e| format!("Invalid framework report. {e}"))?;
        let framework = v["framework"]
            .as_str()
            .filter(|id| {
                (1..=64).contains(&id.len())
                    && id.as_bytes()[0].is_ascii_alphanumeric()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            .ok_or("Invalid framework identifier.")?;
        if v["schema"] != "sledgehammer.framework-preview/1"
            || v["library"] != m.library
            || v["build"] != m.build
            || v["release"] != m.release
            || v["manifest_sha256"] != file_sha256(manifest_bytes)
        {
            return Err("Framework report does not match this package and build.".into());
        }
        let candidate = v["candidate_sha256"]
            .as_str()
            .filter(|s| is_valid_sha256(s))
            .ok_or("Invalid candidate digest")?;
        let revision = v["table_revision"]
            .as_u64()
            .filter(|n| (1..=u64::from(u32::MAX)).contains(n))
            .ok_or("Invalid table revision")?;
        let reader = v["min_reader"]
            .as_u64()
            .filter(|n| matches!(n, 1 | 2))
            .ok_or("Unsupported minimum reader")?;
        let mut pending: BTreeMap<_, _> = m.symbols.iter().map(|s| (s.key.as_str(), s)).collect();
        let mut declarations = BTreeMap::new();
        let mut last = None;
        for entry in v["entries"].as_array().ok_or("Missing framework entries")? {
            let key = entry["key"].as_str().ok_or("Missing framework key")?;
            if last.is_some_and(|prev| prev >= key) {
                return Err("Framework keys must be unique and sorted.".into());
            }
            last = Some(key);
            let symbol = pending.remove(key).ok_or("Unknown framework key")?;
            if entry["kind"] != symbol.kind.as_str() {
                return Err("Framework entry kind mismatch".into());
            }
            let label = match (entry["status"].as_str(), symbol.status) {
                (Some("available"), Status::Available) => "Included",
                (Some("held"), Status::Held | Status::Retired) if reader == 2 => "Held",
                (Some("held"), Status::Held | Status::Retired) => {
                    return Err("Held entries require reader 2.".into())
                }
                _ => return Err("Framework status conflicts with the package.".into()),
            };
            declarations.insert(key.to_owned(), label);
        }
        if pending.values().any(|s| {
            s.status == Status::Available
                || (s.status == Status::Held && s.contract_sha256.is_some())
        }) {
            return Err("Framework report omits a bound package entry.".into());
        }
        let note=format!("{framework}   ·   table revision {revision}   ·   minimum reader {reader}\nAdvisory only. This report is unauthenticated and cannot change compatibility.\nCompare the candidate SHA-256 independently\n{candidate}");
        Ok(Self { note, declarations })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn framework_is_bound_to_exact_package_and_declared_holds() {
        let available = json!({"key":"health.get","kind":"function","status":"available"});
        let held = json!({"key":"health.set","kind":"function","status":"held"});
        let symbols = [&available, &held]
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                let mut s = (*entry).clone();
                s["id"] = json!(90 + i);
                s["domain"] = json!("health");
                s["contract_revision"] = json!(1);
                s["contract_sha256"] = json!("1".repeat(64));
                s["record_sha256"] = json!("2".repeat(64));
                s
            })
            .collect::<Vec<_>>();
        let raw=json!({"schema":"sledgehammer.address-package/1","library":"demo.health","build":"a".repeat(64),
            "release":1,"target":"x86_64-pc-windows-msvc","database_sha256":"b".repeat(64),"payload_sha256":"c".repeat(64),"symbols":symbols}).to_string();
        let m: Manifest = serde_json::from_str(&raw).unwrap();
        let v = json!({"schema":"sledgehammer.framework-preview/1","framework":"sample-kit","build":m.build,"library":m.library,"release":1,
            "manifest_sha256":file_sha256(raw.as_bytes()),"candidate_sha256":"d".repeat(64),"table_revision":3,"min_reader":2,"entries":[available,held]});
        let read = |v: &Value| Preview::read(v.to_string().as_bytes(), raw.as_bytes(), &m);
        let preview = read(&v).unwrap();
        assert!(preview.note.contains("sample-kit"));
        assert_eq!(preview.declaration("health.get"), "Included");
        assert_eq!(preview.declaration("health.set"), "Held");
        assert_eq!(preview.declaration("unknown"), "No framework declaration");
        for (pointer, bad) in [
            ("/framework", json!("")),
            ("/framework", json!("../sample")),
            ("/framework", json!("x".repeat(65))),
            ("/build", json!("f".repeat(64))),
            ("/manifest_sha256", json!("a".repeat(64))),
            ("/min_reader", json!(1)),
            ("/entries", json!([held])),
            ("/entries", json!([available])),
            ("/entries", json!([held, available])),
            ("/entries/1/status", json!("available")),
            ("/entries/1/key", json!("health.get")),
            ("/entries/0/kind", json!("data")),
            ("/table_revision", json!(0)),
            ("/candidate_sha256", json!("F".repeat(64))),
        ] {
            let mut changed = v.clone();
            *changed.pointer_mut(pointer).unwrap() = bad;
            assert!(read(&changed).is_err(), "{pointer}");
        }

        // A retired identity that existed in the framework stays explicitly blocked.
        let mut retired: Value = serde_json::from_str(&raw).unwrap();
        retired["symbols"][1]["status"] = json!("retired");
        let bytes = serde_json::to_vec(&retired).unwrap();
        let m = serde_json::from_slice(&bytes).unwrap();
        let mut v = v;
        v["manifest_sha256"] = json!(file_sha256(&bytes));
        let read = |v: &Value| Preview::read(v.to_string().as_bytes(), &bytes, &m);
        assert_eq!(read(&v).unwrap().declaration("health.set"), "Held");
        v["min_reader"] = json!(1);
        assert!(read(&v).is_err());
        v["min_reader"] = json!(2);
        v["entries"][1]["status"] = json!("available");
        assert!(read(&v).is_err());
        v["entries"] = json!([available]);
        assert_eq!(
            read(&v).unwrap().declaration("health.set"),
            "No framework declaration"
        );
    }
}
