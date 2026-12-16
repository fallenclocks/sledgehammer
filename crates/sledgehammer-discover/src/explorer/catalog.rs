//! Stream the cached facts, retaining each capture's provenance. Relations
//! point to their endpoints so a high fan-in function stays one small row.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use super::{function_key, Activity, Sink};
use crate::catalog::{vtable_slots, Catalog, EntryName, RegistryShape};
use crate::live::Harvest;
use crate::module_index::ModuleIndex;
use crate::naming::{is_placeholder_name, rule_names};

fn spelling(name: &EntryName) -> String {
    match name {
        EntryName::Text(text) => text.clone(),
        EntryName::Hash(hash) => format!("hash_{hash:016X}"),
    }
}

// A 64-bit registry hash cannot safely travel through a JavaScript number.
fn registry_key(name: &EntryName) -> Value {
    match name {
        EntryName::Hash(hash) => json!({"kind": "hash", "value": format!("0x{hash:016X}")}),
        EntryName::Text(_) => json!(name),
    }
}

pub(super) fn harvest_names(h: &Harvest) -> Result<BTreeMap<u32, Vec<String>>, String> {
    let mut names = BTreeMap::<u32, BTreeSet<String>>::new();
    for entry in h.catalog.registries.iter().flat_map(|r| &r.entries) {
        names
            .entry(entry.target.0)
            .or_default()
            .insert(spelling(&entry.name));
    }
    for (rva, record) in rule_names(&h.catalog, &h.exe_sha256)?.names {
        let labels = names.entry(rva).or_default();
        labels.insert(record.name);
        if let Some(alias) = record.alias {
            labels.insert(alias.name);
        }
    }
    Ok(names
        .into_iter()
        .map(|(rva, labels)| (rva, labels.into_iter().collect()))
        .collect())
}

pub(super) fn module(
    sink: &mut Sink<'_>,
    index: &ModuleIndex,
    activity: &Activity,
    library_labels: &BTreeMap<u32, String>,
    anchored_rvas: Option<&BTreeSet<u32>>,
) -> Result<(), String> {
    let names = index.names_by_function();
    for (&rva, function) in &index.functions {
        let disk = names.get(&rva).map_or(&[][..], Vec::as_slice);
        let harvest = activity.names(rva.0);
        let lib_label = library_labels.get(&rva.0).map(String::as_str);
        let mut labels = disk
            .iter()
            .copied()
            .chain(harvest.iter().map(String::as_str));
        let label = labels
            .clone()
            .find(|s| !is_placeholder_name(s))
            .or(lib_label)
            .or_else(|| labels.next());
        let mut status = format!("candidate {}", activity.status(rva.0));
        if function.uncertain() {
            status.push_str(" uncertain");
        }
        if lib_label.is_some() {
            status.push_str(" middleware archive_matched");
        } else if let Some(anchored) = anchored_rvas {
            if anchored.contains(&rva.0) {
                status.push_str(" anchored");
            } else {
                status.push_str(" unanchored");
            }
        }
        match label {
            None => status.push_str(" unnamed"),
            Some(name) if is_placeholder_name(name) => status.push_str(" placeholder"),
            _ => {}
        }
        let mut detail = json!({"rva": rva, "origins": function.origins});
        if !disk.is_empty() {
            detail["disk_labels"] = json!(disk);
        }
        if !harvest.is_empty() {
            detail["harvest_labels"] = json!(harvest);
        }
        if let Some(lib) = lib_label {
            detail["library_label"] = json!(lib);
            detail["library_evidence"] = json!("archive_matched");
        }
        if let Some(anchored) = anchored_rvas {
            detail["anchored"] = json!(lib_label.is_none() && anchored.contains(&rva.0));
        }
        sink.row(
            "function",
            &index.sha256,
            &function_key(rva.0),
            label.unwrap_or("Unnamed"),
            "disk",
            &status,
            activity.flags(rva.0),
            detail,
            vec![],
        )?;
    }
    Facts {
        sink,
        digest: &index.sha256,
        source: "disk",
        catalog_key: "catalog:disk".into(),
    }
    .emit(&index.harvest, vec![])
}

pub(super) fn harvest(
    sink: &mut Sink<'_>,
    digest: &str,
    source_id: &str,
    h: &Harvest,
) -> Result<(), String> {
    let source_key = format!("harvest:{source_id}");
    let mut facts = Facts {
        sink,
        digest,
        source: "harvest",
        catalog_key: format!("catalog:{source_id}"),
    };
    facts.emit(h, vec![source_key.clone()])?;
    // A merged input can contain conflicting rows, different base orders
    // and repeated observations that its normalized catalog no longer has.
    for (i, original) in h.source_catalogs.iter().enumerate() {
        facts.catalog_key = format!("catalog:{source_id}:{i}");
        facts.catalog(
            &original.catalog,
            json!(original.taken),
            vec![source_key.clone()],
        )?;
    }
    Ok(())
}

struct Facts<'a, 'b> {
    sink: &'a mut Sink<'b>,
    digest: &'a str,
    source: &'static str,
    catalog_key: String,
}

impl Facts<'_, '_> {
    fn key(&self, local: &str) -> String {
        if self.source == "disk" {
            local.into()
        } else {
            format!("{local}@{}", self.catalog_key)
        }
    }

    fn row(
        &mut self,
        kind: &str,
        local: &str,
        label: &str,
        status: &str,
        detail: Value,
        mut links: Vec<String>,
    ) -> Result<(), String> {
        links.push(self.catalog_key.clone());
        self.sink.row(
            kind,
            self.digest,
            &self.key(local),
            label,
            self.source,
            status,
            "",
            detail,
            links,
        )
    }

    fn emit(&mut self, h: &Harvest, links: Vec<String>) -> Result<(), String> {
        self.catalog(&h.catalog, json!(h.taken), links)?;
        self.sink
            .edges(self.digest, self.source, &self.catalog_key, &h.graph)
    }

    fn catalog(&mut self, c: &Catalog, taken: Value, links: Vec<String>) -> Result<(), String> {
        self.sink.row(
            "catalog", self.digest, &self.catalog_key, "Image catalog", self.source, "static", "",
            json!({
                "taken": taken, "format": c.format, "image": c.image,
                "registration_sites": c.registration_sites.as_ref().map_or(
                    json!("Unavailable in this catalog"), |sites| json!(sites.len())),
                "limits": "Static edges do not prove execution. A global reference may read or take an address. Older catalogs may lack write tracking. Disk analysis reads up to 512 slots per table. Rule labels and registry spellings may conflict and do not establish behavior."
            }), links,
        )?;
        for (i, class) in c.classes.iter().enumerate() {
            let class_key = format!("class:{i}");
            let tables = (0..class.vtables.len())
                .map(|j| self.key(&format!("vtable:{i}:{j}")))
                .collect();
            self.row("class", &class_key, &class.name, "rtti",
                json!({"decorated": class.decorated, "type_descriptor": class.type_descriptor, "bases": class.bases}),
                tables,
            )?;
        }
        for (i, class) in c.classes.iter().enumerate() {
            let class_key = format!("class:{i}");
            let slots = vtable_slots(class);
            for (j, table) in class.vtables.iter().enumerate() {
                let conflicts: Vec<_> = slots[&table.offset]
                    .iter()
                    .enumerate()
                    .filter_map(|(slot, target)| target.is_none().then_some(slot))
                    .collect();
                let mut links = vec![self.key(&class_key)];
                links.extend(table.slots.iter().map(|r| function_key(r.0)));
                self.row(
                    "vtable",
                    &format!("vtable:{i}:{j}"),
                    &format!("{} +{} · {}", class.name, table.offset, table.rva),
                    if conflicts.is_empty() {
                        "rtti"
                    } else {
                        "rtti conflict"
                    },
                    json!({"table": table, "conflicting_slot_indices": conflicts}),
                    links,
                )?;
            }
        }
        for (i, string) in c.strings.iter().enumerate() {
            let owners: BTreeSet<_> = string.uses.iter().filter_map(|u| u.function).collect();
            self.row(
                "string",
                &format!("string:{i}"),
                &string.text,
                "static",
                json!({"rva": string.rva, "wide": string.wide, "uses": string.uses}),
                owners.into_iter().map(|r| function_key(r.0)).collect(),
            )?;
        }
        for (i, imp) in c.imports.iter().enumerate() {
            let owners: BTreeSet<_> = imp.uses.iter().filter_map(|u| u.function).collect();
            let category = crate::api_anchors::classify_import(&imp.dll, &imp.symbol);
            let status = if category.is_boundary() {
                format!("static boundary {}", category.as_str())
            } else {
                "static".to_owned()
            };
            self.row(
                "import",
                &format!("import:{i}"),
                &format!("{}!{}", imp.dll, imp.symbol),
                &status,
                json!({
                    "iat_rva": imp.iat_rva,
                    "dll": imp.dll,
                    "symbol": imp.symbol,
                    "category": category,
                    "uses": imp.uses
                }),
                owners.into_iter().map(|r| function_key(r.0)).collect(),
            )?;
        }
        self.registries(c)
    }

    fn registries(&mut self, c: &Catalog) -> Result<(), String> {
        for (i, registry) in c.registries.iter().enumerate() {
            let key = format!("registry:{i}");
            let (label, links) = match registry.shape {
                RegistryShape::CallSites { function } => (
                    format!("Registrar {function}"),
                    vec![function_key(function.0)],
                ),
                RegistryShape::PointerTable { start, .. } => {
                    (format!("Pointer table {start}"), vec![])
                }
            };
            let conflicts = registry.conflicts();
            self.row("registry", &key, &label,
                if conflicts.is_empty() { "static" } else { "static conflict" },
                json!({"shape": registry.shape, "entries": registry.entries.len(), "conflicting_keys": conflicts.len()}), links)?;
        }
        for (i, registry) in c.registries.iter().enumerate() {
            let key = format!("registry:{i}");
            let conflicts = registry.conflicts();
            for (j, entry) in registry.entries.iter().enumerate() {
                self.row(
                    "registration",
                    &format!("registration:{i}:{j}"),
                    &spelling(&entry.name),
                    if conflicts.contains(&entry.name) {
                        "conflict"
                    } else {
                        "static"
                    },
                    json!({"key": registry_key(&entry.name), "target": entry.target, "index": j}),
                    vec![self.key(&key), function_key(entry.target.0)],
                )?;
            }
        }
        for (i, site) in c.registration_sites.iter().flatten().enumerate() {
            let mut detail = json!(site);
            if let Some(name) = &site.key {
                detail["key"] = registry_key(name);
            }
            let links = [site.caller, Some(site.registrar), site.target]
                .into_iter()
                .flatten()
                .map(|r| function_key(r.0))
                .collect();
            self.row(
                "site",
                &format!("site:{i}"),
                &format!("Registration site {}", site.site),
                if site.uncertainty.is_some() {
                    "uncertain"
                } else {
                    "static"
                },
                detail,
                links,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::RegistryEntry;
    use sledgehammer_scan::testing::call_graph_game;

    #[test]
    fn aliases_include_competing_targets_and_exact_64_bit_keys() {
        let index = ModuleIndex::decode(&call_graph_game().file).unwrap();
        let first = index.search("NATIVE_0")[0].rva;
        let other = index.search("NATIVE_1")[0].rva;
        assert!(index.names_by_function()[&first].contains(&"NATIVE_0"));
        let mut h = index.harvest;
        let name = EntryName::Hash(u64::MAX);
        assert_eq!(registry_key(&name)["value"], "0xFFFFFFFFFFFFFFFF");
        for target in [first, other] {
            h.catalog.registries[0].entries.push(RegistryEntry {
                name: name.clone(),
                target,
            });
        }
        let labels = harvest_names(&h).unwrap();
        for rva in [first, other] {
            assert!(labels[&rva.0].iter().any(|s| s == "hash_FFFFFFFFFFFFFFFF"));
        }
    }
}
