//! Group explicit feature observations without assigning roles from call proximity.

use serde::Serialize;
use sledgehammer_scan::is_valid_sha256;
use std::collections::{BTreeMap, BTreeSet};

/// Exact identity from a checked source. A selector alone does not identify a feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Scope<'a> {
    /// Selected executable SHA-256.
    pub build: &'a str,
    /// Registry namespace, including key width.
    pub domain: &'a str,
    /// Content key.
    pub feature: &'a str,
    /// Canonical selector spelling, preserving all bits.
    pub selector: &'a str,
    /// Payload schema identifier.
    pub payload: &'a str,
}

/// Role explicitly described by one observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Originating action.
    Request,
    /// Checks whether an action can proceed.
    Validation,
    /// Change of underlying state.
    StateUpdate,
    /// Published event.
    Message,
    /// Observer of an event.
    Subscriber,
    /// Display refresh.
    UiRefresh,
}

/// Competing explanation supplied by the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Alternative {
    /// Tentative change.
    Preview,
    /// Action cancelled.
    Cancellation,
    /// Loading saved state.
    Restoration,
    /// Similar activity on a different object.
    OtherEntity,
    /// A later copy into display data.
    DelayedDisplay,
}

/// An instruction and its container, with no inferred callable entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Site<'a> {
    /// Owning module SHA-256.
    pub module: &'a str,
    /// Enclosing function RVA.
    pub enclosing: u32,
    /// Observed instruction RVA.
    pub instruction: u32,
}

/// One feature fact from a previously checked source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Observation<'a> {
    /// Exact feature and dispatch context.
    pub scope: Scope<'a>,
    /// Source occurrence identity.
    pub source: &'a str,
    /// Immutable record ID in this source.
    pub record: &'a str,
    /// Explicit role.
    pub role: Role,
    /// Competing explanations never supply primary evidence.
    pub alternative: Option<Alternative>,
    /// None for facts without a native site.
    pub site: Option<Site<'a>>,
}

/// Distinct evidence per role. Missing roles remain absent.
#[derive(Debug, Serialize)]
pub struct Report<'a> {
    /// Requested scope, including for an empty result.
    pub scope: Scope<'a>,
    /// Primary observations only.
    pub roles: BTreeMap<Role, BTreeSet<Observation<'a>>>,
    /// Competing explanations with their original roles and provenance.
    pub alternatives: BTreeSet<Observation<'a>>,
}

/// Group exact matches. The caller verifies source identities and module
/// membership before supplying rows. The query never infers causality.
///
/// # Errors
/// Rejects missing scope or provenance, malformed digests and conflicting
/// uses of one record identity within the requested scope.
pub fn query<'a>(scope: Scope<'a>, rows: &[Observation<'a>]) -> Result<Report<'a>, String> {
    if !is_valid_sha256(scope.build)
        || [scope.domain, scope.feature, scope.selector, scope.payload]
            .iter()
            .any(|v| v.trim().is_empty())
    {
        return Err("invalid feature scope".into());
    }
    let mut report = Report {
        scope,
        roles: BTreeMap::new(),
        alternatives: BTreeSet::new(),
    };
    let mut seen = BTreeMap::new();
    for &row in rows.iter().filter(|r| r.scope == scope) {
        if row.source.trim().is_empty()
            || row.record.trim().is_empty()
            || row.site.is_some_and(|s| !is_valid_sha256(s.module))
        {
            return Err("invalid feature provenance".into());
        }
        if seen
            .insert((row.source, row.record), row)
            .is_some_and(|old| old != row)
        {
            return Err("conflicting feature record".into());
        }
        if row.alternative.is_some() {
            report.alternatives.insert(row);
        } else {
            report.roles.entry(row.role).or_default().insert(row);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const MODULE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SCOPE: Scope<'static> = Scope {
        build: BUILD,
        domain: "quest.vm.u16",
        feature: "quest.advance",
        selector: "0x002A",
        payload: "quest_id.u32",
    };

    fn row(role: Role, record: &str) -> Observation<'_> {
        Observation {
            scope: SCOPE,
            source: "capture-a",
            record,
            role,
            alternative: None,
            site: None,
        }
    }

    #[test]
    fn exact_scope_retains_inline_site_and_distinct_sources() {
        let site = Site {
            module: MODULE,
            enclosing: 0x1000,
            instruction: 0x1020,
        };
        let update = Observation {
            site: Some(site),
            ..row(Role::StateUpdate, "write")
        };
        let mut rows = vec![
            update,
            update,
            Observation {
                source: "capture-b",
                ..update
            },
            row(Role::Request, "request"),
            row(Role::Validation, "validation"),
            row(Role::Message, "message"),
            row(Role::Subscriber, "subscriber"),
            row(Role::UiRefresh, "refresh"),
        ];
        for scope in [
            Scope {
                build: MODULE,
                ..SCOPE
            },
            Scope {
                domain: "journal.vm.u16",
                ..SCOPE
            },
            Scope {
                feature: "quest.preview",
                ..SCOPE
            },
            Scope {
                selector: "0x002B",
                ..SCOPE
            },
            Scope {
                payload: "journal_id.u32",
                ..SCOPE
            },
        ] {
            rows.push(Observation { scope, ..update });
        }
        let report = query(SCOPE, &rows).unwrap();
        assert_eq!(report.roles.len(), 6);
        let updates = &report.roles[&Role::StateUpdate];
        assert_eq!(updates.len(), 2);
        assert!(updates
            .iter()
            .all(|r| r.site == Some(site) && r.scope == SCOPE));
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("callable"));
        rows.reverse();
        assert_eq!(
            json,
            serde_json::to_string(&query(SCOPE, &rows).unwrap()).unwrap()
        );
    }

    #[test]
    fn display_and_competing_changes_never_establish_an_update() {
        let mut rows = vec![row(Role::UiRefresh, "hud")];
        for (record, reason) in [
            ("preview", Alternative::Preview),
            ("cancel", Alternative::Cancellation),
            ("restore", Alternative::Restoration),
            ("other", Alternative::OtherEntity),
            ("copy", Alternative::DelayedDisplay),
        ] {
            rows.push(Observation {
                alternative: Some(reason),
                ..row(Role::StateUpdate, record)
            });
        }
        let report = query(SCOPE, &rows).unwrap();
        assert_eq!(report.alternatives.len(), 5);
        assert!(!report.roles.contains_key(&Role::StateUpdate));
        assert_eq!(report.roles[&Role::UiRefresh].len(), 1);
    }

    #[test]
    fn missing_or_conflicting_provenance_is_rejected() {
        let request = row(Role::Request, "one");
        assert!(query(
            Scope {
                build: "invalid",
                ..SCOPE
            },
            &[]
        )
        .is_err());
        assert!(query(
            SCOPE,
            &[Observation {
                source: "",
                ..request
            }]
        )
        .is_err());
        assert!(query(
            SCOPE,
            &[
                request,
                Observation {
                    role: Role::Validation,
                    ..request
                }
            ]
        )
        .is_err());
    }
}
