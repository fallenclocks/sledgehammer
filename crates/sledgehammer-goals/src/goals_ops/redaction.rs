//! Public projections shared by redacted CLI and MCP reads. Never forward private prose.
use super::{file_sha256, Goal};
use crate::attest::AttestationForm;
use crate::goals::GoalAssessment;
use serde_json::{json, Value};

pub(super) fn assessment(goal: &Goal, a: &GoalAssessment) -> Value {
    let mut blockers = Vec::new();
    for line in &a.missing_evidence {
        let category = match line.as_str() {
            "No candidate locator attached yet." => "missing_candidate",
            "Attach at least one patch-resilient locator signature." => "missing_signature",
            "Run deterministic verification on the current executable build." => {
                "verification_required"
            }
            "Attach non-stale supporting evidence on the current build." => "missing_support",
            "Resolve contradictory evidence on the active candidate before approving." => {
                "contradiction"
            }
            "Live runtime confirmation recommended for this gameplay goal." => {
                "live_confirmation_recommended"
            }
            s if s.starts_with("Locator verification error:") => "verification_failed",
            _ => "review_required",
        };
        if !blockers.contains(&category) {
            blockers.push(category);
        }
    }
    let next = match goal.status.as_str() {
        "held" => "Wait for the owner to review this hold.",
        "approved" => "Choose another open goal.",
        _ if !a.blocked_by.is_empty() => "Review the blocked prerequisites first.",
        "pending" => {
            "Inspect suggested anchors and compare alternatives before proposing a candidate."
        }
        _ if a.locator_verified_on_build => {
            "Review independent semantic evidence with the judge. Only the owner can approve."
        }
        _ => "Verify the candidate on this build before requesting review.",
    };
    json!({
        "missing_evidence": blockers, "next_check": next,
        "verification_scope": "Locator verification checks structure only. It does not establish semantic meaning.",
        "has_live_evidence": a.has_live_evidence, "has_contradictions": a.has_contradictions,
        "has_stale_evidence": a.has_stale_evidence, "locator_verified_on_build": a.locator_verified_on_build,
        "ready_to_approve": a.ready_to_approve, "blocked_by": a.blocked_by, "unblocks": a.unblocks,
    })
}

fn identity(g: &Goal) -> Value {
    json!({"id":g.id, "kind":g.kind.as_str(), "source":g.source.kind_name(),
        "playbook":g.playbook.as_str(), "status":g.status.as_str(), "depends_on":g.depends_on})
}

pub(super) fn list_item(g: &Goal, a: &GoalAssessment) -> Value {
    let mut item = identity(g);
    if let (Some(row), Value::Object(fields)) = (item.as_object_mut(), assessment(g, a)) {
        row.extend(fields);
    }
    item["ready"] = json!(a.blocked_by.is_empty());
    item["candidate_rva"] = json!(g
        .candidate
        .as_ref()
        .and_then(|c| c.rva)
        .map(|v| format!("0x{v:X}")));
    item["signatures"] = json!(g.candidate.as_ref().map_or(0, |c| c.signatures.len()));
    item["evidence_count"] = json!(g.evidence.len());
    item
}

pub(super) fn brief_goal(g: &Goal) -> Value {
    let mut item = identity(g);
    item["candidate"] = json!(g.candidate.as_ref().map(|c| json!({
        "kind": c.kind, "rva": c.rva, "fn_rva": c.fn_rva,
        "icf_shared": c.icf_shared, "signature_count": c.signatures.len(),
    })));
    item["evidence"] = Value::Array(
        g.evidence
            .iter()
            .map(|e| {
                // IDs can contain arbitrary private labels. Keep stable opaque citations.
                let id = format!("ev-{}", &file_sha256(e.id.as_bytes())[..16]);
                let attested_by = e
                    .attested_by
                    .as_ref()
                    .filter(|a| matches!(a.form(), AttestationForm::Agent | AttestationForm::Tool));
                json!({"id":id, "kind":e.kind, "stance":e.stance, "target_value":e.target_value,
            "stale":e.stale, "attested_by":attested_by})
            })
            .collect(),
    );
    item
}

// Import labels are image-controlled. Search only the same canonical labels we display.
pub(super) fn api_labels(apis: &[String], redact: bool) -> Vec<&str> {
    const PUBLIC: &[&str] = &[
        "kernel32.dll!WriteFile",
        "kernel32.dll!ReadFile",
        "kernel32.dll!CreateFileA",
        "kernel32.dll!CreateFileW",
        "kernel32.dll!ReadFileEx",
        "kernel32.dll!WriteFileEx",
        "kernel32.dll!CreateFileMappingA",
        "kernel32.dll!CreateFileMappingW",
        "kernel32.dll!MapViewOfFile",
        "kernel32.dll!SetFilePointerEx",
        "kernelbase.dll!WriteFile",
        "kernelbase.dll!ReadFile",
        "kernelbase.dll!CreateFileA",
        "kernelbase.dll!CreateFileW",
        "user32.dll!GetAsyncKeyState",
        "user32.dll!GetRawInputData",
        "d3d11.dll!D3D11CreateDevice",
        "d3d12.dll!D3D12CreateDevice",
    ];
    apis.iter()
        .filter_map(|label| {
            if redact {
                PUBLIC
                    .iter()
                    .copied()
                    .find(|trusted| label.eq_ignore_ascii_case(trusted))
            } else {
                Some(label.as_str())
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        attest::Attestation,
        goals::{
            EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate, GoalCatalog, GoalStatus,
        },
    };
    use sledgehammer_scan::{sig::Signature, BytePattern, TargetKind};

    #[test]
    fn public_api_search_uses_exact_import_labels() {
        let imports = [
            "KERNEL32.dll!WriteFile",
            "private.dll!ReadFile",
            "kernel32.dll!ReadFilePrivate",
            "kernel32.dll!Unknown",
        ]
        .map(String::from);
        let labels = api_labels(&imports, true);
        assert_eq!(labels, ["kernel32.dll!WriteFile"]);
        assert!(labels
            .iter()
            .any(|a| a.to_ascii_lowercase().contains("writefile")));
        assert!(!labels
            .iter()
            .any(|a| a.to_ascii_lowercase().contains("private")));
        assert_eq!(api_labels(&imports, false), imports);
    }

    #[test]
    fn private_prose_and_patterns_stay_local() {
        let build = "a".repeat(64);
        let mut catalog = GoalCatalog::new_empty(&build, None).unwrap();
        let mut g = catalog
            .add_custom_goal(
                Some("custom.focus.0123456789abcdef01234567"),
                "private-title",
                "private-question",
                Some("private-domain"),
                Some(TargetKind::Function),
            )
            .unwrap()
            .clone();
        g.status = GoalStatus::Held;
        g.hold_reason = Some("private-owner-note".into());
        g.candidate = Some(GoalCandidate {
            kind: TargetKind::Function,
            rva: Some(4096),
            fn_rva: None,
            signatures: vec![Signature::Pattern {
                pattern: BytePattern::parse("AB CD 12 34").unwrap(),
                offset: 0,
                rip: None,
            }],
            contract: None,
            field_spec: None,
            hook_mechanism: None,
            icf_shared: false,
            verified_build: None,
            verification_errors: vec!["private-file.exe 0xDEADBEEF".into()],
            counterevidence: Some("private-rival".into()),
        });
        g.evidence.push(EvidenceItem {
            id: "private-id".into(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "private-summary".into(),
            source_ref: "class:private-class".into(),
            build,
            project_revision: None,
            target_value: Some(4096),
            stale: false,
            attested_by: Some(Attestation::person("private-owner").unwrap()),
        });
        let a = catalog.assess(&g);
        let row = list_item(&g, &a);
        let brief = brief_goal(&g);
        assert_eq!(brief["candidate"]["rva"], 4096);
        assert_eq!(brief["evidence"][0]["stance"], "supporting");
        assert_eq!(row["missing_evidence"][0], "verification_failed");
        let local = json!(g).to_string();
        let public = json!([row, brief, assessment(&g, &a)]).to_string();
        for sentinel in ["private-", "AB CD 12 34", "0xDEADBEEF"] {
            assert!(local.contains(sentinel), "{local}");
            assert!(!public.contains(sentinel), "{public}");
        }
    }
}
