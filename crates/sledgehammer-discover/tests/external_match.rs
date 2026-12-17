//! Negative controls for private key comparisons.
use sledgehammer_discover::dehash::{
    external::{match_keys, Key, Origin, Outcome, Row},
    Algorithm,
};

fn fixture(algorithm: Algorithm) -> (Vec<Row>, Vec<Key>) {
    (0..9)
        .map(|i| {
            let name = format!("synthetic_{i}");
            let id = algorithm.hash(&name);
            (
                Row {
                    domain: "one".into(),
                    width: if algorithm.is_32() { 32 } else { 64 },
                    id,
                    handler: i,
                },
                Key {
                    domain: "one".into(),
                    name,
                    source: format!("record_{i}"),
                    origin: Origin::Observed,
                    exact: None,
                },
            )
        })
        .unzip()
}

#[test]
fn measured_support_is_independent_of_order_and_duplicate_inputs() {
    for algorithm in [Algorithm::Joaat, Algorithm::Fnv1a64, Algorithm::Xxh3_64] {
        let (mut rows, mut keys) = fixture(algorithm);
        let report = match_keys(&rows, &keys).unwrap();
        let trial = report
            .trials
            .iter()
            .find(|t| t.algorithm == algorithm)
            .unwrap();
        assert!(trial.supported);
        assert_eq!(
            (trial.ids, trial.outputs, trial.training, trial.held_out),
            (9, 9, 6, 3)
        );
        let expected_trials = Algorithm::ALL
            .iter()
            .filter(|a| a.is_32() == algorithm.is_32())
            .count();
        assert_eq!(report.trials.len(), expected_trials);
        assert!(report
            .trials
            .iter()
            .all(|t| t.controls.len() == 16 && t.width == rows[0].width));
        assert!(report
            .matches
            .iter()
            .all(|h| h.outcome == Outcome::Candidate));
        rows.reverse();
        keys.reverse();
        keys.push(keys[0].clone());
        rows.push(rows[0].clone());
        let repeated = match_keys(&rows, &keys).unwrap();
        assert_eq!(report.evidence, repeated.evidence);
        assert_eq!(report.trials, repeated.trials);
    }
}

#[test]
fn copies_from_training_cannot_confirm_their_own_held_out_matches() {
    let (mut rows, mut keys) = fixture(Algorithm::Joaat);
    rows.sort_by_key(|r| r.id);
    for pair in rows.as_chunks::<3>().0 {
        // The final ID in each triplet has no source independent of training.
        keys[pair[2].handler as usize].source = keys[pair[0].handler as usize].source.clone();
    }
    let report = match_keys(&rows, &keys).unwrap();
    assert!(report.matches.iter().all(|h| h.outcome == Outcome::Unknown));
    assert_eq!(report.trials[0].held_out, 0);
    // A held-out ID must not suppress training evidence appearing later.
    let shared = keys[rows[0].handler as usize].source.clone();
    keys[rows[0].handler as usize].source = "different".into();
    keys[rows[4].handler as usize].source = shared;
    let report = match_keys(&rows, &keys).unwrap();
    assert_eq!(report.trials[0].training, 6);
    assert_eq!(report.trials[0].held_out, 0);
}

#[test]
fn guesses_are_visible_but_never_supply_evidence() {
    let (rows, mut keys) = fixture(Algorithm::Joaat);
    for (index, k) in keys.iter_mut().enumerate() {
        k.origin = if index % 2 == 0 {
            Origin::Model
        } else {
            Origin::Generated
        };
    }
    keys[0].exact = Some(rows[0].id);
    let report = match_keys(&rows, &keys).unwrap();
    assert!(report.matches.iter().all(|h| h.outcome == Outcome::Unknown));
    assert!(report.trials.iter().all(|t| t.outputs == 0));
    assert!(report.evidence.iter().any(|e| !e.literals.is_empty()));
    assert!(report.evidence.iter().any(|e| !e.hashes.is_empty()));
}

#[test]
fn collision_preserves_sources_and_yields_to_an_exact_record_only() {
    let (mut rows, mut keys) = fixture(Algorithm::Joaat);
    rows[0].id = 0x73c4_25d0;
    for name in ["lab_action_172504", "lab_action_176040"] {
        keys.push(Key {
            name: name.into(),
            source: name.into(),
            ..keys[0].clone()
        });
    }
    let report = match_keys(&rows, &keys).unwrap();
    let first = &report.matches[0];
    assert_eq!(first.outcome, Outcome::Ambiguous);
    assert_eq!(first.name, None);
    assert_eq!(
        report.evidence[first.evidence].hashes[&Algorithm::Joaat].len(),
        2
    );
    keys[0].exact = Some(rows[0].id);
    assert_eq!(
        match_keys(&rows, &keys).unwrap().matches[0].outcome,
        Outcome::Exact
    );
    rows.push(Row {
        handler: 123,
        ..rows[0].clone()
    });
    assert_eq!(
        match_keys(&rows, &keys).unwrap().matches[0].outcome,
        Outcome::Ambiguous
    );
}

#[test]
fn width_and_input_limits_are_enforced() {
    let (mut rows, keys) = fixture(Algorithm::Joaat);
    rows[0].width = 64;
    assert!(match_keys(&rows, &keys).is_err());
    rows[0].width = 32;
    rows[0].id = u64::MAX;
    assert!(match_keys(&rows, &keys).is_err());
    assert!(match_keys(&vec![rows[1].clone(); 50_001], &keys).is_err());
}
