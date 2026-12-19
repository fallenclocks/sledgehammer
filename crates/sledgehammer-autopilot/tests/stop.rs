//! Stop rules and the owner's `pause` and `stop` flags.

use sledgehammer_autopilot::journal::{
    Entry, Status, Summary, CRASH_STEP, HAZARD_STEP, RUN_STAGE, TOOL_CALL_STEP,
};
use sledgehammer_autopilot::rundir::{Flag, Flags, RunDir};
use sledgehammer_autopilot::stop::{check, Halt, StopInputs, MAX_CRASHES, MAX_MISSES};

fn line(seq: u64, stage: &str, step: &str, status: Status) -> Entry {
    Entry {
        seq,
        stage: stage.into(),
        step: step.into(),
        goal: None,
        tool: Some("verify_candidates".into()),
        inputs: None,
        outputs: None,
        status,
        cost_usd: None,
        note: None,
        ms: None,
    }
}

struct Book {
    s: Summary,
    seq: u64,
}

impl Book {
    fn new() -> Self {
        Self {
            s: Summary::default(),
            seq: 0,
        }
    }
    fn push(&mut self, stage: &str, step: &str, status: Status) -> &mut Self {
        self.seq += 1;
        self.s.push(&line(self.seq, stage, step, status));
        self
    }
    fn spend(&mut self, usd: f64) -> &mut Self {
        self.seq += 1;
        let mut e = line(self.seq, "S4", "lead_turn", Status::Done);
        e.cost_usd = Some(usd);
        self.s.push(&e);
        self
    }
}

fn halt(book: &Book, cap: f64, flags: Flags, recon: Option<&str>) -> Option<Halt> {
    check(&StopInputs {
        cap_usd: cap,
        summary: &book.s,
        flags,
        recon_hazard: recon,
    })
}

const NO_FLAGS: Flags = Flags {
    pause: false,
    stop: false,
};

#[test]
fn a_quiet_run_goes_on() {
    let mut b = Book::new();
    b.push("S4", TOOL_CALL_STEP, Status::Done);
    assert_eq!(halt(&b, 0.0, NO_FLAGS, None), None);
}

#[test]
fn the_cap_stops_only_when_set() {
    let mut b = Book::new();
    b.spend(3.0).spend(2.0);
    // No cap: spend is reported, never a reason to stop.
    assert_eq!(halt(&b, 0.0, NO_FLAGS, None), None);
    assert_eq!(halt(&b, 10.0, NO_FLAGS, None), None);
    match halt(&b, 5.0, NO_FLAGS, None) {
        Some(Halt::CapReached { spent_usd, cap_usd }) => {
            assert!((spent_usd - 5.0).abs() < 1e-9);
            assert!((cap_usd - 5.0).abs() < 1e-9);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn hazards_stop_the_run() {
    let b = Book::new();
    let h = halt(&b, 0.0, NO_FLAGS, Some("engine pack refuses all")).unwrap();
    assert!(matches!(h, Halt::Hazard { .. }));
    assert!(h.reason().contains("engine pack refuses all"));

    let mut b = Book::new();
    b.push("S6", HAZARD_STEP, Status::Done);
    assert!(matches!(
        halt(&b, 0.0, NO_FLAGS, None),
        Some(Halt::Hazard { .. })
    ));
}

#[test]
fn two_crashes_stop_the_run() {
    let mut b = Book::new();
    b.push("S6", CRASH_STEP, Status::Done);
    assert_eq!(halt(&b, 0.0, NO_FLAGS, None), None);
    b.push("S6", CRASH_STEP, Status::Done);
    assert_eq!(
        halt(&b, 0.0, NO_FLAGS, None),
        Some(Halt::Crashes { count: MAX_CRASHES })
    );
}

#[test]
fn five_misses_in_a_row_stop_the_run() {
    let mut b = Book::new();
    for _ in 0..MAX_MISSES - 1 {
        b.push("S4", TOOL_CALL_STEP, Status::Failed);
    }
    // Refusals and the harness's own lines do not break or extend the streak.
    b.push("S4", TOOL_CALL_STEP, Status::Refused);
    b.push(RUN_STAGE, "resume", Status::Done);
    assert_eq!(halt(&b, 0.0, NO_FLAGS, None), None);
    b.push("S4", TOOL_CALL_STEP, Status::Failed);
    assert_eq!(
        halt(&b, 0.0, NO_FLAGS, None),
        Some(Halt::Misses { count: MAX_MISSES })
    );
    // One success resets the streak.
    b.push("S4", TOOL_CALL_STEP, Status::Done);
    assert_eq!(halt(&b, 0.0, NO_FLAGS, None), None);
}

#[test]
fn flags_pause_and_stop_and_stop_wins() {
    let b = Book::new();
    let pause = Flags {
        pause: true,
        stop: false,
    };
    let both = Flags {
        pause: true,
        stop: true,
    };
    let h = halt(&b, 0.0, pause, None).unwrap();
    assert!(h.is_pause());
    assert_eq!(halt(&b, 0.0, both, None), Some(Halt::StopFlag));
    // A stop rule beats a pause: the run must not be resumable.
    let mut b = Book::new();
    b.push("S6", CRASH_STEP, Status::Done)
        .push("S6", CRASH_STEP, Status::Done);
    assert!(!halt(&b, 0.0, pause, None).unwrap().is_pause());
}

#[test]
fn flag_files_set_and_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = RunDir::create(tmp.path(), Some("r1")).unwrap();
    assert_eq!(dir.flags(), NO_FLAGS);
    dir.set_flag(Flag::Pause, "test").unwrap();
    assert!(dir.flags().pause);
    dir.set_flag(Flag::Stop, "test").unwrap();
    assert!(dir.flags().stop);
    dir.clear_flag(Flag::Pause).unwrap();
    dir.clear_flag(Flag::Pause).unwrap();
    assert_eq!(
        dir.flags(),
        Flags {
            pause: false,
            stop: true
        }
    );
}
