//! Takes a frozen copy of a real running process: this test program, started a second time
//! as a game with one player in it.
#![cfg(windows)]
#![allow(unsafe_code)]

use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicPtr, Ordering};

use sledgehammer_emu::frozen::hunt::{hunt, Change, Limits};
use sledgehammer_emu::frozen::survey::{survey, Number};
use sledgehammer_emu::frozen::{Args, End, Runner, World};
use sledgehammer_emu::process::{Copying, FrozenProcess};

/// Set for the second start, which is the game.
const GAME: &str = "SLEDGEHAMMER_TOY_GAME";

#[repr(C)]
struct Player {
    name: [u8; 24],
    health: i32,
    gold: i32,
    frames: u64,
}

static PLAYER: AtomicPtr<Player> = AtomicPtr::new(std::ptr::null_mut());

#[inline(never)]
extern "C" fn hurt(player: &mut Player, amount: i32) {
    player.health = player.health.wrapping_sub(black_box(amount));
}

#[inline(never)]
extern "C" fn earn(amount: i32) {
    // SAFETY: The game has one thread, and set the player before anything calls this.
    let player = unsafe { &mut *PLAYER.load(Ordering::Relaxed) };
    player.gold = player.gold.wrapping_add(black_box(amount));
}

/// The game. It draws a frame each time it is asked to and says what the player has.
#[test]
fn toy_game() {
    if std::env::var_os(GAME).is_none() {
        return;
    }
    let player = Box::into_raw(Box::new(Player {
        name: *b"the one and only player\0",
        health: 8_731,
        gold: 74_377,
        frames: 0,
    }));
    PLAYER.store(player, Ordering::Relaxed);
    // SAFETY: The box above, used by this thread alone.
    let player = unsafe { &mut *player };
    println!(
        "\nready {} {} {}",
        hurt as *const () as u64, earn as *const () as u64, &raw const *player as u64
    );
    for _ in std::io::stdin().lines() {
        player.frames += 1;
        hurt(player, 0);
        earn(0);
        println!("frame {} {} {}", player.frames, player.health, player.gold);
    }
    assert_eq!(player.name[0], b't');
}

/// The running game, seen from outside.
struct Running {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    hurt: u64,
    earn: u64,
    player: u64,
}

impl Running {
    fn start() -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "toy_game", "--nocapture", "--test-threads=1"])
            .env(GAME, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let mut game = Self {
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            input,
            hurt: 0,
            earn: 0,
            player: 0,
        };
        let ready = game.wait_for("ready ");
        [game.hurt, game.earn, game.player] = ready[..].try_into().unwrap();
        game
    }

    fn wait_for(&mut self, what: &str) -> Vec<u64> {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                self.output.read_line(&mut line).unwrap(),
                0,
                "the game ended"
            );
            if let Some(numbers) = line.trim_end().strip_prefix(what) {
                return numbers.split(' ').map(|n| n.parse().unwrap()).collect();
            }
        }
    }

    /// Frames drawn, health and gold.
    fn play_on(&mut self) -> Vec<u64> {
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        self.wait_for("frame ")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Where the function at `at` is. A linker may give out the address of a jump to it.
fn body(world: &World<'_>, at: u64) -> u64 {
    let mut jump = [0; 5];
    assert!(world.read(at, &mut jump));
    match jump {
        [0xE9, distance @ ..] => {
            (at + 5).wrapping_add_signed(i64::from(i32::from_le_bytes(distance)))
        }
        _ => at,
    }
}

fn check(how: Copying) {
    let mut game = Running::start();
    assert_eq!(game.play_on(), [1, 8_731, 74_377]);
    let copy = FrozenProcess::take(game.child.id(), Some(how)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(copy.copying(), how);
    // The game is free again, and what it does now is not in the copy.
    assert_eq!(game.play_on(), [2, 8_731, 74_377]);

    let mut world = World::new(&copy).unwrap();
    let frames = game.player + std::mem::offset_of!(Player, frames) as u64;
    let health = game.player + std::mem::offset_of!(Player, health) as u64;
    let gold = game.player + std::mem::offset_of!(Player, gold) as u64;
    assert_eq!(world.u64(frames), Some(1), "the copy stands still");
    assert_eq!(world.u32(health), Some(8_731));

    let mut runner = Runner::new(&world);
    let args = Args {
        whole: [game.player, 31, 0, 0],
        ..Args::default()
    };
    let outcome = runner.call(game.hurt, &args, 10_000, |_, _| ());
    assert_eq!(outcome.end, End::Returned);
    assert_eq!(runner.space.u32(health), Some(8_700));

    let numbers = [("health", 8_731), ("gold", 74_377)].map(|(name, value)| Number {
        name: name.into(),
        value,
    });
    let found = survey(&world, &numbers);
    assert!(found.cells.iter().any(|c| c.at == health));
    // This program has thousands of functions that are not the game's.
    let own = [game.hurt, game.earn].map(|at| body(&world, at));
    world.functions.retain(|f| own.contains(&f.start));
    let hunt = hunt(&world, &found, &Limits::default(), &|_| ());
    let has = |function, change, cell| {
        hunt.leads
            .iter()
            .any(|l| (l.function, l.change, l.cell.at) == (function, change, cell))
    };
    assert!(has(own[0], Change::Subtracts, health), "{:?}", hunt.leads);
    assert!(has(own[1], Change::Adds, gold), "{:?}", hunt.leads);

    // None of it reached the game.
    assert_eq!(game.play_on(), [3, 8_731, 74_377]);
}

#[test]
fn a_copy_that_windows_makes_leaves_the_game_running() {
    check(Copying::Clone);
}

#[test]
fn a_copy_taken_while_the_game_stands_still_lets_it_go_on() {
    check(Copying::Pause);
}
