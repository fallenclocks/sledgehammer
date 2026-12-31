//! Records a game from outside while somebody plays (Windows only).
//!
//! Nothing is loaded into the game and nothing in it is changed or paused. Its memory is read
//! by [`Keeper`], pictures come from the screen, and the voice from the microphone. All of it
//! has the same clock, and all of it stays in the folder of the session on this PC.

#![allow(unsafe_code)] // Asking for one key, and for less of the processor.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sledgehammer_discover::naming::reader_sha256;
use sledgehammer_discover::play::keeper::{Look, Pace, LEARNS};
use sledgehammer_discover::play::learn::{address, jumped, Learned};
use sledgehammer_discover::play::log::Writer;
use sledgehammer_discover::play::{files, Keeper, Mark, MarkedBy, Session, PLAY_SCHEMA};
use sledgehammer_emu::frozen::Source;
use sledgehammer_emu::process::{free_memory, RunningData};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;

use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
use windows_sys::Win32::UI::WindowsAndMessaging::MB_OK;

use crate::frame::Frame;
use crate::sheets::Sheets;
use crate::shots::{Shooter, DEFAULT_QUALITY};
use crate::{AudioConfig, AudioRecorder};

/// How often the key, the voice and followed values are looked at.
const TICK: Duration = Duration::from_millis(50);
/// How long the key is held to end the recording.
const HOLD: Duration = Duration::from_millis(1500);
/// Time between two pictures that nobody asked for because something happened.
const APART: Duration = Duration::from_secs(4);
/// The same screen is kept again only after this time.
const SAME: Duration = Duration::from_secs(30);
/// Points of a picture that have to differ to make it another one. One digit has more.
const OTHER: usize = 6;
/// Most pictures of a session, and most bytes, which is several hours of play.
const ROOM: (u32, u64) = (9000, 2 << 30);
/// Time between two marks for the same value.
const AGAIN: Duration = Duration::from_secs(2);
/// Without a picture for so long, that is said.
const UNSEEN: Duration = Duration::from_secs(20);
/// Quietest voice.
const VOICE: f64 = 500.0;
/// Free memory that stays free.
const SPARE: u64 = 3 << 30;

/// What to record, and how.
#[derive(Debug, Clone)]
pub struct Options {
    /// The game.
    pub pid: u32,
    /// Where to write. It has to be new.
    pub folder: PathBuf,
    /// Record the microphone too.
    pub voice: bool,
    /// Keep read-only data on the recording drive between checkpoints.
    pub offload: bool,
    /// Time from one look over the memory to the next.
    pub every: Duration,
    /// Time from one glance to the next at the places where numbers changed lately. None to do
    /// without.
    pub quick: Option<Duration>,
    /// Time from one picture to the next. None for no pictures.
    pub pictures: Option<Duration>,
    /// Longest side of a saved screenshot. A larger size helps with small HUD text.
    pub picture_size: u32,
    /// Key that marks a moment, as Windows numbers them.
    pub key: u32,
    /// Ends by itself after this time.
    pub longest: Duration,
    /// Time from one copy of the memory to the next.
    pub save: Duration,
    /// Threads that read the memory.
    pub threads: usize,
    /// Values that an earlier session found. Each jump of one is marked.
    pub follow: Option<Learned>,
}

/// What came of it.
#[derive(Debug, Clone)]
pub struct Done {
    /// The session, as it is in the folder.
    pub session: Session,
    /// Moments that were marked.
    pub marks: u32,
    /// Pictures that were taken.
    pub pictures: u32,
    /// What did not work, such as the microphone.
    pub trouble: Vec<String>,
    /// Recording ended early because the game needed more memory.
    pub low_memory: bool,
    /// Capture attempts that could not see the foreground game window.
    pub unavailable: u32,
    /// Blank captures, such as loading screens or unsupported display modes.
    pub blank: u32,
    /// Pictures omitted because the preceding one still showed the same thing.
    pub duplicates: u32,
    /// Status replacements skipped while a reader or the disk was busy.
    pub missed_heartbeats: u32,
}

/// Capture visible game frames and marks without retaining a copy of game memory.
///
/// # Errors
/// Rejects an ambiguous launch, gate refusals, missing pictures and value following.
pub fn screens(options: &Options, name: &str, say: &dyn Fn(&str)) -> Result<Done, String> {
    use sledgehammer_emu::process::screen_identity;
    if options.offload {
        return Err("--offload requires memory recording".into());
    }
    if options.pictures.is_none() || options.follow.is_some() {
        return Err("--screens-only requires pictures and cannot follow memory values".into());
    }
    let identity = || screen_identity(name).map_err(|e| e.to_string());
    let launch = identity()?;
    if launch.0 != options.pid {
        return Err("the game restarted before recording".into());
    }
    let folder = &options.folder;
    if folder.join(files::SESSION).exists() || folder.join("visual.jsonl").exists() {
        return Err("choose a new recording folder".into());
    }
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    let mut session = Session {
        schema: "sledgehammer.screens/1".into(),
        exe: name.to_owned(),
        start: launch.1,
        began: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.as_millis() as u64),
        ..Session::default()
    };
    // SAFETY: A pseudo-handle for this process, with no pointer arguments.
    unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
    let start = Instant::now();
    let mut side = Side::begin(options, &session, start)?;
    keep(folder, &session)?;
    for line in &side.trouble {
        say(line);
    }
    say("recording pictures and marks only");
    let mut check = start;
    let mut refusal = None;
    while start.elapsed() < options.longest && !folder.join("stop").exists() {
        if check.elapsed() >= Duration::from_secs(1) {
            match identity() {
                Ok(id) if id == launch => {}
                Ok(_) => break,
                Err(why) => {
                    if sledgehammer_emu::process::find(name).is_ok_and(|ids| ids.is_empty()) {
                        break;
                    }
                    refusal = Some(why);
                    break;
                }
            }
            check = Instant::now();
        }
        if side.tick(options) {
            break;
        }
        side.publish(options, None, None);
        if let Some(news) = side.news.take() {
            say(&news);
        }
        std::thread::sleep(TICK);
    }
    session.ms = side.now();
    side.end();
    side.publish(options, None, Some(session.ms));
    keep(folder, &session)?;
    if let Some(why) = refusal {
        return Err(why);
    }
    Ok(Done {
        session,
        marks: side.marks,
        pictures: side.shooter.count(),
        trouble: side.trouble,
        low_memory: false,
        unavailable: side.unavailable,
        blank: side.blank,
        duplicates: side.duplicates,
        missed_heartbeats: side.missed_heartbeats,
    })
}

/// Records until the key is held, the game ends, `stop` is set, or a file named `stop` is in
/// the folder.
///
/// # Errors
/// When the game cannot be read, or nothing can be written.
pub fn record(
    options: &Options,
    stop: &AtomicBool,
    say: &(dyn Fn(&str) + Sync),
) -> Result<Done, String> {
    let mut game = RunningData::open(options.pid).map_err(|e| e.to_string())?;
    let build = std::fs::File::open(&game.exe)
        .and_then(|file| reader_sha256(file, u64::MAX))
        .map_err(|e| format!("reading the program file: {e}"))?;
    let base = *game.modules().first().ok_or("the game has no program")?;
    let own = |e: std::io::Error| format!("{}: {e}", options.folder.display());
    if options.folder.join(files::SESSION).exists() {
        return Err(format!(
            "{}: there is a session already",
            options.folder.display()
        ));
    }
    std::fs::create_dir_all(&options.folder).map_err(own)?;
    let holds: u64 = (game.regions().iter())
        .filter(|r| r.writable && r.private && !r.executable)
        .map(|r| r.len)
        .sum();
    let most = free_memory().map(|free| free.saturating_sub(SPARE));
    // Notes on what changes take some memory too.
    if most.is_some_and(|most| most < holds + holds / 4) {
        return Err(format!(
            "the game has {} MB in memory, and as much has to be free besides {} MB. Close other programs",
            holds >> 20,
            SPARE >> 20
        ));
    }
    let mut session = Session {
        schema: PLAY_SCHEMA.into(),
        exe: game.exe.display().to_string(),
        build,
        start: game.started()?,
        began: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.as_millis() as u64),
        base,
        ..Session::default()
    };
    if options
        .follow
        .as_ref()
        .is_some_and(|f| f.build != session.build)
    {
        return Err("the values to follow are of another version of the game".into());
    }
    // SAFETY: No pointers; the handle stands for this process. When it fails, the recorder
    // only is as urgent as every other program.
    unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
    let started = Instant::now();
    let mut keeper = Keeper::default();
    keeper.most = most.map(|most| most / 5 * 4);
    if options.offload {
        keeper.offload_fixed(&options.folder).map_err(own)?;
        say("read-only pages will be cached on the recording drive, quiet pages compressed if RAM runs low");
    }
    let mut changes = Writer::create(&options.folder.join(files::CHANGES)).map_err(own)?;
    keep(&options.folder, &session)?;

    let mut side = Side::begin(options, &session, started)?;
    // Said at once, so that nobody talks for an hour to a microphone that is off.
    for line in &side.trouble {
        say(line);
    }
    let ended = AtomicBool::new(false);
    let mut pressure = false;
    let progress = Mutex::new(Sweep::default());
    let result = std::thread::scope(|scope| {
        let beside = scope.spawn(|| {
            while !ended.load(Ordering::Relaxed) {
                if stop.load(Ordering::Relaxed)
                    || started.elapsed() >= options.longest
                    || options.folder.join("stop").exists()
                    || side.tick(options)
                {
                    ended.store(true, Ordering::Relaxed);
                    break;
                }
                if let Some(news) = side.news.take() {
                    say(&news);
                }
                side.publish(options, Some(&progress), None);
                std::thread::sleep(TICK);
            }
            let ms = side.now();
            side.publish(options, Some(&progress), Some(ms));
            side.end();
            ms
        });
        let looked = looks(
            options,
            &mut game,
            &mut keeper,
            &mut changes,
            &mut session,
            started,
            &ended,
            &mut pressure,
            &progress,
            say,
        );
        ended.store(true, Ordering::Relaxed);
        let beside = beside
            .join()
            .map_err(|_| "taking pictures failed".to_owned());
        looked.and(beside)
    });
    // A final frame may have been in flight as the last sweep ended.
    session.ms = session.ms.max(result?);
    keep(&options.folder, &session)?;
    if pressure {
        side.trouble
            .push("recording ended early to leave memory for the game".into());
    }
    if keeper.offload_fallback() {
        side.trouble
            .push("the temporary file stopped accepting pages, later pages stayed in RAM".into());
    }
    // A stop can reach the picture thread before the last memory job has
    // published its counts. Reconcile both streams after they have joined.
    side.publish(options, Some(&progress), Some(session.ms));
    Ok(Done {
        session,
        marks: side.marks,
        pictures: side.shooter.count(),
        trouble: side.trouble,
        low_memory: pressure,
        unavailable: side.unavailable,
        blank: side.blank,
        duplicates: side.duplicates,
        missed_heartbeats: side.missed_heartbeats,
    })
}

/// The picture thread publishes a copy of these counts, never the sampled values.
#[derive(Clone, Copy, Default, serde::Serialize)]
struct Sweep {
    looks: u32,
    changes: u64,
    dropped: u64,
    dropped_sweep: u64,
    dropped_busy: u64,
    dropped_quick: u64,
    last_sweep_ms: u32,
    left_out: u64,
    low_memory: bool,
    ram_mib: u64,
    cache_mib: u64,
    compressed_savings_mib: u64,
    trace_mib: u64,
    fallback: bool,
    disk_low: bool,
    checkpointing: bool,
    saved_ms: u32,
}

/// Looks over the memory again and again.
#[allow(clippy::too_many_arguments)]
fn looks(
    options: &Options,
    game: &mut RunningData,
    keeper: &mut Keeper,
    changes: &mut Writer,
    session: &mut Session,
    started: Instant,
    ended: &AtomicBool,
    pressure: &mut bool,
    progress: &Mutex<Sweep>,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let now = || u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let folder = &options.folder;
    let written = |e: std::io::Error| format!("{}: {e}", folder.display());
    // The side thread checks the stop file once per tick instead of every memory read.
    let is_over = || ended.load(Ordering::Relaxed) || started.elapsed() >= options.longest;
    let mut saved = started;
    let mut told = started;
    let mut all = Look::default();
    loop {
        let begin = Instant::now();
        game.look_again();
        // While the game ends, its memory goes away piece by piece, so what is known stays.
        if !game.is_running() {
            break;
        }
        let images = game.images.clone();
        let source: &RunningData = game;
        // Check during a sweep too. A level load can consume the remaining
        // headroom well before the next sweep starts.
        let free = free_memory();
        if options.offload
            && !keeper.compress_quiet
            && free.is_some_and(|bytes| bytes < SPARE + (1 << 30))
        {
            keeper.compress_quiet = true;
            say("RAM is getting low, compressing unchanged pages between sweeps");
        }
        let low = AtomicBool::new(free.is_some_and(|bytes| bytes < SPARE / 2));
        let checked = std::sync::atomic::AtomicU32::new(now());
        let stop = || {
            let ms = now();
            let last = checked.load(Ordering::Relaxed);
            if ms.saturating_sub(last) >= 1000
                && checked
                    .compare_exchange(last, ms, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                && free_memory().is_some_and(|bytes| bytes < SPARE / 2)
            {
                low.store(true, Ordering::Relaxed);
            }
            low.load(Ordering::Relaxed) || is_over() || !source.is_running()
        };
        let pace = Pace {
            now: &now,
            // The glances go on for as long as the look does, so there is no rest after it.
            over: (options.every).mul_f64(if options.quick.is_some() { 1.0 } else { 0.9 }),
            threads: options.threads,
            glance: options.quick,
            stop: &stop,
        };
        let learned = keeper.has_learned();
        let (found, look) = keeper.look(source, &images, &pace);
        if learned {
            changes.look(&found).map_err(written)?;
        } else {
            session.from_ms = now();
            if keeper.has_learned() {
                say("the game's own noise is known. From here on everything counts");
            }
        }
        drop(found);
        *pressure =
            low.load(Ordering::Relaxed) || free_memory().is_some_and(|bytes| bytes < SPARE / 2);
        all.changes += look.changes;
        all.dropped += look.dropped;
        all.dropped_sweep += look.dropped_sweep;
        all.dropped_busy += look.dropped_busy;
        all.dropped_quick += look.dropped_quick;
        session.looks = keeper.looks();
        session.ms = now();
        session.every_ms = session.ms / session.looks.max(1);
        session.changes = all.changes;
        session.dropped = all.dropped;
        session.left_out = session.left_out.max(look.left_out);
        let (resident, cached) = keeper.payload_bytes();
        let savings = keeper.compressed_savings();
        let disk_low = fs4::available_space(folder)
            .is_ok_and(|free| free < keeper.checkpoint_space() + (1 << 30));
        if session.looks == 1 && keeper.offload_fallback() {
            say("disk cache unavailable, keeping remaining pages in RAM");
        }
        if let Ok(mut latest) = progress.lock() {
            *latest = Sweep {
                looks: session.looks,
                changes: session.changes,
                dropped: session.dropped,
                dropped_sweep: all.dropped_sweep,
                dropped_busy: all.dropped_busy,
                dropped_quick: all.dropped_quick,
                last_sweep_ms: u32::try_from(begin.elapsed().as_millis()).unwrap_or(u32::MAX),
                left_out: session.left_out,
                low_memory: *pressure,
                ram_mib: resident >> 20,
                cache_mib: cached >> 20,
                compressed_savings_mib: savings >> 20,
                trace_mib: changes.bytes >> 20,
                fallback: keeper.offload_fallback(),
                disk_low,
                checkpointing: false,
                saved_ms: session.memory_ms.unwrap_or_default(),
            };
        }
        let take = begin.elapsed();
        if told.elapsed() >= Duration::from_secs(60) || (session.looks == 1) {
            told = Instant::now();
            say(&format!(
                "{} min: {} MB of the game, a look takes {:.1} s, {} MB of it {} times in \
                 between, {} changes kept ({} MB), omitted {} sweep / {} busy / {} quick",
                session.ms / 60_000,
                look.bytes >> 20,
                take.as_secs_f32(),
                look.quick.0 / 256,
                look.quick.1,
                all.changes,
                changes.bytes >> 20,
                all.dropped_sweep,
                all.dropped_busy,
                all.dropped_quick
            ));
            say(&format!(
                "page data: {} MiB in RAM, {} MiB on the recording drive, {} MiB saved by compression",
                resident >> 20,
                cached >> 20,
                savings >> 20
            ));
            if disk_low {
                say("low free space for the next checkpoint, consider ending the recording");
            }
        }
        if *pressure {
            say("low available RAM, ending the recording and saving the last look");
            break;
        }
        if is_over() || !game.is_running() {
            // Whoever holds the key looks at the game and not at this.
            // SAFETY: No pointers.
            unsafe { MessageBeep(MB_OK) };
            break;
        }
        if saved.elapsed() >= options.save {
            if let Ok(mut latest) = progress.lock() {
                latest.checkpointing = true;
            }
            save(keeper, folder)?;
            session.memory_ms = Some(session.ms);
            if let Ok(mut latest) = progress.lock() {
                latest.checkpointing = false;
                latest.saved_ms = session.ms;
            }
            saved = Instant::now();
        }
        keep(folder, session)?;
        while begin.elapsed() < options.every && !is_over() {
            std::thread::sleep(TICK);
        }
    }
    // Stop the microphone and pictures before packing a potentially large final file.
    ended.store(true, Ordering::Relaxed);
    session.ms = now();
    // When the game ended by itself, its world was probably gone before. A copy from the
    // middle is better then.
    if game.is_running() || session.memory_ms.is_none() {
        say("saving the game's memory");
        save(keeper, folder)?;
        session.memory_ms = Some(session.ms);
    }
    if let Ok(mut latest) = progress.lock() {
        latest.saved_ms = session.memory_ms.unwrap_or_default();
    }
    keep(folder, session)
}

fn save(keeper: &Keeper, folder: &Path) -> Result<(), String> {
    let to = folder.join(files::MEMORY);
    keeper
        .checkpoint(&to)
        .map_err(|e| format!("{}: {e}", to.display()))
}

fn keep(folder: &Path, session: &Session) -> Result<(), String> {
    let text = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
    let (to, part) = (folder.join(files::SESSION), folder.join("session.part"));
    std::fs::write(&part, text)
        .and_then(|()| std::fs::rename(&part, &to))
        .map_err(|e| format!("{}: {e}", to.display()))
}

/// A value that an earlier session found.
struct Followed {
    id: String,
    spot: sledgehammer_discover::library::numbers::Spot,
    last: Option<f64>,
    marked: Option<Instant>,
}

/// Everything besides the memory: pictures, the key, the voice and followed values.
struct Side {
    started: Instant,
    shooter: Shooter,
    sheets: Sheets,
    voice: Option<AudioRecorder>,
    final_mic: Option<crate::audio::MicReading>,
    last_mic_state: &'static str,
    marks: u32,
    key_marks: u32,
    last_key_ms: u32,
    next_update: Instant,
    missed_heartbeats: u32,
    picture_state: &'static str,
    rdr2: bool,
    trouble: Vec<String>,
    folder: PathBuf,
    base: u64,
    follow: Option<(RunningData, Vec<Followed>)>,
    key_down: Option<Instant>,
    /// How loud it is when nobody speaks, and for how many ticks somebody has.
    quiet: f64,
    speaking: u32,
    spoke: Instant,
    /// When a picture was tried last, for a picture that is due, and when one was kept.
    tried: Option<Instant>,
    follow_up: Option<Instant>,
    kept: Option<(Instant, Frame)>,
    asked: Option<Instant>,
    /// Since when no picture can be taken, and whether that was said.
    unseen: Instant,
    told_unseen: bool,
    unavailable: u32,
    blank: u32,
    duplicates: u32,
    /// Something to say.
    news: Option<String>,
}

impl Side {
    fn begin(options: &Options, session: &Session, started: Instant) -> Result<Self, String> {
        crate::capture::follow(options.pid);
        let mut trouble = Vec::new();
        let voice = options.voice.then(|| {
            let config =
                AudioConfig::default_for(options.folder.join(files::VOICE), &session.build, 0);
            AudioRecorder::start(config, Some(started))
        });
        let voice = match voice {
            Some(Err(why)) => {
                trouble.push(format!("the voice is not recorded: {why}"));
                None
            }
            Some(Ok(voice)) => Some(voice),
            None => None,
        };
        let spots = options.follow.iter().flat_map(|f| &f.values);
        let followed: Vec<Followed> = spots
            .filter_map(|(id, value)| {
                Some(Followed {
                    id: id.clone(),
                    spot: value.spots.first()?.clone(),
                    last: None,
                    marked: None,
                })
            })
            .collect();
        let follow = match followed.is_empty() {
            true => None,
            false => {
                let game = RunningData::open(options.pid).map_err(|e| e.to_string())?;
                Some((game, followed))
            }
        };
        Ok(Self {
            started,
            shooter: Shooter::new(options.folder.clone(), "play", started).with_room(ROOM),
            sheets: Sheets::new(&options.folder),
            voice,
            final_mic: None,
            last_mic_state: "off",
            marks: 0,
            key_marks: 0,
            last_key_ms: 0,
            next_update: started,
            missed_heartbeats: 0,
            picture_state: "waiting",
            rdr2: Path::new(&session.exe)
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("RDR2.exe")),
            trouble,
            folder: options.folder.clone(),
            base: session.base,
            follow,
            key_down: None,
            quiet: VOICE,
            speaking: 0,
            spoke: started,
            tried: None,
            follow_up: None,
            kept: None,
            asked: None,
            unseen: started,
            told_unseen: false,
            unavailable: 0,
            blank: 0,
            duplicates: 0,
            news: None,
        })
    }

    fn now(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX)
    }

    /// A small, replaceable heartbeat for a separate display. Nothing in the
    /// capture path waits for a reader or depends on this file being writable.
    fn publish(&mut self, options: &Options, sweep: Option<&Mutex<Sweep>>, ended_ms: Option<u32>) {
        let saving = ended_ms.is_some();
        if !saving && Instant::now() < self.next_update {
            return;
        }
        self.next_update = Instant::now() + Duration::from_secs(1);
        let memory = sweep
            .and_then(|m| m.lock().ok().map(|s| *s))
            .unwrap_or_default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let mic = self
            .voice
            .as_ref()
            .map(AudioRecorder::input_level)
            .or(self.final_mic);
        if let Some(level) = &mic {
            if self.last_mic_state != level.state && !saving {
                let warning = match level.state {
                    "no_data" => Some("no new microphone data for three seconds"),
                    "stopped" => Some("microphone recording has stopped"),
                    "quiet" => {
                        Some("microphone very quiet for eight seconds, check mute if speaking")
                    }
                    "signal" if matches!(self.last_mic_state, "quiet" | "no_data") => {
                        Some("microphone signal resumed")
                    }
                    _ => None,
                };
                if let Some(line) = warning {
                    self.news = Some(line.into());
                }
            }
            self.last_mic_state = level.state;
        }
        let update = serde_json::json!({
            "schema": "sledgehammer.live/1",
            "updated": now.as_secs(),
            "ms": ended_ms.unwrap_or_else(|| self.now()),
            "limit_s": options.longest.as_secs(),
            "rdr2": self.rdr2,
            "saving": saving,
            "screens_only": sweep.is_none(),
            "offload": options.offload,
            "memory": memory,
            "warmup": LEARNS,
            "foreground": crate::capture::game_in_front(),
            "feed": if self.shooter.exhausted() { "limit" } else { self.picture_state },
            "pictures": self.shooter.count(),
            "age_s": self.kept.as_ref().map_or(0, |(at, _)| at.elapsed().as_secs()),
            "duplicates": self.duplicates,
            "blank": self.blank,
            "unavailable": self.unavailable,
            "marks": self.marks,
            "key_marks": self.key_marks,
            "last_key_ms": self.last_key_ms,
            "voice": mic.is_some(),
            "voice_requested": options.voice,
            "mic": mic,
            "warnings": self.trouble.len(),
            "missed_heartbeats": self.missed_heartbeats,
        });
        let temp = self.folder.join("live.part");
        if std::fs::write(&temp, update.to_string())
            .and_then(|()| std::fs::rename(&temp, self.folder.join("live.json")))
            .is_err()
        {
            // Never block capture waiting for a display. The next successful
            // update and the final capture report expose the missed count.
            self.missed_heartbeats = self.missed_heartbeats.saturating_add(1);
        }
    }

    /// Looks at everything once. Says whether the recording shall end.
    fn tick(&mut self, options: &Options) -> bool {
        let (mut wants, mut pressed) = (false, false);
        // SAFETY: No pointers.
        let down = unsafe { GetAsyncKeyState(options.key as i32) } < 0;
        let end = match (down, self.key_down) {
            (true, None) if crate::capture::game_in_front() => {
                self.key_down = Some(Instant::now());
                self.mark(MarkedBy::Key, None);
                pressed = true;
                false
            }
            (true, Some(since)) => since.elapsed() >= HOLD,
            (false, _) => {
                self.key_down = None;
                false
            }
            (true, None) => false,
        };
        if self.somebody_speaks() {
            self.mark(MarkedBy::Voice, None);
            wants = true;
        }
        for (id, old, new) in self.jumps() {
            self.mark(MarkedBy::Value, Some((id, old, new)));
            wants = true;
        }
        let Some(every) = options.pictures else {
            return end;
        };
        if self.shooter.exhausted() {
            return end;
        }
        let apart = |t: Option<Instant>, by: Duration| t.is_none_or(|t| t.elapsed() >= by);
        // The key always gets a picture. The others can come many times in a row.
        if pressed || (wants && apart(self.asked, APART)) {
            self.asked = Some(Instant::now());
            self.picture("mark", true, options.picture_size);
            self.follow_up = Some(Instant::now() + Duration::from_secs(1));
        } else if self.follow_up.is_some_and(|at| Instant::now() >= at) {
            self.follow_up = None;
            self.tried = Some(Instant::now());
            self.picture("after", false, options.picture_size);
        } else if apart(self.tried, every) {
            self.tried = Some(Instant::now());
            self.picture("play", false, options.picture_size);
        }
        end
    }

    fn picture(&mut self, label: &str, always: bool, side: u32) {
        // The game is not in front, or its window is too small: nothing to see.
        let at = self.now();
        let attempt = crate::capture::game_window(side);
        let frame = match attempt {
            Ok(frame) if !frame.is_blank() => frame,
            Ok(_) => {
                self.picture_state = "blank";
                self.blank += 1;
                self.unseen("the window looks blank, check borderless mode");
                return;
            }
            Err(why) => {
                self.picture_state = "unavailable";
                self.unavailable += 1;
                self.unseen(&why);
                return;
            }
        };
        self.unseen = Instant::now();
        if self.told_unseen || self.kept.is_none() {
            self.told_unseen = false;
            self.news = Some("pictures of the game arrive".into());
        }
        let same = self.kept.as_ref().is_some_and(|(when, last)| {
            when.elapsed() < SAME && last.differences_up_to(&frame, OTHER) < OTHER
        });
        if same && !always {
            self.picture_state = "unchanged";
            self.duplicates += 1;
            return;
        }
        let transition = label == "play"
            && self
                .kept
                .as_ref()
                .is_some_and(|(_, last)| last.diff_score(&frame) >= 55.0);
        let label = if transition { "transition" } else { label };
        let stored = (self.shooter).store(&frame, at.into(), label, DEFAULT_QUALITY, false);
        self.picture_state = if stored.is_ok() {
            "saved"
        } else {
            "write_error"
        };
        if transition && stored.is_ok() {
            self.follow_up = Some(Instant::now() + Duration::from_secs(1));
        }
        let done = stored.and_then(|shot| {
            let result = self.sheets.add(&frame, at, &shot.file);
            self.kept = Some((Instant::now(), frame));
            result
        });
        if let Err(why) = done {
            let new = !self.trouble.contains(&why);
            if new && self.trouble.len() < 20 {
                self.trouble.push(why);
            }
        }
    }

    fn unseen(&mut self, why: &str) {
        if !self.told_unseen && self.unseen.elapsed() > UNSEEN {
            self.told_unseen = true;
            self.news = Some(format!("no pictures right now: {why}"));
        }
    }

    /// Whether somebody just began to speak.
    fn somebody_speaks(&mut self) -> bool {
        let Some(voice) = &self.voice else {
            return false;
        };
        let loud = f64::from(voice.loudness());
        // It gets used to a fan fast, and to a louder place slowly.
        let pull = if loud < self.quiet { 0.05 } else { 0.002 };
        self.quiet += (loud - self.quiet) * pull;
        if loud < (self.quiet * 3.0).max(VOICE) {
            self.speaking = 0;
            return false;
        }
        self.speaking += 1;
        let begins = self.speaking == 4 && self.spoke.elapsed() > APART;
        if self.speaking >= 4 {
            self.spoke = Instant::now();
        }
        begins
    }

    /// Followed values that are another number now.
    fn jumps(&mut self) -> Vec<(String, f64, f64)> {
        let Some((game, all)) = &mut self.follow else {
            return Vec::new();
        };
        let bytes = |at: u64| {
            let mut bytes = [0; 8];
            game.read(at, &mut bytes).then_some(bytes)
        };
        let word = |at: u64| bytes(at).map(u64::from_le_bytes);
        let mut out = Vec::new();
        for one in all {
            let now = address(&one.spot, self.base, &word).and_then(bytes);
            let now = now.map(|b| one.spot.shows(b));
            if let (Some(old), Some(new)) = (one.last, now) {
                if jumped(one.spot.value, old, new) {
                    // Something that counts all the time would mark all the time.
                    if one.marked.is_some_and(|t| t.elapsed() < AGAIN) {
                        continue;
                    }
                    one.marked = Some(Instant::now());
                    out.push((one.id.clone(), old, new));
                }
            }
            one.last = now;
        }
        out
    }

    fn mark(&mut self, by: MarkedBy, value: Option<(String, f64, f64)>) {
        let mark = Mark {
            t_ms: self.now(),
            by,
            value,
        };
        let written = serde_json::to_string(&mark)
            .map_err(std::io::Error::other)
            .and_then(|line| {
                let file = self.folder.join(files::MARKS);
                let mut file =
                    (std::fs::OpenOptions::new().create(true).append(true)).open(file)?;
                writeln!(file, "{line}")
            });
        match written {
            Ok(()) => {
                self.marks += 1;
                if matches!(mark.by, MarkedBy::Key) {
                    self.key_marks += 1;
                    self.last_key_ms = mark.t_ms;
                }
            }
            Err(e) => self.trouble.push(format!("a mark is lost: {e}")),
        }
    }

    fn end(&mut self) {
        if let Err(why) = self.sheets.finish() {
            self.trouble.push(why);
        }
        if let Some(voice) = self.voice.take() {
            let (audio, level) = voice.finish_narration();
            self.final_mic = Some(level);
            if audio.pcm_bytes == 0 {
                self.trouble.push("no microphone audio was written".into());
            } else {
                if !level.heard {
                    self.trouble
                        .push("microphone recording stayed silent or very quiet".into());
                }
                if level.state == "stopped" {
                    self.trouble
                        .push("microphone capture stopped before the recording ended".into());
                } else if level.interrupted {
                    self.trouble.push("no new microphone data arrived for at least three seconds during the recording".into());
                }
            }
            let lost = audio.dropped_buffers;
            if lost > 0 {
                self.trouble
                    .push(format!("{lost} pieces of the voice are lost"));
            }
        }
    }
}
