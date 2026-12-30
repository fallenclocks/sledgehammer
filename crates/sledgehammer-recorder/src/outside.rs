//! Records a game from outside while somebody plays (Windows only).
//!
//! Nothing is loaded into the game and nothing in it is changed or paused. Its memory is read
//! by [`Keeper`], pictures come from the screen, and the voice from the microphone. All of it
//! has the same clock, and all of it stays in the folder of the session on this PC.

#![allow(unsafe_code)] // Asking for one key, and for less of the processor.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::play::keeper::{Look, Pace};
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
use crate::shots::{Shooter, DEFAULT_MAX_SIDE, DEFAULT_QUALITY};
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
    /// Time from one look over the memory to the next.
    pub every: Duration,
    /// Time from one glance to the next at the places where numbers changed lately. None to do
    /// without.
    pub quick: Option<Duration>,
    /// Time from one picture to the next. None for no pictures.
    pub pictures: Option<Duration>,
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
    let exe = std::fs::read(&game.exe).map_err(|e| format!("reading the program file: {e}"))?;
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
        build: file_sha256(&exe),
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
    drop(exe);
    // SAFETY: No pointers; the handle stands for this process. When it fails, the recorder
    // only is as urgent as every other program.
    unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
    let started = Instant::now();
    let mut changes = Writer::create(&options.folder.join(files::CHANGES)).map_err(own)?;
    keep(&options.folder, &session)?;

    let mut side = Side::begin(options, &session, started)?;
    // Said at once, so that nobody talks for an hour to a microphone that is off.
    for line in &side.trouble {
        say(line);
    }
    let over = AtomicBool::new(false);
    let ended = AtomicBool::new(false);
    let mut keeper = Keeper::default();
    keeper.most = most.map(|most| most / 5 * 4);
    let result = std::thread::scope(|scope| {
        let beside = scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                if side.tick(options) || stop.load(Ordering::Relaxed) {
                    ended.store(true, Ordering::Relaxed);
                }
                if let Some(news) = side.news.take() {
                    say(&news);
                }
                std::thread::sleep(TICK);
            }
        });
        let looked = looks(
            options,
            &mut game,
            &mut keeper,
            &mut changes,
            &mut session,
            started,
            &ended,
            say,
        );
        over.store(true, Ordering::Relaxed);
        let beside = beside
            .join()
            .map_err(|_| "taking pictures failed".to_owned());
        looked.and(beside)
    });
    side.end();
    result?;
    Ok(Done {
        session,
        marks: side.marks,
        pictures: side.shooter.count(),
        trouble: side.trouble,
    })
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
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let now = || u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let folder = &options.folder;
    let written = |e: std::io::Error| format!("{}: {e}", folder.display());
    let is_over = || {
        ended.load(Ordering::Relaxed)
            || started.elapsed() >= options.longest
            || folder.join("stop").exists()
    };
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
        let pace = Pace {
            now: &now,
            // The glances go on for as long as the look does, so there is no rest after it.
            over: (options.every).mul_f64(if options.quick.is_some() { 1.0 } else { 0.9 }),
            threads: options.threads,
            glance: options.quick,
            stop: &|| is_over() || !source.is_running(),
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
        all.changes += look.changes;
        all.dropped += look.dropped;
        session.looks = keeper.looks();
        session.ms = now();
        session.every_ms = session.ms / session.looks.max(1);
        session.changes = all.changes;
        session.dropped = all.dropped;
        session.left_out = session.left_out.max(look.left_out);
        let take = begin.elapsed();
        if told.elapsed() >= Duration::from_secs(60) || (session.looks == 1) {
            told = Instant::now();
            say(&format!(
                "{} min: {} MB of the game, a look takes {:.1} s, {} MB of it {} times in \
                 between, {} changes kept ({} MB)",
                session.ms / 60_000,
                look.bytes >> 20,
                take.as_secs_f32(),
                look.quick.0 / 256,
                look.quick.1,
                all.changes,
                changes.bytes >> 20
            ));
        }
        if is_over() || !game.is_running() {
            // Whoever holds the key looks at the game and not at this.
            // SAFETY: No pointers.
            unsafe { MessageBeep(MB_OK) };
            break;
        }
        if saved.elapsed() >= options.save {
            save(keeper, folder)?;
            session.memory_ms = Some(session.ms);
            saved = Instant::now();
        }
        keep(folder, session)?;
        while begin.elapsed() < options.every && !is_over() {
            std::thread::sleep(TICK);
        }
    }
    session.ms = now();
    // When the game ended by itself, its world was probably gone before. A copy from the
    // middle is better then.
    if game.is_running() || session.memory_ms.is_none() {
        say("saving the game's memory");
        save(keeper, folder)?;
        session.memory_ms = Some(session.ms);
    }
    keep(folder, session)
}

fn save(keeper: &Keeper, folder: &Path) -> Result<(), String> {
    let to = folder.join(files::MEMORY);
    let part = folder.join("memory.part");
    keeper
        .save(&part)
        .and_then(|()| std::fs::rename(&part, &to))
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
    marks: u32,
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
    kept: Option<(Instant, Frame)>,
    asked: Option<Instant>,
    /// Since when no picture can be taken, and whether that was said.
    unseen: Instant,
    told_unseen: bool,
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
            marks: 0,
            trouble,
            folder: options.folder.clone(),
            base: session.base,
            follow,
            key_down: None,
            quiet: VOICE,
            speaking: 0,
            spoke: started,
            tried: None,
            kept: None,
            asked: None,
            unseen: started,
            told_unseen: false,
            news: None,
        })
    }

    fn now(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX)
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
        let apart = |t: Option<Instant>, by: Duration| t.is_none_or(|t| t.elapsed() >= by);
        // The key always gets a picture. The others can come many times in a row.
        if pressed || (wants && apart(self.asked, APART)) {
            self.asked = Some(Instant::now());
            self.picture("mark", true);
        } else if apart(self.tried, every) {
            self.tried = Some(Instant::now());
            self.picture("play", false);
        }
        end
    }

    fn picture(&mut self, label: &str, always: bool) {
        // The game is not in front, or its window is too small: nothing to see.
        let at = self.now();
        let frame = match crate::capture::game_window_full() {
            Ok((frame, _)) => frame,
            Err(why) => {
                // Nobody should play for an hour and find out then.
                if !self.told_unseen && self.unseen.elapsed() > UNSEEN {
                    self.told_unseen = true;
                    self.news = Some(format!("no pictures right now: {why}"));
                }
                return;
            }
        };
        self.unseen = Instant::now();
        if self.told_unseen || self.kept.is_none() {
            self.told_unseen = false;
            self.news = Some("pictures of the game arrive".into());
        }
        let frame = frame.resize_fit(DEFAULT_MAX_SIDE);
        let same = self
            .kept
            .as_ref()
            .is_some_and(|(when, last)| when.elapsed() < SAME && last.differs(&frame) < OTHER);
        if same && !always {
            return;
        }
        let stored = (self.shooter).store(&frame, at.into(), label, DEFAULT_QUALITY, false);
        let done = stored.and_then(|shot| self.sheets.add(&frame, at, &shot.file));
        self.kept = Some((Instant::now(), frame));
        if let Err(why) = done {
            let new = !self.trouble.contains(&why);
            if new && self.trouble.len() < 20 {
                self.trouble.push(why);
            }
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
            Ok(()) => self.marks += 1,
            Err(e) => self.trouble.push(format!("a mark is lost: {e}")),
        }
    }

    fn end(&mut self) {
        if let Err(why) = self.sheets.finish() {
            self.trouble.push(why);
        }
        if let Some(voice) = self.voice.take() {
            let lost = voice.stop().dropped_buffers;
            if lost > 0 {
                self.trouble
                    .push(format!("{lost} pieces of the voice are lost"));
            }
        }
    }
}
