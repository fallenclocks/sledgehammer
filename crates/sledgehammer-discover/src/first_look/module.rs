//! What one program file of a game has to offer.

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use sledgehammer_index::engine_pack::build_epoch::rich_entries;
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::self_names;
use sledgehammer_index::type_list::{self, Grade};
use sledgehammer_scan::pe::CodeState;
use sledgehammer_scan::{
    enumerate_classes, find_sqlite, sqlite_sources, PeImage, Rva, SqliteLibrary,
};

/// Most exported names that are looked at.
const EXPORTS: u32 = 1 << 20;
/// Where the export directory's entry stands in the optional header of a 64-bit program.
const EXPORT_ENTRY: usize = 112;

/// Texts that script systems leave in a program, and what they are.
const SCRIPT_MARKS: [(&[u8], &str); 12] = [
    (b"$LuaVersion: ", "Lua"),
    (b"$Lua: Lua 5", "Lua"),
    (b"LuaJIT 2.", "LuaJIT"),
    (b"Havok Script", "Havok Script"),
    (b"Squirrel 3.", "Squirrel"),
    (b"asCScriptEngine", "AngelScript"),
    (b"QuickJS memory usage", "QuickJS"),
    (b"GDScriptFunctionState", "GDScript"),
    (b"Papyrus", "Papyrus"),
    (b"PyEval_InitThreads", "Python"),
    (b"BlueprintGeneratedClass", "Unreal Blueprints"),
    (b"mono_runtime_invoke", "Mono"),
];

/// Beginnings of the names of widespread libraries that bring lists of types or many names of
/// their own. What they name says nothing about the game.
const LIBRARIES: [&str; 37] = [
    "api-ms-",
    "avcodec",
    "avfilter",
    "avformat",
    "avutil",
    "boost_",
    "cef",
    "concrt",
    "cudart",
    "d3d",
    "dbghelp",
    "dxc",
    "dxil",
    "gfsdk",
    "icu",
    "libav",
    "libcef",
    "libcrypto",
    "libcurl",
    "libgio",
    "libglib",
    "libsndfile",
    "libssl",
    "libstdc++",
    "libvpx",
    "mfc",
    "msvc",
    "nvngx",
    "onnxruntime",
    "opencv",
    "python",
    "qt5",
    "qt6",
    "sl.",
    "tbb",
    "ucrtbase",
    "vcruntime",
];

/// Whether the code of a file can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// It looks like code.
    Readable,
    /// A part of the functions looks like code, and the rest is as random as encrypted data.
    Partly {
        /// Percent of the code that is scrambled.
        scrambled_percent: u8,
    },
    /// It is packed or encrypted. Nothing here unpacks it.
    Scrambled,
    /// The file has too few functions to tell.
    TooSmall,
}

/// Less than this share of scrambled code can be chance.
const PARTLY_SCRAMBLED: f64 = 0.01;
/// With more than this nothing worth reading is left.
const ALL_SCRAMBLED: f64 = 0.95;

impl Code {
    fn of(image: &PeImage<'_>) -> Self {
        let share = image.scrambled_code(0..u32::MAX).share();
        match image.code_state() {
            CodeState::Unknown => Self::TooSmall,
            _ if share > ALL_SCRAMBLED => Self::Scrambled,
            _ if share >= PARTLY_SCRAMBLED => Self::Partly {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                scrambled_percent: (share * 100.0).round() as u8,
            },
            CodeState::Unreadable { .. } => Self::Scrambled,
            CodeState::Readable => Self::Readable,
        }
    }

    /// Whether at least a part can be read from the file.
    pub(super) const fn opens(self) -> bool {
        matches!(self, Self::Readable | Self::Partly { .. })
    }
}

/// One program file, and what was found in it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Module {
    /// Path below the folder of the game.
    pub path: PathBuf,
    /// Bytes of the file.
    pub size: u64,
    /// Functions in the file's own table of them.
    pub functions: usize,
    /// A widespread library by its name. What it names is not counted for the game.
    pub library: bool,
    /// Whether its code can be read.
    pub code: Code,
    /// Whether Microsoft's linker made it, which `classes` and `pieces` need.
    pub microsoft: bool,
    /// Names that it offers to other files.
    pub exports: usize,
    /// Of these, names that tell a class or parameters.
    pub exports_with_types: usize,
    /// Whether the file that maps names to its functions lies beside it.
    pub symbols: bool,
    /// Versions of SQLite whose functions were found.
    pub sqlite: Vec<String>,
    /// SQLite is in the file, and its list of functions is not.
    pub sqlite_without_list: bool,
    /// Classes with a name for the compiler's own type checks.
    pub rtti_classes: usize,
    /// Types with a name on the program's own list.
    pub types: usize,
    /// Fields of these with a sure place.
    pub sure_fields: usize,
    /// Fields of these whose place is a lead.
    pub lead_fields: usize,
    /// Functions that tables in the file name.
    pub named_functions: usize,
    /// Functions that surely say their own name in a log or an assertion.
    pub self_names: usize,
    /// Script systems that left a mark.
    pub scripts: Vec<&'static str>,
    /// Seconds that all this took.
    pub seconds: f32,
}

/// Reads one file. `closely` also looks for names that take longer to find.
pub(super) fn look(root: &Path, path: &Path, closely: bool) -> Result<Module, String> {
    let start = Instant::now();
    let full = root.join(path);
    let say = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let bytes = std::fs::read(&full).map_err(|e| say(&e))?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| say(&e))?;
    let code = Code::of(&image);
    // The lists in data can be open in a program whose code is not.
    let types = if code == Code::Scrambled {
        type_list::read_tables(&image)
    } else {
        type_list::read(&image, &|_| {})
    };
    let (sure, leads): (Vec<_>, Vec<_>) = types
        .types
        .iter()
        .flat_map(|t| &t.members)
        .filter(|m| m.offset.is_some())
        .partition(|m| m.grade == Grade::Sure);
    let sqlite: Vec<String> = find_sqlite(&image)
        .iter()
        .map(SqliteLibrary::version_text)
        .collect();
    let (exports, exports_with_types) = exports(&image).unwrap_or_default();
    let self_names = if closely && code.opens() {
        self_names::learn(&image, &file_sha256(&bytes))
            .names
            .iter()
            .filter(|n| n.grade == self_names::Grade::Sure)
            .count()
    } else {
        0
    };
    Ok(Module {
        path: path.to_path_buf(),
        size: bytes.len() as u64,
        functions: image.runtime_function_count(),
        library: is_library(path),
        code,
        microsoft: rich_entries(&bytes).is_some(),
        exports,
        exports_with_types,
        symbols: full.with_extension("pdb").is_file(),
        sqlite_without_list: sqlite.is_empty() && !sqlite_sources(&image).is_empty(),
        sqlite,
        rtti_classes: enumerate_classes(&image, 1).len(),
        types: types.types.iter().filter(|t| t.name.is_some()).count(),
        sure_fields: sure.len(),
        lead_fields: leads.len(),
        named_functions: types.functions.len(),
        self_names,
        scripts: scripts(&image),
        seconds: start.elapsed().as_secs_f32(),
    })
}

fn is_library(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_ascii_lowercase();
    LIBRARIES.iter().any(|l| name.starts_with(l)) && name.ends_with(".dll")
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(four.try_into().ok()?))
}

/// How many names a file offers to others, and how many of them are C++ names, which tell the
/// class and the parameters.
fn exports(image: &PeImage<'_>) -> Option<(usize, usize)> {
    let file = image.file_bytes()?;
    let optional = (u32_at(file, 0x3C)? as usize).checked_add(24)?;
    let directory = image.read(Rva(u32_at(file, optional + EXPORT_ENTRY)?), 40)?;
    let count = u32_at(directory, 24)?.min(EXPORTS);
    let list = u32_at(directory, 32)?;
    let typed = (0..count)
        .filter_map(|n| u32_at(image.read(Rva(list.checked_add(n * 4)?), 4)?, 0))
        .filter(|&name| image.read(Rva(name), 1) == Some(b"?"))
        .count();
    Some((count as usize, typed))
}

fn scripts(image: &PeImage<'_>) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (_, data) in image.data_sections() {
        for (mark, name) in SCRIPT_MARKS {
            if !found.contains(&name) && holds(data, mark) {
                found.push(name);
            }
        }
    }
    found
}

fn holds(data: &[u8], mark: &[u8]) -> bool {
    let Some((first, rest)) = mark.split_first() else {
        return false;
    };
    let mut from = 0;
    while let Some(at) = data[from..].iter().position(|b| b == first) {
        from += at + 1;
        if data[from..].starts_with(rest) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{PeBuilder, SCN_CODE, SCN_RDATA};

    #[test]
    fn a_mark_counts_only_as_a_whole() {
        assert!(holds(b"aLuLuaJIT 2.1", b"LuaJIT 2."));
        assert!(!holds(b"LuaJIT 3.0 LuaJIT 2", b"LuaJIT 2."));
        assert!(!holds(b"", b"LuaJIT 2."));
    }

    #[test]
    fn libraries_are_known_by_their_names() {
        for (name, library) in [
            ("bin/libcrypto-3-x64.dll", true),
            ("Avcodec-61.dll", true),
            ("Avalanche.exe", false),
            ("Game-Engine.dll", false),
        ] {
            assert_eq!(is_library(Path::new(name)), library, "{name}");
        }
    }

    #[test]
    fn a_small_file_is_read_without_guesses() {
        let folder = tempfile::tempdir().unwrap();
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, vec![0xC3; 64])
            .section(".rdata", SCN_RDATA, b"..$LuaVersion: Lua 5.4".to_vec())
            .build_file();
        std::fs::write(folder.path().join("a.dll"), bytes).unwrap();
        std::fs::write(folder.path().join("a.pdb"), b"").unwrap();
        let module = look(folder.path(), Path::new("a.dll"), true).unwrap();
        assert_eq!(module.code, Code::TooSmall);
        assert_eq!(module.scripts, ["Lua"]);
        assert!(module.symbols && !module.microsoft);
        assert_eq!((module.types, module.exports), (0, 0));
        assert!(look(folder.path(), Path::new("a.pdb"), true).is_err());
    }
}
