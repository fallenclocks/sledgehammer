//! CLI handler for `sledgehammer-discover pieces`.

use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog;
use sledgehammer_discover::naming::{file_sha256, rule_names, NameBook};
use sledgehammer_discover::pieces::cards::{Contents, Line, Page};
use sledgehammer_discover::pieces::Pieces;
use sledgehammer_scan::{PeImage, Rva};

const PIECES_USAGE: &str = "\
Usage: sledgehammer-discover pieces <game.exe> [options]

Cuts a program back into its source files and says in one line what each piece is about.
Reads the file and runs nothing. Needs a program that Microsoft's linker made; for others
it says why it cannot do it.

Options:
  --find <words>        Only pieces with all of these words in their texts, names or system
                        functions
  --piece <N>           Everything about piece N, one line for each function
  --at <rva>            The same for the piece that holds this address
  --names <names.json>  Known names (a name book), shown in the lines and used for hints
  --all                 Also pieces without any text, name or system function
  --out <report.json>   Write all pieces, functions and lines (sledgehammer.pieces/1)
  --json                Print JSON instead of text";

/// What the command line asked for.
#[derive(Debug, Default)]
struct Request {
    program: PathBuf,
    find: String,
    piece: Option<usize>,
    at: Option<Rva>,
    names: Option<PathBuf>,
    all: bool,
    out: Option<PathBuf>,
    json: bool,
}

/// Everything, as written by `--out`.
#[derive(Serialize)]
struct Report<'a> {
    schema: &'static str,
    exe_sha256: &'a str,
    #[serde(flatten)]
    pieces: &'a Pieces,
    lines: Vec<Line>,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut request = Request::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--all" => request.all = true,
            "--json" => request.json = true,
            flag if flag.starts_with("--") => {
                let value = args.next().ok_or(format!("{flag} needs a value"))?;
                match flag {
                    "--find" => request.find.clone_from(value),
                    "--piece" => {
                        let number = value.strip_prefix('P').unwrap_or(value).parse();
                        request.piece =
                            Some(number.map_err(|_| format!("'{value}' is no piece number"))?);
                    }
                    "--at" => request.at = Some(address(value)?),
                    "--names" => request.names = Some(PathBuf::from(value)),
                    "--out" => request.out = Some(PathBuf::from(value)),
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            path if request.program.as_os_str().is_empty() => request.program = path.into(),
            other => return Err(format!("unexpected '{other}'")),
        }
    }
    if request.program.as_os_str().is_empty() {
        return Err("which program?".into());
    }
    if request.piece.is_some() && request.at.is_some() {
        return Err("use --piece or --at, not both".into());
    }
    Ok(request)
}

fn address(text: &str) -> Result<Rva, String> {
    let digits = text.strip_prefix("0x").or(text.strip_prefix("0X"));
    let rva = u32::from_str_radix(digits.unwrap_or(text), 16);
    rva.map(Rva)
        .map_err(|_| format!("--at needs a hexadecimal address, not '{text}'"))
}

pub(crate) fn run_pieces(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{PIECES_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(|request| show(&request))
        .map_err(|e| format!("pieces: {e}"))?;
    Ok(ExitCode::SUCCESS)
}

fn show(request: &Request) -> Result<(), String> {
    let read = |path: &PathBuf| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let bytes = read(&request.program)?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    let build = file_sha256(&bytes);
    let catalog = catalog::harvest(&image);
    let graph = CallGraph::build(&image);
    let contents = Contents::new(&image, &catalog, &graph).map_err(|e| e.to_string())?;
    let mut book = rule_names(&catalog, &build)?;
    if let Some(path) = &request.names {
        let saved = NameBook::open(&read(path)?, &build)?;
        saved.names.into_values().for_each(|record| {
            book.offer(record);
        });
        book.descriptions = saved.descriptions;
    }

    let pieces = contents.pieces();
    let wanted = match request.at {
        Some(at) => Some(
            pieces
                .holding(at)
                .ok_or(format!("{at} is in no function"))?,
        ),
        None => request.piece,
    };
    // Printed first: a bad path must not cost the result.
    if let Some(piece) = wanted {
        let page = contents
            .page(&image, piece, (0, usize::MAX), &book)
            .ok_or(format!("there is no piece {piece}"))?;
        print_page(&page, request.json)?;
    } else {
        let chosen = contents.select(&request.find, request.all, &book);
        let line = |&piece: &usize| contents.line(piece, &request.find, &book);
        let lines: Vec<Line> = chosen.iter().map(line).collect();
        if request.json {
            super::print(&lines)?;
        } else {
            lines.iter().for_each(|line| println!("{line}"));
        }
        eprintln!(
            "{} of {} pieces, {} functions; {}. A piece is a good guess at one compiled file, \
             not a certain one.",
            lines.len(),
            pieces.pieces.len(),
            pieces.functions.len(),
            pieces.linked.words(),
        );
    }
    if let Some(warning) = pieces.joined.warning() {
        eprintln!("{warning}");
    }
    if let Some(path) = &request.out {
        let all = 0..pieces.pieces.len();
        let report = Report {
            schema: "sledgehammer.pieces/1",
            exe_sha256: &build,
            pieces,
            lines: all.map(|p| contents.line(p, "", &book)).collect(),
        };
        let text = serde_json::to_string(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn print_page(page: &Page, json: bool) -> Result<(), String> {
    if json {
        return super::print(page);
    }
    print!("{page}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse, Rva};

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn a_request_names_one_program_and_at_most_one_piece() {
        let request = parse(&args("game.exe --at 0x1F0 --names n.json --all")).unwrap();
        assert_eq!(request.program.to_str(), Some("game.exe"));
        assert_eq!(request.at, Some(Rva(0x1F0)));
        assert!(request.all && !request.json);
        assert_eq!(
            parse(&args("game.exe --piece P12")).unwrap().piece,
            Some(12)
        );
        for bad in [
            "--all",
            "game.exe other.exe",
            "game.exe --piece x",
            "game.exe --piece 1 --at 1000",
            "game.exe --at zz",
            "game.exe --find",
            "game.exe --query x",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
