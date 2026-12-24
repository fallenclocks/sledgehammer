//! Tools over the source-file pieces of the program (see [`sledgehammer_discover::pieces`]):
//! `list_pieces` finds the piece for a feature, `piece_context` shows everything about one,
//! and `propose_names` names its functions together. A model that reads a whole file at once
//! names more functions right than one that sees them one by one.

use serde_json::{json, Value};
use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog::harvest;
use sledgehammer_discover::naming::{Description, NameBook, Offer};
use sledgehammer_discover::pieces::cards::Contents;
use sledgehammer_discover::pieces::LinkKind;
use sledgehammer_scan::PeImage;

use crate::{hex, page, rva_arg, Session};

/// Lines of `list_pieces`, and functions of `piece_context`, when the model gives no limit.
const DEFAULT_LINES: usize = 100;
/// A name below this confidence is only a description. In a trial on four programs, 349 of
/// the 359 names that a model gave at least this confidence were right.
const NAME_FROM: f64 = 0.8;
/// Most names in one call.
const MAX_NAMES: usize = 500;

const LIST_LEGEND: &str = "P<number> <functions>f <bytes>b <class tables>ct | rare texts | classes | names | system functions | by: pieces that call it | to: pieces it calls. A piece is a good guess at one compiled file, not a certain one.";
const PLAIN_ORDER: &str = "Functions of one file stand sorted by decorated name: by method first, then by class, constructors and destructors before all others. 'name between A and B' says where a name should fit.";
const PAGE_LEGEND: &str = "#<number> rva bytes name (evidence) | <- callers | -> calls | texts | system functions | slot <class table>.<slot> | reads, writes: offset/bytes behind the first argument, the object in a method. P is another piece.";

/// The pieces of the program, cut when they are first asked for.
#[derive(Default)]
pub(crate) enum Cut {
    #[default]
    NotYet,
    Done(Box<Contents>),
    Refused(String),
}

impl Cut {
    /// Cuts `exe` on the first call. The harvest and the graph are taken from the file: those
    /// from the running game may know other code.
    fn get(&mut self, exe: &[u8]) -> Result<&Contents, String> {
        if matches!(self, Self::NotYet) {
            let image = PeImage::from_file_bytes(exe).map_err(|e| e.to_string())?;
            let (catalog, graph) = (harvest(&image), CallGraph::build(&image));
            *self = match Contents::new(&image, &catalog, &graph) {
                Ok(contents) => Self::Done(Box::new(contents)),
                Err(why) => Self::Refused(format!("no pieces: {why}")),
            };
        }
        match self {
            Self::Done(contents) => Ok(contents),
            Self::Refused(why) => Err(why.clone()),
            Self::NotYet => Err("no pieces".into()),
        }
    }
}

fn limits(args: &Value) -> (usize, usize) {
    let (limit, offset) = page(args);
    let limit = if args.get("limit").is_some() {
        limit
    } else {
        DEFAULT_LINES
    };
    (limit, offset)
}

impl Session {
    pub(crate) fn list_pieces(&mut self, args: &Value) -> Result<Value, String> {
        let contents = self.pieces.get(&self.exe_bytes)?;
        let (limit, offset) = limits(args);
        let query = args.get("query").and_then(Value::as_str).unwrap_or("");
        let silent = args.get("all").and_then(Value::as_bool) == Some(true);
        let found = contents.select(query, silent, &self.book);
        let line = |&piece: &usize| contents.line(piece, query, &self.book).to_string();
        let lines: Vec<String> = found.iter().skip(offset).take(limit).map(line).collect();
        Ok(json!({
            "pieces": contents.pieces().pieces.len(),
            "found": found.len(),
            "offset": offset,
            "linked": contents.pieces().linked.words(),
            "warning": contents.pieces().joined.warning(),
            "legend": LIST_LEGEND,
            "lines": lines,
        }))
    }

    pub(crate) fn piece_context(&mut self, args: &Value) -> Result<Value, String> {
        let contents = self.pieces.get(&self.exe_bytes)?;
        let piece = match args.get("piece") {
            Some(piece) => piece
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("piece must be a number")?,
            None => {
                let rva = rva_arg(args).map_err(|e| format!("piece or rva: {e}"))?;
                let holding = contents.pieces().holding(rva);
                holding.ok_or_else(|| format!("{} is in no function", hex(rva)))?
            }
        };
        let (limit, offset) = limits(args);
        let image = PeImage::from_file_bytes(&self.exe_bytes).map_err(|e| e.to_string())?;
        let page = contents
            .page(&image, piece, (offset, limit), &self.book)
            .ok_or_else(|| format!("there is no piece {piece}"))?;
        let mut out = json!({
            "piece": piece,
            "functions": page.line.functions,
            "offset": offset,
            "legend": PAGE_LEGEND,
            "warning": contents.pieces().joined.warning(),
            "page": page.to_string(),
        });
        if contents.pieces().linked == LinkKind::Plain {
            out["order"] = json!(PLAIN_ORDER);
        }
        Ok(out)
    }

    /// Names for many functions, each through the checks of `propose_name`, saved once. A name
    /// below [`NAME_FROM`] becomes a description.
    pub(crate) fn propose_names(&mut self, args: &Value) -> Result<Value, String> {
        let names = args
            .get("names")
            .and_then(Value::as_array)
            .ok_or("names (a list) is required")?;
        if names.is_empty() || names.len() > MAX_NAMES {
            return Err(format!("give 1 to {MAX_NAMES} names"));
        }
        let mut book = self.book.clone();
        let results: Vec<Value> = names
            .iter()
            .map(|one| {
                let answer = self.name_or_describe(&mut book, one);
                let mut answer = answer.unwrap_or_else(|e| json!({ "error": e }));
                answer["rva"] = one["rva"].clone();
                answer
            })
            .collect();
        self.save(book)?;
        Ok(json!({ "results": results }))
    }

    fn name_or_describe(&self, book: &mut NameBook, args: &Value) -> Result<Value, String> {
        let proposal = self.proposal(args)?;
        let (rva, confidence) = (proposal.rva.0, proposal.confidence);
        if f64::from(confidence) >= NAME_FROM {
            let outcome = book.offer(proposal);
            if outcome != Offer::Kept {
                book.descriptions.remove(&rva);
            }
            return Ok(json!({ "outcome": outcome }));
        }
        let named = book.names.get(&rva).is_some_and(|n| !n.needs_meaning());
        let old = book.descriptions.get(&rva);
        if named || old.is_some_and(|d| d.confidence > confidence) {
            return Ok(json!({ "outcome": Offer::Kept }));
        }
        let text = match proposal.notes.first() {
            Some(why) => format!("{}: {why}", proposal.name),
            None => proposal.name,
        };
        book.descriptions
            .insert(rva, Description { text, confidence });
        Ok(json!({ "outcome": "described" }))
    }
}

/// The tools of this module.
pub(crate) fn tools(rva: &Value, limit: &Value) -> Value {
    let offset = json!({ "type": "integer", "minimum": 0 });
    json!([
        {
            "name": "list_pieces",
            "description": "The program cut back into its source files, one line per piece: its rare texts, classes, names, system functions and the pieces it works with. Read all lines (or filter with query) to find the piece for a feature, then open the best three with piece_context. Says so when the program does not suit this.",
            "inputSchema": { "type": "object", "properties": {
                "query": { "type": "string", "description": "Words that must all be in a piece's texts, names or system functions" },
                "all": { "type": "boolean", "description": "Also pieces that have no text, name or system function" },
                "limit": limit,
                "offset": offset
            } }
        },
        {
            "name": "piece_context",
            "description": "Everything about one piece in compact form: its functions in file order with names, callers, calls, texts, class-table slots and the members they read and write, and the pieces around it. Read it whole, then name its functions together with propose_names.",
            "inputSchema": { "type": "object", "properties": {
                "piece": { "type": "integer", "minimum": 0 },
                "rva": rva,
                "limit": limit,
                "offset": offset
            } }
        },
        {
            "name": "propose_names",
            "description": "Names for many functions at once, by the rules of propose_name. From confidence 0.8 a name is kept as an AI proposal; below that it is kept as a description of the function and never used as a name. Without texts or known names that prove them, class names are guesses: give those less than 0.8.",
            "inputSchema": { "type": "object", "properties": {
                "names": { "type": "array", "minItems": 1, "maxItems": MAX_NAMES, "items": { "type": "object", "properties": {
                    "rva": rva,
                    "name": { "type": "string", "description": "Like Ped::SetHealth or SpawnVehicle" },
                    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
                    "reasoning": { "type": "string", "description": "What it does, or which context supports the name" }
                }, "required": ["rva", "name", "confidence"] } }
            }, "required": ["names"] }
        }
    ])
}
