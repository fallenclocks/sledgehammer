//! `member_users`: who else reads or writes the member that an instruction uses.

use serde_json::{json, Value};
use sledgehammer_index::classes::{Classes, Question};
use sledgehammer_scan::PeImage;

use super::{parse_rva_value, GoalWorkspace};

/// Functions in one answer, unless the caller asks for another number.
const DEFAULT_USERS: usize = 40;

impl GoalWorkspace {
    /// Answers for the instruction `insn_rva`, or for `offset` in the function `function_rva`.
    /// The first call reads the whole program, which takes seconds to minutes. Later calls
    /// answer from memory.
    ///
    /// # Errors
    /// Without an EXE, for arguments that name no member, and for programs that the method
    /// does not suit.
    pub fn member_users(&self, args: &Value) -> Result<Value, String> {
        let rva = |key: &str| match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => parse_rva_value(v)
                .map(Some)
                .ok_or(format!("{key} must be an RVA such as \"0x14200\"")),
        };
        let question = match (rva("insn_rva")?, rva("function_rva")?, rva("offset")?) {
            (Some(at), None, None) => Question::At(at),
            (None, Some(function), Some(offset)) => Question::Member {
                function,
                offset: offset.into(),
            },
            _ => {
                return Err(
                    "member_users needs either 'insn_rva', or 'function_rva' and 'offset'".into(),
                )
            }
        };
        let limit = args.get("limit").and_then(Value::as_u64);
        let limit = limit.map_or(DEFAULT_USERS, |n| n.clamp(1, 200) as usize);
        let bytes = self
            .exe_bytes
            .as_deref()
            .ok_or("member_users needs the game's EXE (--exe)")?;
        let classes = self.classes.get_or_init(|| {
            let image = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
            let mut classes = Classes::find(&image)?;
            if self.redact {
                classes.forget_names();
            }
            Ok(classes)
        });
        let mut answer = classes.as_ref().map_err(Clone::clone)?.member(question)?;
        let total = answer.users.len();
        answer.users.truncate(limit);
        let mut answer = serde_json::to_value(answer).map_err(|e| e.to_string())?;
        answer["users_total"] = json!(total);
        Ok(answer)
    }
}
