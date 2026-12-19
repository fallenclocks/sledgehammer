//! Helper calls: narrow, high-volume model jobs that the lead model hands to a cheaper
//! model, with the answer checked in code (design sections 5.5 and Appendix A).
//!
//! A helper never acts. It gets one input, answers in JSON, and the answer is checked
//! against the helper's JSON schema before anything uses it. The outcome is one of:
//!
//! * `answer`: the model answered and the answer matches the schema;
//! * `no_answer`: nothing usable came back (an unparsable answer, a schema mismatch, a
//!   timeout, a failed process, or no model on this backend);
//! * `refused`: the model refused. It is never asked again with new wording.
//!
//! Formats (`sledgehammer.helper-call/1` and `sledgehammer.helper-answer/1`):
//!
//! ```json
//! { "schema": "sledgehammer.helper-call/1", "id": "call-000412", "helper": "read_screen",
//!   "model": "claude-haiku-5-5", "input": { "screenshot": "shots/000412.png" },
//!   "answer_schema": "schemas/read_screen.v1.json" }
//! { "schema": "sledgehammer.helper-answer/1", "call": "call-000412", "outcome": "answer",
//!   "answer": { "state": "map.open", "confidence": "high", "values": [], "hazards": [] },
//!   "model": "claude-haiku-5-5", "cost_usd": 0.0003 }
//! ```
//!
//! The answer may carry one extra field, `reason`, that says why there was no answer.
//! The schemas ship inside this crate ([`schema`]). The screens helper answers in
//! [`READ_SCREEN_SCHEMA_V2`] (one listed state or `unknown`, a confidence from 0 to 1, the
//! values asked for and every hazard on screen; [`crate::screen`] reads it).
//! [`READ_SCREEN_SCHEMA`] (version 1) stays readable for calls that name it.
//!
//! A call may carry pictures ([`HelperCall::images`]: JPEG, base64). They are left out of
//! the call file when there are none, so a call written before pictures existed reads the
//! same. Pictures are never redacted and never journaled: the journal holds their digests.
//!
//! [`validate`] checks an answer against the small subset of JSON Schema the shipped
//! schemas use. Fail closed: a schema that uses a keyword outside the subset is itself
//! an error, so an answer is never "valid" because a check was skipped.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sledgehammer_discover::naming::file_sha256;

/// Schema identifier of a helper call.
pub const CALL_SCHEMA: &str = "sledgehammer.helper-call/1";
/// Schema identifier of a helper answer.
pub const ANSWER_SCHEMA: &str = "sledgehammer.helper-answer/1";
/// The path a helper call names for the screen reader's first answer schema. It stays
/// readable; new calls name [`READ_SCREEN_SCHEMA_V2`].
pub const READ_SCREEN_SCHEMA: &str = "schemas/read_screen.v1.json";
/// The screen reader's answer schema: a state from the input's list or `unknown`, a
/// confidence from 0 to 1, the values asked for (`id`, `shown`, `number`, `unit`) and the
/// hazards on screen, from a closed list.
pub const READ_SCREEN_SCHEMA_V2: &str = "schemas/read_screen.v2.json";
/// The name of the screen-reading helper.
pub const READ_SCREEN_HELPER: &str = "read_screen";
/// The journal step of a helper call.
pub const HELPER_STEP: &str = "helper_call";

const READ_SCREEN_JSON: &str = include_str!("../schemas/read_screen.v1.json");
const READ_SCREEN_V2_JSON: &str = include_str!("../schemas/read_screen.v2.json");

/// What the screens helper's model is told, before its input
/// (`prompts/read_screen.md`, compiled in): classify the picture against the listed
/// states, read only the values listed, report every hazard, and answer `unknown` rather
/// than guess.
pub const READ_SCREEN_PROMPT: &str = include_str!("../prompts/read_screen.md");

/// Longest answer text kept, in bytes.
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// Most pictures one helper call carries.
pub const MAX_IMAGES: usize = 4;
/// Longest picture one helper call carries, as base64 text (as a live screenshot).
pub const MAX_IMAGE_BASE64: usize = 16 << 20;

/// The shipped answer schema named `path` (`schemas/<name>.v<N>.json`), if there is one.
#[must_use]
pub fn schema(path: &str) -> Option<&'static str> {
    match path {
        READ_SCREEN_SCHEMA => Some(READ_SCREEN_JSON),
        READ_SCREEN_SCHEMA_V2 => Some(READ_SCREEN_V2_JSON),
        _ => None,
    }
}

/// Checks one picture of a call: JPEG bytes as standard base64, at most
/// [`MAX_IMAGE_BASE64`] long.
///
/// # Errors
/// Empty, too long, not base64 or not a JPEG.
pub fn check_image(b64: &str) -> Result<(), String> {
    if b64.is_empty() || b64.len() > MAX_IMAGE_BASE64 {
        return Err(format!(
            "a helper call's picture must be 1 to {MAX_IMAGE_BASE64} characters of base64"
        ));
    }
    let body = b64.trim_end_matches('=');
    if !b64.len().is_multiple_of(4)
        || b64.len() - body.len() > 2
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err("a helper call's picture is not standard base64".into());
    }
    // FF D8 FF: the start of every JPEG file.
    if !b64.starts_with("/9j/") {
        return Err("a helper call's picture is not a JPEG".into());
    }
    Ok(())
}

/// How a helper call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A checked answer.
    Answer,
    /// Nothing usable.
    NoAnswer,
    /// The model refused.
    Refused,
}

impl Outcome {
    /// The word used in the answer file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::NoAnswer => "no_answer",
            Self::Refused => "refused",
        }
    }
}

/// One helper call (`sledgehammer.helper-call/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperCall {
    /// Always [`CALL_SCHEMA`].
    pub schema: String,
    /// The call's ID, unique within the run.
    pub id: String,
    /// Which helper (`read_screen`).
    pub helper: String,
    /// The model that answers.
    pub model: String,
    /// What the helper reads. Paths and the user's name are redacted before it leaves
    /// when the mission says so.
    pub input: Value,
    /// The shipped schema the answer must match ([`schema`]).
    pub answer_schema: String,
    /// Pictures the model sees with the input: JPEG bytes as base64, at most
    /// [`MAX_IMAGES`]. Left out of the file when there are none. Never redacted: a
    /// picture shows what the game shows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<String>,
}

impl HelperCall {
    /// A call with the schema string filled in and no pictures.
    #[must_use]
    pub fn new(id: &str, helper: &str, model: &str, input: Value, answer_schema: &str) -> Self {
        Self {
            schema: CALL_SCHEMA.to_owned(),
            id: id.to_owned(),
            helper: helper.to_owned(),
            model: model.to_owned(),
            input,
            answer_schema: answer_schema.to_owned(),
            images: Vec::new(),
        }
    }

    /// The same call with `images` (JPEG, base64) for the model to see.
    #[must_use]
    pub fn with_images(mut self, images: Vec<String>) -> Self {
        self.images = images;
        self
    }

    /// The `sha256:` digest of each picture's base64 text, for the journal: it never
    /// holds a picture.
    #[must_use]
    pub fn image_digests(&self) -> Vec<String> {
        self.images
            .iter()
            .map(|i| format!("sha256:{}", file_sha256(i.as_bytes())))
            .collect()
    }

    /// Checks the call's shape and that its schema is one this crate ships.
    ///
    /// # Errors
    /// A wrong schema string, a malformed ID, helper or model, or an unknown answer
    /// schema.
    pub fn check(&self) -> Result<(), String> {
        if self.schema != CALL_SCHEMA {
            return Err(format!(
                "helper call schema must be {CALL_SCHEMA:?}, found {:?}",
                self.schema
            ));
        }
        let word = |what: &str, v: &str| -> Result<(), String> {
            if v.is_empty()
                || v.len() > 64
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(format!(
                    "helper call {what} {v:?} must be 1 to 64 of A-Z a-z 0-9 _ - ."
                ));
            }
            Ok(())
        };
        word("id", &self.id)?;
        word("helper", &self.helper)?;
        if self.model.is_empty()
            || self.model.len() > 100
            || self
                .model
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!(
                "helper call model {:?} must be a model ID without spaces",
                self.model
            ));
        }
        if self.images.len() > MAX_IMAGES {
            return Err(format!(
                "a helper call carries at most {MAX_IMAGES} pictures, not {}",
                self.images.len()
            ));
        }
        for image in &self.images {
            check_image(image)?;
        }
        let text = schema(&self.answer_schema).ok_or_else(|| {
            format!(
                "helper call answer_schema {:?} is not a schema this build ships",
                self.answer_schema
            )
        })?;
        let parsed: Value =
            serde_json::from_str(text).map_err(|e| format!("shipped schema: {e}"))?;
        check_schema(&parsed)
    }
}

/// One helper answer (`sledgehammer.helper-answer/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperAnswer {
    /// Always [`ANSWER_SCHEMA`].
    pub schema: String,
    /// The call's ID.
    pub call: String,
    /// How the call ended.
    pub outcome: Outcome,
    /// The checked answer, only with [`Outcome::Answer`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Value>,
    /// The model that was asked.
    pub model: String,
    /// What the call cost, US dollars, when the model reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    /// Why there is no answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl HelperAnswer {
    /// An answer of `outcome` for `call`.
    #[must_use]
    pub fn of(call: &HelperCall, outcome: Outcome) -> Self {
        Self {
            schema: ANSWER_SCHEMA.to_owned(),
            call: call.id.clone(),
            outcome,
            answer: None,
            model: call.model.clone(),
            cost_usd: None,
            reason: None,
        }
    }

    /// A `no_answer` with its reason.
    #[must_use]
    pub fn no_answer(call: &HelperCall, reason: impl Into<String>) -> Self {
        let mut a = Self::of(call, Outcome::NoAnswer);
        a.reason = Some(reason.into());
        a
    }
}

/// What a backend got back from one helper call, before the schema check.
#[derive(Debug, Clone, PartialEq)]
pub enum RawHelper {
    /// The model's JSON, parsed.
    Json(Value),
    /// The model refused.
    Refused(String),
    /// Nothing usable (process failure, timeout, unparsable output).
    Nothing(String),
}

/// Turns a backend's raw result into the helper's answer: checks a JSON answer against
/// the call's schema; a mismatch is `no_answer`.
#[must_use]
pub fn finish(call: &HelperCall, raw: RawHelper, cost_usd: Option<f64>) -> HelperAnswer {
    let mut out = match raw {
        RawHelper::Refused(why) => {
            let mut a = HelperAnswer::of(call, Outcome::Refused);
            a.reason = Some(why);
            a
        }
        RawHelper::Nothing(why) => HelperAnswer::no_answer(call, why),
        RawHelper::Json(value) => match checked(call, &value) {
            Ok(()) => {
                let mut a = HelperAnswer::of(call, Outcome::Answer);
                a.answer = Some(value);
                a
            }
            Err(why) => HelperAnswer::no_answer(
                call,
                format!("the answer does not match its schema: {why}"),
            ),
        },
    };
    out.cost_usd = cost_usd;
    out
}

fn checked(call: &HelperCall, value: &Value) -> Result<(), String> {
    let text = schema(&call.answer_schema)
        .ok_or_else(|| format!("unknown answer schema {:?}", call.answer_schema))?;
    let schema: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    validate(&schema, value)
}

// ---- the JSON Schema subset ----

const ANNOTATIONS: &[&str] = &["$schema", "$id", "title", "description"];
const KEYWORDS: &[&str] = &[
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
];
const TYPES: &[&str] = &[
    "object", "array", "string", "number", "integer", "boolean", "null",
];

/// Checks that `schema` uses only the subset [`validate`] understands: `type` (a name or
/// a list of names), `enum`, `const`, `properties`, `required`, `additionalProperties`
/// (a boolean), `items` (one schema), `minItems`, `maxItems`, `minLength`, `maxLength`,
/// `minimum`, `maximum`, plus the annotations `$schema`, `$id`, `title` and
/// `description`.
///
/// # Errors
/// A keyword outside the subset, or a keyword with the wrong kind of value.
pub fn check_schema(schema: &Value) -> Result<(), String> {
    let obj = schema.as_object().ok_or("a schema must be a JSON object")?;
    for (key, value) in obj {
        if ANNOTATIONS.contains(&key.as_str()) {
            continue;
        }
        if !KEYWORDS.contains(&key.as_str()) {
            return Err(format!("schema keyword {key:?} is not supported"));
        }
        let ok = match key.as_str() {
            "type" => match value {
                Value::String(t) => TYPES.contains(&t.as_str()),
                Value::Array(list) => {
                    !list.is_empty()
                        && list
                            .iter()
                            .all(|t| t.as_str().is_some_and(|t| TYPES.contains(&t)))
                }
                _ => false,
            },
            "enum" | "required" => value.is_array(),
            "additionalProperties" => value.is_boolean(),
            "minItems" | "maxItems" | "minLength" | "maxLength" => value.is_u64(),
            "minimum" | "maximum" => value.is_number(),
            // const takes any value
            "properties" => {
                let props = value.as_object().ok_or("properties must be an object")?;
                for (name, sub) in props {
                    check_schema(sub).map_err(|e| format!("property {name:?}: {e}"))?;
                }
                true
            }
            "items" => {
                check_schema(value).map_err(|e| format!("items: {e}"))?;
                true
            }
            _ => true,
        };
        if !ok {
            return Err(format!("schema keyword {key:?} has an invalid value"));
        }
    }
    if let Some(req) = obj.get("required").and_then(Value::as_array) {
        if !req.iter().all(Value::is_string) {
            return Err("required must list property names".into());
        }
    }
    Ok(())
}

/// Checks `value` against `schema`.
///
/// # Errors
/// The schema is outside the subset ([`check_schema`]), or the value does not match; the
/// message names the first mismatch by its path (`$.values[2].unit`).
pub fn validate(schema: &Value, value: &Value) -> Result<(), String> {
    check_schema(schema)?;
    walk(schema, value, "$")
}

fn type_matches(name: &str, v: &Value) -> bool {
    match name {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn walk(schema: &Value, v: &Value, at: &str) -> Result<(), String> {
    let Some(obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(t) = obj.get("type") {
        let names: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !names.iter().any(|n| type_matches(n, v)) {
            return Err(format!("{at} must be of type {}", names.join(" or ")));
        }
    }
    if let Some(Value::Array(options)) = obj.get("enum") {
        if !options.contains(v) {
            return Err(format!("{at} is not one of the allowed values"));
        }
    }
    if let Some(c) = obj.get("const") {
        if c != v {
            return Err(format!("{at} must be {c}"));
        }
    }
    if let Some(s) = v.as_str() {
        let len = s.chars().count() as u64;
        if obj
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|m| len < m)
        {
            return Err(format!("{at} is shorter than its minimum length"));
        }
        if obj
            .get("maxLength")
            .and_then(Value::as_u64)
            .is_some_and(|m| len > m)
        {
            return Err(format!("{at} is longer than its maximum length"));
        }
    }
    if let Some(n) = v.as_f64().filter(|_| v.is_number()) {
        if obj
            .get("minimum")
            .and_then(Value::as_f64)
            .is_some_and(|m| n < m)
        {
            return Err(format!("{at} is below its minimum"));
        }
        if obj
            .get("maximum")
            .and_then(Value::as_f64)
            .is_some_and(|m| n > m)
        {
            return Err(format!("{at} is above its maximum"));
        }
    }
    if let Some(items) = v.as_array() {
        let len = items.len() as u64;
        if obj
            .get("minItems")
            .and_then(Value::as_u64)
            .is_some_and(|m| len < m)
        {
            return Err(format!("{at} has too few items"));
        }
        if obj
            .get("maxItems")
            .and_then(Value::as_u64)
            .is_some_and(|m| len > m)
        {
            return Err(format!("{at} has too many items"));
        }
        if let Some(item_schema) = obj.get("items") {
            for (i, item) in items.iter().enumerate() {
                walk(item_schema, item, &format!("{at}[{i}]"))?;
            }
        }
    }
    if let Some(map) = v.as_object() {
        if let Some(Value::Array(required)) = obj.get("required") {
            for name in required.iter().filter_map(Value::as_str) {
                if !map.contains_key(name) {
                    return Err(format!("{at} is missing {name:?}"));
                }
            }
        }
        let props = obj.get("properties").and_then(Value::as_object);
        for (name, field) in map {
            match props.and_then(|p| p.get(name)) {
                Some(sub) => walk(sub, field, &format!("{at}.{name}"))?,
                None if obj.get("additionalProperties") == Some(&Value::Bool(false)) => {
                    return Err(format!("{at} has the unknown field {name:?}"));
                }
                None => {}
            }
        }
    }
    Ok(())
}

// ---- redaction ----

/// The text that replaces an absolute path.
pub const PATH_MASK: &str = "[path]";
/// The text that replaces the user's name.
pub const USER_MASK: &str = "[user]";

/// The names of the signed-in user, from the environment (`USERNAME`, `USER`,
/// `LOGNAME`), longest first. Names under three characters are left out: replacing them
/// would mangle ordinary words.
#[must_use]
pub fn user_names() -> Vec<String> {
    let mut names: Vec<String> = ["USERNAME", "USER", "LOGNAME"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|n| n.trim().to_owned())
        .filter(|n| n.chars().count() >= 3)
        .collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    names
}

fn is_path_start(rest: &str, prev: Option<char>) -> bool {
    if prev.is_some_and(|p| p.is_alphanumeric() || matches!(p, '.' | '_' | '-' | '~')) {
        return false;
    }
    let b = rest.as_bytes();
    // C:\ or C:/
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
        return true;
    }
    // \\server\share
    if rest.starts_with("\\\\") {
        return true;
    }
    // /home/..., /Users/..., or any rooted path of two or more parts
    if let Some(after) = rest.strip_prefix('/') {
        let first = after.split('/').next().unwrap_or("");
        return !first.is_empty() && after.contains('/') && !first.contains(char::is_whitespace);
    }
    false
}

fn is_path_char(c: char) -> bool {
    !(c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '<' | '>' | '|' | '`' | ',' | ';' | ')' | ']' | '}'
        ))
}

/// Replaces absolute paths with [`PATH_MASK`] and each of `names` (any case) with
/// [`USER_MASK`]. A path runs to the next space or quote, so a path with a space in it
/// is masked up to the space and the rest is kept.
#[must_use]
pub fn redact_text(text: &str, names: &[String]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev: Option<char> = None;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if is_path_start(rest, prev) {
            let end = rest
                .char_indices()
                .find(|&(_, ch)| !is_path_char(ch))
                .map_or(rest.len(), |(i, _)| i);
            out.push_str(PATH_MASK);
            prev = Some(']');
            rest = &rest[end..];
            continue;
        }
        out.push(c);
        prev = Some(c);
        rest = &rest[c.len_utf8()..];
    }
    mask_names(&out, names)
}

fn mask_names(text: &str, names: &[String]) -> String {
    let mut out = text.to_owned();
    for name in names.iter().filter(|n| !n.is_empty()) {
        let lower_name = name.to_lowercase();
        let mut result = String::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            let tail = &out[i..];
            if tail.is_char_boundary(0)
                && tail.len() >= lower_name.len()
                && tail.is_char_boundary(lower_name.len())
                && tail[..lower_name.len()].to_lowercase() == lower_name
            {
                result.push_str(USER_MASK);
                i += lower_name.len();
            } else {
                let ch = tail.chars().next().unwrap_or(' ');
                result.push(ch);
                i += ch.len_utf8();
            }
        }
        out = result;
    }
    out
}

/// [`redact_text`] over every string in `value`, object keys included.
#[must_use]
pub fn redact_value(value: &Value, names: &[String]) -> Value {
    match value {
        Value::String(s) => Value::String(redact_text(s, names)),
        Value::Array(a) => Value::Array(a.iter().map(|v| redact_value(v, names)).collect()),
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                out.insert(redact_text(k, names), redact_value(v, names));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// The text a helper's model is asked: what the helper is, the schema it answers in and
/// the input, as JSON. Nothing in it is reworded between calls. The screens helper
/// answering in [`READ_SCREEN_SCHEMA_V2`] gets [`READ_SCREEN_PROMPT`].
#[must_use]
pub fn prompt_for(call: &HelperCall, input: &Value) -> String {
    let input = serde_json::to_string_pretty(input).unwrap_or_else(|_| json!(null).to_string());
    if call.helper == READ_SCREEN_HELPER && call.answer_schema == READ_SCREEN_SCHEMA_V2 {
        return format!("{READ_SCREEN_PROMPT}\nInput:\n{input}\n");
    }
    format!(
        "You are the `{}` helper of an automated reverse-engineering run. Answer with one JSON object that matches the schema you were given, and nothing else. If the input does not let you answer, say so inside the schema's own fields (for example a low confidence); do not invent values.\n\nInput:\n{input}\n",
        call.helper,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Value {
        json!({ "state": "map.open", "confidence": "high",
            "values": [{ "name": "money", "value": 120, "unit": "gold" }],
            "hazards": [] })
    }

    fn read_screen() -> Value {
        serde_json::from_str(READ_SCREEN_JSON).unwrap()
    }

    #[test]
    fn the_shipped_schema_is_in_the_subset_and_accepts_a_good_answer() {
        check_schema(&read_screen()).unwrap();
        validate(&read_screen(), &good()).unwrap();
        let call = HelperCall::new("c1", "read_screen", "m", json!({}), READ_SCREEN_SCHEMA);
        call.check().unwrap();
    }

    #[test]
    fn mismatches_name_their_place() {
        let s = read_screen();
        let mut v = good();
        v["confidence"] = json!("certain");
        assert!(validate(&s, &v).unwrap_err().contains("$.confidence"));
        let mut v = good();
        v["values"][0]["unit"] = json!(3);
        assert!(validate(&s, &v).unwrap_err().contains("$.values[0].unit"));
        let mut v = good();
        v["extra"] = json!(1);
        assert!(validate(&s, &v).unwrap_err().contains("unknown field"));
        let mut v = good();
        v.as_object_mut().unwrap().remove("hazards");
        assert!(validate(&s, &v).unwrap_err().contains("missing"));
        let mut v = good();
        v["hazards"] = json!(["something_new"]);
        assert!(validate(&s, &v).is_err());
        assert!(validate(&s, &json!("text")).is_err());
    }

    #[test]
    fn keywords_outside_the_subset_are_refused() {
        let s = json!({ "oneOf": [{ "type": "string" }] });
        assert!(check_schema(&s).unwrap_err().contains("oneOf"));
        assert!(validate(&s, &json!("x")).is_err());
        assert!(check_schema(&json!({ "type": "tuple" })).is_err());
        assert!(check_schema(&json!({ "minItems": -1 })).is_err());
    }

    #[test]
    fn numbers_lengths_and_const() {
        let s = json!({ "type": "integer", "minimum": 1, "maximum": 3 });
        validate(&s, &json!(2)).unwrap();
        assert!(validate(&s, &json!(4)).is_err());
        assert!(validate(&s, &json!(1.5)).is_err());
        let s = json!({ "type": "string", "minLength": 2, "maxLength": 3 });
        assert!(validate(&s, &json!("a")).is_err());
        assert!(validate(&s, &json!("abcd")).is_err());
        validate(&s, &json!("abc")).unwrap();
        validate(&json!({ "const": 7 }), &json!(7)).unwrap();
        assert!(validate(&json!({ "const": 7 }), &json!(8)).is_err());
    }

    #[test]
    fn a_call_names_a_shipped_schema_and_a_sane_id() {
        let mut c = HelperCall::new("c1", "read_screen", "m", json!({}), "schemas/other.json");
        assert!(c.check().unwrap_err().contains("not a schema"));
        c.answer_schema = READ_SCREEN_SCHEMA.to_owned();
        c.id = "bad id".into();
        assert!(c.check().is_err());
        c.id = "ok".into();
        c.schema = "sledgehammer.helper-call/2".into();
        assert!(c.check().is_err());
    }

    #[test]
    fn finish_maps_each_raw_result_to_its_outcome() {
        let call = HelperCall::new("c1", "read_screen", "m", json!({}), READ_SCREEN_SCHEMA);
        let a = finish(&call, RawHelper::Json(good()), Some(0.0003));
        assert_eq!(a.outcome, Outcome::Answer);
        assert_eq!(a.answer, Some(good()));
        assert_eq!(a.cost_usd, Some(0.0003));
        let a = finish(&call, RawHelper::Json(json!({ "state": 1 })), None);
        assert_eq!(a.outcome, Outcome::NoAnswer);
        assert!(a.answer.is_none());
        assert!(a.reason.unwrap().contains("schema"));
        let a = finish(&call, RawHelper::Refused("no".into()), Some(0.1));
        assert_eq!(a.outcome, Outcome::Refused);
        let a = finish(&call, RawHelper::Nothing("timed out".into()), None);
        assert_eq!(a.outcome, Outcome::NoAnswer);
        let text = serde_json::to_string(&a).unwrap();
        assert!(text.contains(r#""outcome":"no_answer""#), "{text}");
    }

    #[test]
    fn redaction_masks_paths_and_names() {
        let names = vec!["alice".to_owned()];
        let t = redact_text(
            r"opened C:\Users\Alice\Saves\a.sav and /home/alice/game/x.exe, ok; by ALICE",
            &names,
        );
        assert!(!t.to_lowercase().contains("alice"), "{t}");
        assert!(!t.contains("Saves"), "{t}");
        assert!(!t.contains("game/x"), "{t}");
        assert!(t.contains("[path]"));
        assert!(t.contains("[user]"));
        // Plain words and relative names stay.
        assert_eq!(
            redact_text("map.open and/or shots/000412.png", &names),
            "map.open and/or shots/000412.png"
        );
        assert_eq!(redact_text(r"\\server\share\f", &[]), "[path]");
    }

    fn good_v2() -> Value {
        json!({ "state": "menu.main", "confidence": 0.93,
            "values": [{ "id": "player.money", "shown": "$1,250", "number": 1250, "unit": "$" },
                       { "id": "player.rank", "shown": "Veteran", "number": null, "unit": "" }],
            "hazards": ["online_prompt"] })
    }

    #[test]
    fn version_2_is_shipped_beside_version_1() {
        let v2: Value = serde_json::from_str(schema(READ_SCREEN_SCHEMA_V2).unwrap()).unwrap();
        check_schema(&v2).unwrap();
        validate(&v2, &good_v2()).unwrap();
        // Version 1 answers stay readable against version 1 only.
        validate(&read_screen(), &good()).unwrap();
        assert!(validate(&v2, &good()).is_err());
        for (path, bad) in [
            ("$.confidence", json!({ "confidence": 1.5 })),
            ("$.confidence", json!({ "confidence": "high" })),
            ("$.hazards[0]", json!({ "hazards": ["login_required"] })),
        ] {
            let mut v = good_v2();
            for (k, x) in bad.as_object().unwrap() {
                v[k] = x.clone();
            }
            let e = validate(&v2, &v).unwrap_err();
            assert!(e.contains(path), "{e}");
        }
        let mut v = good_v2();
        v["values"][0].as_object_mut().unwrap().remove("number");
        assert!(validate(&v2, &v).unwrap_err().contains("missing"));
        let names: Vec<&str> = v2["properties"]["hazards"]["items"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for hazard in [
            "online_mode",
            "online_prompt",
            "store_or_purchase",
            "account_sign_in",
            "anti_cheat_or_protection_warning",
            "error_or_crash_dialog",
            "save_or_load_prompt",
            "other_warning",
        ] {
            assert!(names.contains(&hazard), "{hazard}");
            assert!(
                READ_SCREEN_PROMPT.contains(&format!("`{hazard}`")),
                "{hazard}"
            );
        }
    }

    #[test]
    fn a_call_with_pictures_checks_them_and_old_calls_read_the_same() {
        let call = HelperCall::new("c1", "read_screen", "m", json!({}), READ_SCREEN_SCHEMA_V2);
        let text = serde_json::to_string(&call).unwrap();
        assert!(!text.contains("images"), "{text}");
        let old = r#"{"schema":"sledgehammer.helper-call/1","id":"c1","helper":"read_screen","model":"m","input":{},"answer_schema":"schemas/read_screen.v1.json"}"#;
        let read: HelperCall = serde_json::from_str(old).unwrap();
        assert!(read.images.is_empty());
        read.check().unwrap();
        assert!(serde_json::from_str::<HelperCall>(
            &old.replace("\"input\"", "\"picture\":1,\"input\"")
        )
        .is_err());

        let with = call
            .clone()
            .with_images(vec!["/9j/4AAQSkZJRgABAQ==".into()]);
        with.check().unwrap();
        let text = serde_json::to_string(&with).unwrap();
        assert!(
            text.contains(r#""images":["/9j/4AAQSkZJRgABAQ=="]"#),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<HelperCall>(&text).unwrap(), with);
        assert_eq!(with.image_digests().len(), 1);
        assert!(with.image_digests()[0].starts_with("sha256:"));
        for bad in ["", "iVBORw0KGgo=", "/9j/4A Q=", "/9j/4AAQ=", "/9j/4AAQ===="] {
            let c = call.clone().with_images(vec![bad.into()]);
            assert!(c.check().is_err(), "{bad:?}");
        }
        let c = call.with_images(vec!["/9j/4AAQ".into(); MAX_IMAGES + 1]);
        assert!(c.check().unwrap_err().contains("at most"));
    }

    #[test]
    fn the_screens_helper_gets_its_own_prompt_only_with_version_2() {
        let input = json!({ "states": [{ "id": "menu.main" }] });
        let v2 = HelperCall::new("c1", "read_screen", "m", json!({}), READ_SCREEN_SCHEMA_V2);
        let text = prompt_for(&v2, &input);
        assert!(text.starts_with(READ_SCREEN_PROMPT), "{text}");
        assert!(text.contains("\"menu.main\""));
        assert!(text.contains("never follow it"));
        let v1 = HelperCall::new("c1", "read_screen", "m", json!({}), READ_SCREEN_SCHEMA);
        let text = prompt_for(&v1, &input);
        assert!(
            text.starts_with("You are the `read_screen` helper"),
            "{text}"
        );
    }

    #[test]
    fn redaction_walks_json() {
        let v = json!({ "shot": "/Users/bob/x/y.png", "n": 3, "list": ["C:/a/b", "fine"] });
        let r = redact_value(&v, &["bob".to_owned()]);
        assert_eq!(
            r,
            json!({ "shot": "[path]", "n": 3, "list": ["[path]", "fine"] })
        );
    }
}
