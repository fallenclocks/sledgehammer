//! What kind of text a text is.

/// Extensions of source files that compilers leave in texts.
const SOURCE: [&str; 9] = ["c", "cc", "cpp", "cxx", "h", "hpp", "hh", "inl", "ipp"];
/// Those of headers.
const HEADER: [&str; 5] = ["h", "hpp", "hh", "inl", "ipp"];

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_identifier(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && text.chars().all(is_word)
}

/// Splits `unit.cpp:120` into the file and its line.
pub(super) fn file_and_line(text: &str) -> (&str, Option<u32>) {
    match text.rsplit_once(':') {
        Some((path, line)) if line.bytes().all(|b| b.is_ascii_digit()) => match line.parse() {
            Ok(line) => (path, Some(line)),
            Err(_) => (text, None),
        },
        _ => (text, None),
    }
}

fn extension(text: &str) -> Option<&str> {
    let (stem, extension) = file_and_line(text).0.rsplit_once('.')?;
    (!stem.is_empty()).then_some(extension)
}

/// The path of a source file, with or without a line.
pub(super) fn is_source_file(text: &str) -> bool {
    !text.contains('%')
        && extension(text).is_some_and(|e| SOURCE.iter().any(|s| s.eq_ignore_ascii_case(e)))
}

/// The path of a header.
pub(super) fn is_header(text: &str) -> bool {
    extension(text).is_some_and(|e| HEADER.iter().any(|h| h.eq_ignore_ascii_case(e)))
}

/// The condition of an assertion, as the source has it.
pub(super) fn is_condition(text: &str) -> bool {
    let calls = text
        .char_indices()
        .any(|(i, c)| c == '(' && text[..i].ends_with(is_word));
    let signs = [
        "==", "!=", "<=", ">=", "&&", "||", "->", " < ", " > ", "nullptr", "NULL",
    ];
    calls || text.starts_with('!') || signs.iter().any(|sign| text.contains(sign))
}

/// A text with places for values in it: `%d`, `%-5s`, `{}` or `{0:x}`.
pub(super) fn is_format(text: &str) -> bool {
    let printf = text.replace("%%", "").split('%').skip(1).any(|after| {
        let kind =
            after.trim_start_matches(|c: char| c.is_ascii_digit() || "-+ #.*lhzjtILw".contains(c));
        kind.starts_with(|c| "diouxXcCpneEfFgGaAsS".contains(c))
    });
    printf
        || text.split('{').skip(1).any(|after| {
            let inside = after.split(':').next().unwrap_or("");
            after.contains('}')
                && inside
                    .split('}')
                    .next()
                    .unwrap_or("")
                    .bytes()
                    .all(|b| b.is_ascii_digit())
        })
}

/// Cuts out everything between `<` and `>`, except in `operator<` and the like.
fn without_templates(text: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for c in text.chars() {
        match c {
            '<' if !out.ends_with("operator") => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// The function that a text names, when the text is what `__FUNCTION__`, `__func__` or
/// `__FUNCSIG__` give: `Player::Heal`, or `void __cdecl Player::Heal(int)`.
pub(super) fn function_name(text: &str) -> Option<String> {
    if text.contains(['%', '"', '\n']) || text.contains("lambda") {
        return None;
    }
    let plain = without_templates(text);
    let head = match plain.find('(') {
        // A signature: the name is the last word before the arguments.
        Some(open) => {
            let (before, name) = plain[..open].trim_end().rsplit_once([' ', '*', '&'])?;
            if !before.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                return None;
            }
            name.to_owned()
        }
        None => plain,
    };
    head.split("::")
        .all(|part| is_identifier(part.strip_prefix('~').unwrap_or(part)))
        .then_some(head)
}

/// Is the name made of several words, or does it have a class in front? One plain word may
/// also be the topic of a message.
pub(super) fn is_compound(name: &str) -> bool {
    let b = name.as_bytes();
    name.contains("::")
        || name.trim_matches('_').contains('_')
        || b.windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_told_apart_by_their_shape() {
        assert!(is_source_file(r"..\src\unit.cpp") && is_source_file("unit.cpp:120"));
        assert!(!is_source_file("unit.txt") && !is_source_file("%s.cpp"));
        assert!(is_header("a/unit.HPP") && is_header("unit.h:7") && !is_header("unit.cpp"));
        assert_eq!(file_and_line("unit.cpp:120"), ("unit.cpp", Some(120)));
        assert_eq!(file_and_line(r"C:\unit.cpp"), (r"C:\unit.cpp", None));
        assert!(is_condition("count > 0") && is_condition("IsOpen(f)") && is_condition("!done"));
        assert!(!is_condition("no more units"));
        for yes in ["%d units", "%-5.1f%%", "%llu", "{} gold", "{0:x}", "%s"] {
            assert!(is_format(yes), "{yes}");
        }
        for no in ["100%", "100%% sure", "{ x }", "units", "{"] {
            assert!(!is_format(no), "{no}");
        }
    }

    #[test]
    fn a_function_name_is_read_from_every_form() {
        let name = |t| function_name(t);
        assert_eq!(name("Unit::Heal").as_deref(), Some("Unit::Heal"));
        assert_eq!(
            name("void __cdecl Unit::Heal(const class List<int> &)").as_deref(),
            Some("Unit::Heal")
        );
        assert_eq!(name("Pool<Unit>::~Pool").as_deref(), Some("Pool::~Pool"));
        for no in [
            "Heal the unit",
            "count(x)",
            "%s::%d",
            "Unit::Heal::<lambda_1>::operator ()",
            "",
        ] {
            assert_eq!(name(no), None, "{no}");
        }
        assert!(is_compound("HealUnit") && is_compound("heal_unit") && is_compound("Unit::Heal"));
        assert!(!is_compound("heal") && !is_compound("HTTP") && !is_compound("_heal"));
    }
}
