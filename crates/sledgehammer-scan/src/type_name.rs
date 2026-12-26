//! Reads the names that Microsoft's compiler stores for classes (`.?AV…@@`) into their parts.
//!
//! Most of a modern engine's names are templates, such as `.?AV?$Handler@VPlayer@game@@H@ui@@`.
//! [`TypeName::parse`] takes them apart, so that the classes, functions and numbers inside can be
//! used, and [`TypeName`]'s `Display` writes them the way a programmer would:
//! `ui::Handler<game::Player, int>`.
//!
//! The grammar is the one of Microsoft's decorated names, limited to what a type name can hold.
//! A name with anything else in it is refused as a whole.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Longest name read. The compiler replaces longer ones by a hash.
pub const MAX_NAME: usize = 4096;
/// Deepest nesting of types.
const MAX_DEPTH: usize = 256;
/// Most parts in one name. Short names can refer back to earlier parts and grow very large.
const MAX_PARTS: usize = 20_000;
/// Names and parameter types that later parts can refer back to.
const MAX_BACK: usize = 10;

/// What a named type was declared as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tag {
    /// `class`
    Class,
    /// `struct`
    Struct,
    /// `union`
    Union,
    /// `enum`
    Enum,
}

/// A class, structure, union or enumeration by its full name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeName {
    /// What it was declared as.
    pub tag: Tag,
    /// Its name with the namespaces and classes around it.
    pub path: Path,
}

/// A name with everything around it, outermost first.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path(pub Vec<Part>);

/// One step of a [`Path`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Part {
    /// A plain name.
    Name(String),
    /// A template with its arguments.
    Template(String, Vec<Arg>),
    /// A namespace without a name.
    Anonymous,
    /// The function that the rest of the path is declared in.
    Within(Box<Symbol>),
}

/// An argument of a template.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Arg {
    /// A type.
    Type(Type),
    /// A number, or the place of a member (`&Class::member`), which the compiler stores as one.
    Number(i64),
    /// A place of a member in a class with several parents.
    Numbers(Vec<i64>),
    /// The address of a function or variable.
    Address(Symbol),
    /// A function or variable by reference.
    Reference(Symbol),
    /// A template that is itself an argument.
    Template(Path),
}

/// A function or variable that a name mentions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Symbol {
    /// Its full name.
    pub path: Path,
    /// Its type, when the name tells it.
    pub of: Option<Type>,
}

/// How a type refers to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pointer {
    /// `*`
    Pointer,
    /// `&`
    Reference,
    /// `&&`
    Rvalue,
}

/// A type inside a name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Type {
    /// A class, structure, union or enumeration.
    Named(TypeName),
    /// A type of the language, such as `int`.
    Basic(&'static str),
    /// A type with `const` or `volatile`.
    Qualified(Box<Type>, Qualifiers),
    /// A pointer or a reference.
    Pointer(Pointer, Box<Type>),
    /// A pointer to a member of a class.
    Member(Path, Box<Type>),
    /// A function.
    Function(Box<Function>),
    /// An array with its dimensions.
    Array(Vec<i64>, Box<Type>),
}

/// `const` and `volatile`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Qualifiers {
    /// `const`
    pub constant: bool,
    /// `volatile`
    pub volatile: bool,
}

/// The type of a function.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Function {
    /// The result. Constructors have none.
    pub result: Option<Type>,
    /// The parameters.
    pub parameters: Vec<Type>,
    /// Whether more arguments can follow.
    pub variadic: bool,
    /// Whether it is declared `noexcept`.
    pub noexcept: bool,
    /// For a function of a class: what it does to its object.
    pub this: Qualifiers,
    /// For a function of a class: `&` or `&&`.
    pub reference: Option<Pointer>,
}

impl TypeName {
    /// Reads a name such as `.?AVPlayer@game@@`, as it stands in a type descriptor.
    #[must_use]
    pub fn parse(decorated: &str) -> Option<Self> {
        if decorated.len() > MAX_NAME || !decorated.is_ascii() {
            return None;
        }
        let mut p = Parser {
            rest: decorated.strip_prefix(".?A")?,
            names: Vec::new(),
            parameters: Vec::new(),
            parts: 0,
            depth: 0,
        };
        let name = p.named()?;
        p.rest.is_empty().then_some(name)
    }

    /// Calls `see` with this name and every named type inside it.
    pub fn visit<'a>(&'a self, see: &mut dyn FnMut(&'a Self)) {
        see(self);
        self.path.visit(see);
    }
}

impl Path {
    /// The name without what is around it. `None` for a namespace without a name.
    #[must_use]
    pub fn last(&self) -> Option<&str> {
        match self.0.last()? {
            Part::Name(n) | Part::Template(n, _) => Some(n),
            Part::Anonymous | Part::Within(_) => None,
        }
    }

    /// Whether a person chose the name and every name around it: no template, no function, and
    /// nothing that the compiler named itself, such as `<lambda_1>`.
    #[must_use]
    pub fn is_plain(&self) -> bool {
        self.0.iter().all(|p| match p {
            Part::Name(n) => !n.starts_with('<'),
            Part::Anonymous => true,
            Part::Template(..) | Part::Within(_) => false,
        })
    }

    /// Calls `see` with every named type inside the path.
    pub fn visit<'a>(&'a self, see: &mut dyn FnMut(&'a TypeName)) {
        for part in &self.0 {
            match part {
                Part::Template(_, args) => {
                    for arg in args {
                        match arg {
                            Arg::Type(t) => t.visit(see),
                            Arg::Address(s) | Arg::Reference(s) => s.visit(see),
                            Arg::Template(p) => p.visit(see),
                            Arg::Number(_) | Arg::Numbers(_) => {}
                        }
                    }
                }
                Part::Within(symbol) => symbol.visit(see),
                Part::Name(_) | Part::Anonymous => {}
            }
        }
    }
}

impl Symbol {
    fn visit<'a>(&'a self, see: &mut dyn FnMut(&'a TypeName)) {
        self.path.visit(see);
        if let Some(of) = &self.of {
            of.visit(see);
        }
    }
}

impl Type {
    /// Calls `see` with every named type in this one.
    pub fn visit<'a>(&'a self, see: &mut dyn FnMut(&'a TypeName)) {
        match self {
            Self::Named(n) => n.visit(see),
            Self::Basic(_) => {}
            Self::Qualified(t, _) | Self::Pointer(_, t) | Self::Array(_, t) => t.visit(see),
            Self::Member(class, t) => {
                class.visit(see);
                t.visit(see);
            }
            Self::Function(f) => {
                for t in f.result.iter().chain(&f.parameters) {
                    t.visit(see);
                }
            }
        }
    }

    /// The type behind pointers, references and `const`.
    #[must_use]
    pub fn target(&self) -> &Self {
        match self {
            Self::Qualified(t, _) | Self::Pointer(_, t) => t.target(),
            _ => self,
        }
    }

    fn with(self, q: Qualifiers) -> Self {
        match self {
            _ if q == Qualifiers::default() => self,
            Self::Qualified(t, old) => Self::Qualified(
                t,
                Qualifiers {
                    constant: q.constant || old.constant,
                    volatile: q.volatile || old.volatile,
                },
            ),
            _ => Self::Qualified(Box::new(self), q),
        }
    }

    /// Writes the type around `inner`, which is a name or a `*` that belongs to it.
    fn declare(&self, inner: &str) -> String {
        let spaced = |text: String| match inner.chars().next() {
            None => text,
            Some('[') => text + inner,
            Some(_) => text + " " + inner,
        };
        match self {
            Self::Named(n) => spaced(n.to_string()),
            Self::Basic(n) => spaced((*n).to_owned()),
            Self::Qualified(t, q) => match &**t {
                // `* const`: the word belongs to the pointer.
                Self::Pointer(..) | Self::Member(..) => {
                    let sep = if inner.is_empty() { "" } else { " " };
                    let words = q.to_string();
                    let (kind, to) = match &**t {
                        Self::Pointer(k, to) => (k.sign().to_owned(), to),
                        Self::Member(class, to) => (format!("{class}::*"), to),
                        _ => return spaced(t.declare("")),
                    };
                    to.around(&format!("{kind}{words}{sep}{inner}"))
                }
                _ => spaced(format!("{}{q}", t.declare(""))),
            },
            Self::Pointer(k, to) => to.around(&join(k.sign(), inner)),
            Self::Member(class, to) => to.around(&join(&format!("{class}::*"), inner)),
            Self::Function(f) => f.declare(inner),
            Self::Array(dims, of) => {
                let dims: String = dims
                    .iter()
                    .map(|&n| {
                        if n == 0 {
                            "[]".to_owned()
                        } else {
                            format!("[{n}]")
                        }
                    })
                    .collect();
                of.declare(&format!("{inner}{dims}"))
            }
        }
    }

    fn around(&self, sign: &str) -> String {
        match self {
            Self::Function(_) | Self::Array(..) => self.declare(&format!("({sign})")),
            Self::Qualified(t, _) if matches!(**t, Self::Array(..)) => {
                self.declare(&format!("({sign})"))
            }
            _ => self.declare(sign),
        }
    }
}

fn join(sign: &str, inner: &str) -> String {
    if inner.is_empty() || inner.starts_with(['*', '&', '[']) {
        format!("{sign}{inner}")
    } else {
        format!("{sign} {inner}")
    }
}

impl Pointer {
    const fn sign(self) -> &'static str {
        match self {
            Self::Pointer => "*",
            Self::Reference => "&",
            Self::Rvalue => "&&",
        }
    }
}

impl Function {
    fn declare(&self, inner: &str) -> String {
        let mut p: Vec<String> = self.parameters.iter().map(ToString::to_string).collect();
        if self.variadic {
            p.push("...".to_owned());
        }
        let mut out = format!("{inner}({}){}", p.join(", "), self.this);
        if let Some(r) = self.reference {
            out.push(' ');
            out.push_str(r.sign());
        }
        if self.noexcept {
            out.push_str(" noexcept");
        }
        match &self.result {
            Some(t) => t.declare(&out),
            None => out,
        }
    }
}

impl fmt::Display for Qualifiers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (set, word) in [(self.constant, " const"), (self.volatile, " volatile")] {
            if set {
                f.write_str(word)?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for TypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path.fmt(f)
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.declare(""))
    }
}

impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.of {
            Some(t) => f.write_str(&t.declare(&self.path.to_string())),
            None => self.path.fmt(f),
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, part) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("::")?;
            }
            match part {
                Part::Name(n) => f.write_str(n)?,
                Part::Anonymous => f.write_str("(anonymous)")?,
                Part::Within(s) => write!(f, "`{s}'")?,
                Part::Template(n, args) => {
                    let args: Vec<_> = args.iter().map(ToString::to_string).collect();
                    write!(f, "{n}<{}>", args.join(", "))?;
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for Arg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Type(t) => t.fmt(f),
            Self::Number(n) => n.fmt(f),
            Self::Numbers(all) => {
                let all: Vec<_> = all.iter().map(ToString::to_string).collect();
                write!(f, "{{{}}}", all.join(", "))
            }
            Self::Address(s) => write!(f, "&{}", s.path),
            Self::Reference(s) => s.path.fmt(f),
            Self::Template(p) => p.fmt(f),
        }
    }
}

struct Parser<'a> {
    rest: &'a str,
    /// Names that a digit refers back to.
    names: Vec<(Part, usize)>,
    /// Parameter types that a digit refers back to, with their number of parts.
    parameters: Vec<(Type, usize)>,
    parts: usize,
    depth: usize,
}

impl Parser<'_> {
    fn eat(&mut self, text: &str) -> bool {
        match self.rest.strip_prefix(text) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.rest.as_bytes().first().copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.rest = &self.rest[1..];
        Some(c)
    }

    fn digit(&mut self) -> Option<usize> {
        let c = self.peek().filter(u8::is_ascii_digit)?;
        self.next();
        Some(usize::from(c - b'0'))
    }

    fn count(&mut self, parts: usize) -> Option<()> {
        self.parts += parts;
        (self.parts <= MAX_PARTS).then_some(())
    }

    /// `run`, unless it is nested too deep.
    fn deeper<T>(&mut self, run: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        self.count(1)?;
        self.depth += 1;
        let out = (self.depth <= MAX_DEPTH).then(|| run(self)).flatten();
        self.depth -= 1;
        out
    }

    /// Remembers a name for later digits.
    fn remember(&mut self, part: &Part, parts: usize) {
        if self.names.len() < MAX_BACK && !self.names.iter().any(|(n, _)| n == part) {
            self.names.push((part.clone(), parts));
        }
    }

    fn remembered(&mut self) -> Option<Part> {
        let (part, parts) = self.digit().and_then(|n| self.names.get(n))?.clone();
        self.count(parts)?;
        Some(part)
    }

    /// A plain name up to its `@`.
    fn simple(&mut self) -> Option<String> {
        let end = self.rest.find('@').filter(|&n| n > 0)?;
        let name = self.rest[..end].to_owned();
        self.rest = &self.rest[end + 1..];
        Some(name)
    }

    fn number(&mut self) -> Option<i64> {
        let negative = self.eat("?");
        let value = if let Some(n) = self.digit() {
            n as u64 + 1
        } else {
            let mut value = 0u64;
            loop {
                match self.next()? {
                    b'@' => break value,
                    c @ b'A'..=b'P' if value >> 60 == 0 => value = value << 4 | u64::from(c - b'A'),
                    _ => return None,
                }
            }
        };
        let value = value as i64;
        Some(if negative {
            value.wrapping_neg()
        } else {
            value
        })
    }

    /// `V`, `U`, `T` or `W4`, and the name after it.
    fn named(&mut self) -> Option<TypeName> {
        let tag = match self.next()? {
            b'V' => Tag::Class,
            b'U' => Tag::Struct,
            b'T' => Tag::Union,
            b'W' => {
                self.next().filter(|c| (b'0'..=b'7').contains(c))?;
                Tag::Enum
            }
            _ => return None,
        };
        let path = self.path()?;
        Some(TypeName { tag, path })
    }

    fn path(&mut self) -> Option<Path> {
        self.deeper(|p| {
            let last = if p.peek()?.is_ascii_digit() {
                p.remembered()?
            } else if p.rest.starts_with("?$") {
                p.template(true)?
            } else {
                p.name()?
            };
            p.scopes(last)
        })
    }

    fn name(&mut self) -> Option<Part> {
        self.count(1)?;
        let part = Part::Name(self.simple()?);
        self.remember(&part, 1);
        Some(part)
    }

    /// Everything around `last`, up to the closing `@`.
    fn scopes(&mut self, last: Part) -> Option<Path> {
        let mut path = vec![last];
        while !self.eat("@") {
            let part = if self.peek()?.is_ascii_digit() {
                self.remembered()?
            } else if self.rest.starts_with("?$") {
                self.template(true)?
            } else if self.rest.starts_with("?A") {
                self.simple()?; // a number that tells such namespaces apart
                self.remember(&Part::Anonymous, 1);
                Part::Anonymous
            } else if self.eat("?") {
                self.number()?;
                if !self.eat("??") {
                    return None;
                }
                Part::Within(Box::new(self.symbol()?))
            } else {
                self.name()?
            };
            path.push(part);
        }
        path.reverse();
        Some(Path(path))
    }

    fn template(&mut self, remember: bool) -> Option<Part> {
        let before = self.parts;
        self.eat("?$");
        let names = std::mem::take(&mut self.names);
        let parameters = std::mem::take(&mut self.parameters);
        let part = self.deeper(|p| {
            let name = p.own_name()?;
            Some(Part::Template(name, p.arguments()?))
        });
        self.names = names;
        self.parameters = parameters;
        let part = part?;
        if remember {
            self.remember(&part, self.parts - before);
        }
        Some(part)
    }

    /// The name of a function, a variable or a template, without its scopes.
    fn own_name(&mut self) -> Option<String> {
        if !self.eat("?") {
            let name = self.simple()?;
            self.remember(&Part::Name(name.clone()), 1);
            return Some(name);
        }
        let operator = match self.next()? {
            b'0' => "{constructor}",
            b'1' => "{destructor}",
            b'2' => "operator new",
            b'3' => "operator delete",
            b'4' => "operator=",
            b'5' => "operator>>",
            b'6' => "operator<<",
            b'7' => "operator!",
            b'8' => "operator==",
            b'9' => "operator!=",
            b'A' => "operator[]",
            b'B' => "{conversion}",
            b'C' => "operator->",
            b'D' => "operator*",
            b'E' => "operator++",
            b'F' => "operator--",
            b'G' => "operator-",
            b'H' => "operator+",
            b'I' => "operator&",
            b'J' => "operator->*",
            b'K' => "operator/",
            b'L' => "operator%",
            b'M' => "operator<",
            b'N' => "operator<=",
            b'O' => "operator>",
            b'P' => "operator>=",
            b'Q' => "operator,",
            b'R' => "operator()",
            b'S' => "operator~",
            b'T' => "operator^",
            b'U' => "operator|",
            b'V' => "operator&&",
            b'W' => "operator||",
            b'X' => "operator*=",
            b'Y' => "operator+=",
            b'Z' => "operator-=",
            b'_' => match self.next()? {
                b'0' => "operator/=",
                b'1' => "operator%=",
                b'2' => "operator>>=",
                b'3' => "operator<<=",
                b'4' => "operator&=",
                b'5' => "operator|=",
                b'6' => "operator^=",
                b'U' => "operator new[]",
                b'V' => "operator delete[]",
                b'_' => match self.next()? {
                    b'L' => "operator co_await",
                    b'M' => "operator<=>",
                    b'K' => return Some(format!("operator \"\"{}", self.simple()?)),
                    _ => return None,
                },
                _ => return None,
            },
            _ => return None,
        };
        Some(operator.to_owned())
    }

    fn arguments(&mut self) -> Option<Vec<Arg>> {
        let mut out = Vec::new();
        while !self.eat("@") {
            self.count(1)?;
            if ["$$$V", "$$V", "$$Z", "$S"].iter().any(|t| self.eat(t)) {
                continue; // an empty list
            }
            let arg = if self.eat("$$Y") {
                Arg::Template(self.path()?)
            } else if self.eat("$$B") {
                Arg::Type(self.type_()?)
            } else if self.eat("$$C") {
                let q = self.qualifiers()?;
                Arg::Type(self.type_()?.with(q))
            } else if self.rest.starts_with("$$") {
                Arg::Type(self.type_()?)
            } else if self.eat("$") {
                if self.eat("M") {
                    self.type_()?; // the type of the value after it
                    self.eat("$");
                }
                self.value()?
            } else {
                Arg::Type(self.type_()?)
            };
            out.push(arg);
        }
        Some(out)
    }

    fn value(&mut self) -> Option<Arg> {
        Some(match self.next()? {
            b'0' => Arg::Number(self.number()?),
            b'1' if self.eat("@") => Arg::Number(0),
            b'1' if self.eat("?") => Arg::Address(self.symbol()?),
            c @ (b'H' | b'I' | b'J') if self.eat("?") => {
                let symbol = self.symbol()?;
                for _ in b'H'..=c {
                    self.number()?;
                }
                Arg::Address(symbol)
            }
            b'E' if self.eat("?") => Arg::Reference(self.symbol()?),
            c @ (b'F' | b'G') => {
                let n = if c == b'F' { 2 } else { 3 };
                Arg::Numbers((0..n).map(|_| self.number()).collect::<Option<_>>()?)
            }
            _ => return None,
        })
    }

    /// A function or variable, after its `?`.
    fn symbol(&mut self) -> Option<Symbol> {
        self.deeper(|p| {
            let last = if p.peek()?.is_ascii_digit() {
                p.remembered()?
            } else if p.rest.starts_with("?$") {
                // A template function takes no place among the names.
                p.template(false)?
            } else {
                Part::Name(p.own_name()?)
            };
            let mut path = p.scopes(last)?;
            let conversion = path.0.last() == Some(&Part::Name("{conversion}".to_owned()));
            let of = p.encoding()?;
            if conversion {
                if let Some(Type::Function(f)) = &of {
                    if let (Some(name), Some(to)) = (path.0.last_mut(), &f.result) {
                        *name = Part::Name(format!("operator {to}"));
                    }
                }
            }
            Some(Symbol { path, of })
        })
    }

    /// What stands behind the name of a function or variable.
    fn encoding(&mut self) -> Option<Option<Type>> {
        self.eat("$$J0");
        let kind = self.next()?;
        Some(match kind {
            b'9' => None,
            b'0'..=b'4' => {
                let t = self.type_()?;
                self.pointer_extras();
                let q = self.qualifiers()?;
                if let Type::Member(..) = t {
                    self.path()?;
                    Some(t)
                } else if matches!(t, Type::Pointer(..)) {
                    Some(t)
                } else {
                    Some(t.with(q))
                }
            }
            b'A'..=b'Z' => {
                let of_object =
                    !matches!(kind, b'C' | b'D' | b'K' | b'L' | b'S' | b'T' | b'Y' | b'Z');
                if matches!(kind, b'G' | b'H' | b'O' | b'P' | b'W' | b'X') {
                    self.number()?; // how far the object is moved
                }
                Some(Type::Function(Box::new(self.function(of_object)?)))
            }
            _ => return None,
        })
    }

    fn pointer_extras(&mut self) {
        while matches!(self.peek(), Some(b'E' | b'F' | b'I')) {
            self.next();
        }
    }

    fn qualifiers(&mut self) -> Option<Qualifiers> {
        let n = match self.next()? {
            c @ b'A'..=b'D' => c - b'A',
            c @ b'Q'..=b'T' => c - b'Q',
            _ => return None,
        };
        Some(Qualifiers {
            constant: n & 1 != 0,
            volatile: n & 2 != 0,
        })
    }

    fn type_(&mut self) -> Option<Type> {
        self.deeper(Self::type_inner)
    }

    fn type_inner(&mut self) -> Option<Type> {
        if self.eat("$$T") {
            return Some(Type::Basic("std::nullptr_t"));
        }
        if self.eat("$$A6") {
            return Some(Type::Function(Box::new(self.function(false)?)));
        }
        if self.eat("$$A8@@") {
            return Some(Type::Function(Box::new(self.function(true)?)));
        }
        if self.eat("$$BY") {
            return self.array();
        }
        if self.eat("$$C") {
            let q = self.qualifiers()?;
            return Some(self.type_()?.with(q));
        }
        for (mark, kind) in [
            ("$$Q", Pointer::Rvalue),
            ("$$R", Pointer::Rvalue),
            ("A", Pointer::Reference),
            ("B", Pointer::Reference),
        ] {
            if self.eat(mark) {
                return self.pointer(kind);
            }
        }
        match self.peek()? {
            b'T'..=b'W' => return Some(Type::Named(self.named()?)),
            c @ b'P'..=b'S' => {
                self.next();
                let q = Qualifiers {
                    constant: matches!(c, b'Q' | b'S'),
                    volatile: matches!(c, b'R' | b'S'),
                };
                return Some(self.pointer(Pointer::Pointer)?.with(q));
            }
            b'Y' => {
                self.next();
                return self.array();
            }
            b'?' => {
                self.next();
                let q = self.qualifiers()?;
                return Some(self.type_()?.with(q));
            }
            _ => {}
        }
        Some(Type::Basic(match self.next()? {
            b'X' => "void",
            b'C' => "signed char",
            b'D' => "char",
            b'E' => "unsigned char",
            b'F' => "short",
            b'G' => "unsigned short",
            b'H' => "int",
            b'I' => "unsigned int",
            b'J' => "long",
            b'K' => "unsigned long",
            b'M' => "float",
            b'N' => "double",
            b'O' => "long double",
            b'_' => match self.next()? {
                b'N' => "bool",
                b'J' => "__int64",
                b'K' => "unsigned __int64",
                b'L' => "__int128",
                b'M' => "unsigned __int128",
                b'W' => "wchar_t",
                b'Q' => "char8_t",
                b'S' => "char16_t",
                b'U' => "char32_t",
                b'P' => "auto",
                b'T' => "decltype(auto)",
                _ => return None,
            },
            _ => return None,
        }))
    }

    /// What a pointer or reference points to.
    fn pointer(&mut self, kind: Pointer) -> Option<Type> {
        if self.eat("6") {
            let f = self.function(false)?;
            return Some(Type::Pointer(kind, Box::new(Type::Function(Box::new(f)))));
        }
        if self.eat("8") {
            let class = self.path()?;
            let f = self.function(true)?;
            return Some(Type::Member(class, Box::new(Type::Function(Box::new(f)))));
        }
        self.pointer_extras();
        let of_member = matches!(self.peek()?, b'Q'..=b'T');
        let q = self.qualifiers()?;
        if of_member {
            let class = self.path()?;
            return Some(Type::Member(class, Box::new(self.type_()?.with(q))));
        }
        Some(Type::Pointer(kind, Box::new(self.type_()?.with(q))))
    }

    fn array(&mut self) -> Option<Type> {
        let n = usize::try_from(self.number()?)
            .ok()
            .filter(|n| (1..=16).contains(n))?;
        let dims = (0..n).map(|_| self.number()).collect::<Option<_>>()?;
        let q = if self.eat("$$C") {
            self.qualifiers()?
        } else {
            Qualifiers::default()
        };
        Some(Type::Array(dims, Box::new(self.type_()?.with(q))))
    }

    fn function(&mut self, of_object: bool) -> Option<Function> {
        let mut this = Qualifiers::default();
        let mut reference = None;
        if of_object {
            self.pointer_extras();
            reference = if self.eat("G") {
                Some(Pointer::Reference)
            } else if self.eat("H") {
                Some(Pointer::Rvalue)
            } else {
                None
            };
            this = self.qualifiers()?;
        }
        self.next().filter(u8::is_ascii_uppercase)?; // how it is called
        let result = if self.eat("@") {
            None
        } else {
            Some(self.type_()?)
        };
        let mut parameters = Vec::new();
        let mut variadic = false;
        if !self.eat("X") {
            loop {
                if self.eat("@") {
                    break;
                }
                if self.eat("Z") {
                    variadic = true;
                    break;
                }
                if self.peek()?.is_ascii_digit() {
                    let (t, parts) = self.digit().and_then(|n| self.parameters.get(n))?.clone();
                    self.count(parts)?;
                    parameters.push(t);
                    continue;
                }
                let (length, before) = (self.rest.len(), self.parts);
                let t = self.type_()?;
                if length - self.rest.len() > 1 && self.parameters.len() < MAX_BACK {
                    self.parameters.push((t.clone(), self.parts - before));
                }
                parameters.push(t);
            }
        }
        let noexcept = self.eat("_E");
        if !noexcept && !self.eat("Z") {
            return None;
        }
        Some(Function {
            result,
            parameters,
            variadic,
            noexcept,
            this,
            reference,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_read_like_source_code() {
        for (decorated, wanted) in [
            (".?AVPlayer@game@@", "game::Player"),
            (".?AUItem@?A0x1234abcd@game@@", "game::(anonymous)::Item"),
            (".?AW4Mode@game@@", "game::Mode"),
            (
                ".?AV?$Handler@VPlayer@game@@H@ui@@",
                "ui::Handler<game::Player, int>",
            ),
            // `1` refers back to the second name.
            (
                ".?AV?$Map@VKey@game@@V?$List@UItem@game@@@2@@game@@",
                "game::Map<game::Key, game::List<game::Item>>",
            ),
            (".?AV?$Array@M$0BA@@@", "Array<float, 16>"),
            (".?AV?$Array@M$0?0@@", "Array<float, -1>"),
            (
                ".?AV?$Fn@$$A6A_NAEBVPlayer@game@@PEAM@Z@@",
                "Fn<bool (game::Player const &, float *)>",
            ),
            (
                ".?AV?$Get@M$1?health@Player@game@@QEBAMXZ@@",
                "Get<float, &game::Player::health>",
            ),
            (
                ".?AV<lambda_1>@?1??load@Player@game@@QEAAXXZ@",
                "`void game::Player::load()'::<lambda_1>",
            ),
        ] {
            let name = TypeName::parse(decorated);
            assert_eq!(
                name.map(|n| n.to_string()).as_deref(),
                Some(wanted),
                "{decorated}"
            );
        }
    }

    #[test]
    fn every_named_type_inside_is_seen() {
        let name =
            TypeName::parse(".?AV?$Fn@$$A6AXAEAVPlayer@game@@W4Mode@2@PEAV?$List@UItem@@@@@Z@@")
                .unwrap();
        let mut seen = Vec::new();
        name.visit(&mut |n| seen.push((n.tag, n.path.last().unwrap().to_owned())));
        assert_eq!(
            seen,
            [
                (Tag::Class, "Fn".to_owned()),
                (Tag::Class, "Player".to_owned()),
                (Tag::Enum, "Mode".to_owned()),
                (Tag::Class, "List".to_owned()),
                (Tag::Struct, "Item".to_owned()),
            ]
        );
    }

    #[test]
    fn broken_names_are_refused() {
        let good = ".?AV?$Fn@$$A6AXAEAVPlayer@game@@W4Mode@2@PEAV?$List@UItem@@@@@Z@@";
        for end in 0..good.len() {
            assert_eq!(TypeName::parse(&good[..end]), None, "{end}");
        }
        for bad in [
            "",
            ".?AV",
            ".?AV@@",
            ".?AV9@@",
            ".?AVPlayer@@@",
            ".?AV        1234@@@",
            ".?AVPl\u{e4}yer@@",
        ] {
            assert_eq!(TypeName::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn deep_and_growing_names_are_refused() {
        let deep = |n: usize| {
            let (open, close) = ("V?$A@".repeat(n), "@@".repeat(n));
            format!(".?A{open}H{close}")
        };
        assert!(TypeName::parse(&deep(20)).is_some());
        assert_eq!(TypeName::parse(&deep(500)), None);
        // Every step names the one before it nine times.
        let mut name = "VA@@".to_owned();
        for _ in 0..12 {
            name = format!("V?$A@{name}{}@@", "V1@".repeat(9));
        }
        assert_eq!(TypeName::parse(&format!(".?A{name}")), None);
    }
}
