//! Members that small functions read or write.
//!
//! `std::function` keeps what it calls in a class whose name spells out the types of the call:
//! `std::_Func_impl_no_alloc<F, float, Player const &>` calls a function that gets a `Player`
//! and gives back a `float`. When all that this function does is to read four bytes at 0x18 of
//! its argument, a `Player` holds a `float` there.

use sledgehammer_scan::type_name::{Arg, Part, Path, Type, TypeName};

use crate::values::{Facts, Node, Use, Value};

/// Where the function stands in the class table: behind the ones that copy and move the object.
pub(super) const CALL: u32 = 0x10;
/// Longest function that only reads or writes one member.
const LONGEST: u32 = 48;

/// A member without its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Found {
    pub class: Path,
    pub offset: u32,
    pub size: u32,
    pub of: Type,
    pub writes: bool,
}

/// What a class that holds a function calls: the function object, the result, the parameters.
pub(super) fn signature(name: &TypeName) -> Option<(&Type, &Type, &[Arg])> {
    let [Part::Name(space), Part::Template(own, args)] = name.path.0.as_slice() else {
        return None;
    };
    if space != "std" || !matches!(own.as_str(), "_Func_impl_no_alloc" | "_Func_impl") {
        return None;
    }
    // The older class has the allocator in the second place.
    let skip = usize::from(own == "_Func_impl");
    let (Some(Arg::Type(object)), Some(Arg::Type(result))) = (args.first(), args.get(1 + skip))
    else {
        return None;
    };
    Some((object, result, &args[2 + skip..]))
}

/// How the function gets to a parameter.
#[derive(Clone, Copy)]
struct Parameter<'a> {
    register: u8,
    /// The type without references, pointers and `const`.
    of: &'a Type,
    /// The register leads to a pointer, not to the object.
    pointer: bool,
}

fn bare(t: &Type) -> &Type {
    match t {
        Type::Qualified(t, _) => bare(t),
        _ => t,
    }
}

fn parameter(t: &Type, register: u8) -> Parameter<'_> {
    use sledgehammer_scan::type_name::Pointer;
    let mut t = bare(t);
    if let Type::Pointer(Pointer::Reference | Pointer::Rvalue, to) = t {
        t = bare(to);
    }
    let pointer = matches!(t, Type::Pointer(Pointer::Pointer, _));
    let of = if let Type::Pointer(Pointer::Pointer, to) = t {
        bare(to)
    } else {
        t
    };
    Parameter {
        register,
        of,
        pointer,
    }
}

/// Bytes of a type, when its name says them.
pub(super) fn width(t: &Type) -> Option<u32> {
    match bare(t) {
        Type::Basic(name) => Some(match *name {
            "bool" | "char" | "signed char" | "unsigned char" | "char8_t" => 1,
            "short" | "unsigned short" | "wchar_t" | "char16_t" => 2,
            "int" | "unsigned int" | "long" | "unsigned long" | "float" | "char32_t" => 4,
            "double" | "long double" | "__int64" | "unsigned __int64" | "std::nullptr_t" => 8,
            _ => return None,
        }),
        Type::Pointer(..) => Some(8),
        _ => None,
    }
}

fn is_void(t: &Type) -> bool {
    matches!(t, Type::Basic("void"))
}

/// The value is what the register of `p` leads to.
fn is(facts: &Facts, value: Node, p: Parameter<'_>) -> bool {
    match facts.values[value as usize] {
        Value::Argument(n) => !p.pointer && n == p.register,
        Value::Load {
            base,
            offset: 0,
            width: 8,
        } => p.pointer && facts.values[base as usize] == Value::Argument(p.register),
        _ => false,
    }
}

/// Start and length of the bytes that some accesses cover without a gap.
fn cover(parts: &mut Vec<(i64, i64)>) -> Option<(i64, i64)> {
    parts.sort_unstable();
    let &(from, _) = parts.first()?;
    let mut to = from;
    for &mut (at, size) in parts {
        if at > to {
            return None;
        }
        to = to.max(at + size);
    }
    Some((from, to - from))
}

/// The member that a function reads or writes, when that is all it does.
pub(super) fn member(facts: &Facts, result: &Type, parameters: &[Arg]) -> Option<Found> {
    let parameters: Vec<&Type> = parameters
        .iter()
        .map(|a| match a {
            Arg::Type(t) => Some(t),
            _ => None,
        })
        .collect::<Option<_>>()?;
    if facts.size > LONGEST || !facts.calls.is_empty() || !(1..=2).contains(&parameters.len()) {
        return None;
    }
    if is_void(result) {
        let [object, value] = parameters[..] else {
            return None;
        };
        return write(facts, parameter(object, 1), value);
    }
    let [object] = parameters[..] else {
        return None;
    };
    // A large result goes to a place that the caller names in front of the parameters.
    read(facts, parameter(object, 1), result, false)
        .or_else(|| read(facts, parameter(object, 2), result, true))
}

fn class_of<'a>(p: Parameter<'a>) -> Option<&'a Path> {
    match p.of {
        Type::Named(n) => Some(&n.path),
        _ => None,
    }
}

fn read(facts: &Facts, object: Parameter<'_>, result: &Type, hidden: bool) -> Option<Found> {
    let class = class_of(object)?;
    let (mut read, mut written) = (Vec::new(), Vec::new());
    for a in &facts.accesses {
        let part = (a.offset, i64::from(a.width));
        if is(facts, a.value, object) && a.direction == Use::Read {
            read.push(part);
        } else if hidden
            && facts.values[a.value as usize] == Value::Argument(1)
            && a.direction == Use::Write
        {
            written.push(part);
        } else if !(a.direction == Use::Read
            && object.pointer
            && a.offset == 0
            && facts.values[a.value as usize] == Value::Argument(object.register))
        {
            return None;
        }
    }
    let (offset, size) = if let (true, Type::Pointer(..)) = (read.is_empty(), bare(result)) {
        // The address of the member.
        let [Some((node, offset))] = facts.returns[..] else {
            return None;
        };
        if !is(facts, node, object) {
            return None;
        }
        (offset, 0)
    } else {
        let (offset, size) = cover(&mut read)?;
        if hidden && cover(&mut written)? != (0, size) {
            return None;
        }
        (offset, size)
    };
    let of = if size == 0 {
        let Type::Pointer(_, to) = bare(result) else {
            return None;
        };
        bare(to)
    } else {
        bare(result)
    };
    found(class, offset, size, of, false)
}

fn write(facts: &Facts, object: Parameter<'_>, value: &Type) -> Option<Found> {
    let class = class_of(object)?;
    let (mut read, mut written) = (Vec::new(), Vec::new());
    for a in &facts.accesses {
        let part = (a.offset, i64::from(a.width));
        let base = facts.values[a.value as usize];
        if is(facts, a.value, object) && a.direction == Use::Write {
            written.push(part);
        } else if base == Value::Argument(2) && a.direction == Use::Read {
            read.push(part);
        } else if !(a.direction == Use::Read
            && object.pointer
            && a.offset == 0
            && base == Value::Argument(object.register))
        {
            return None;
        }
    }
    let (offset, size) = cover(&mut written)?;
    if cover(&mut read)? != (0, size) {
        return None;
    }
    let mut of = bare(value);
    if let Type::Pointer(kind, to) = of {
        if *kind != sledgehammer_scan::type_name::Pointer::Pointer {
            of = bare(to);
        }
    }
    found(class, offset, size, of, true)
}

fn found(class: &Path, offset: i64, size: i64, of: &Type, writes: bool) -> Option<Found> {
    let (offset, size) = (u32::try_from(offset).ok()?, u32::try_from(size).ok()?);
    if size > 0 && width(of).is_some_and(|w| w != size) {
        return None;
    }
    Some(Found {
        class: class.clone(),
        offset,
        size,
        of: of.clone(),
        writes,
    })
}

/// The function that a class such as a lambda was written in, by its full name.
pub(super) fn method(path: &Path) -> Option<&Path> {
    let within = path.0.iter().rev().find_map(|part| match part {
        Part::Within(symbol) => Some(&symbol.path),
        _ => None,
    })?;
    Some(method(within).unwrap_or(within))
}

/// The same for the function object that a class holds. A name such as `<lambda_1>` inside a
/// constructor says little about what it does, so constructors and destructors are left out.
pub(super) fn written_in(object: &Type) -> Option<&Path> {
    let Type::Named(object) = object else {
        return None;
    };
    // `std::bind` keeps the function among its arguments.
    let bound = matches!(object.path.last(), Some("_Binder" | "_Front_binder"));
    let method = method(&object.path).or_else(|| {
        let Some(Part::Template(_, args)) = object.path.0.last().filter(|_| bound) else {
            return None;
        };
        args.iter().find_map(|a| match a {
            Arg::Type(t) => match t.target() {
                Type::Named(n) => method(&n.path),
                _ => None,
            },
            _ => None,
        })
    })?;
    let own = method.last()?;
    (!own.starts_with('{')).then_some(method)
}
