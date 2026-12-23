//! Offline checks for the locators in a reviewed selection.

use sledgehammer_scan::{Anchor, PeImage, Rva, Signature, TargetKind};

use crate::leaf;

/// Require every reviewed locator to work. Runtime fallback allows individual
/// locators to go missing or become ambiguous on later builds.
#[doc(hidden)]
pub fn check_locators(
    image: &PeImage<'_>,
    kind: TargetKind,
    expected: Rva,
    signatures: &[Signature],
) -> Result<(), String> {
    let anchor = Anchor::new(kind, signatures.to_vec());
    anchor.validate()?;
    kind.check(image, expected)?;

    let mut first = None;
    for (index, signature) in anchor.signatures.iter().enumerate() {
        let actual = signature
            .resolve(image)
            .map_err(|err| format!("locator #{index}: {err}"))?;
        kind.check(image, actual)
            .map_err(|err| format!("locator #{index}: {err}"))?;
        let previous = *first.get_or_insert(actual);
        if previous != actual {
            return Err(format!(
                "locators disagree: #0 resolved to {previous}, #{index} to {actual}"
            ));
        }
    }
    if let Some(actual) = first {
        if actual != expected {
            return Err(format!(
                "expected {} at {expected}, located {actual}",
                kind.as_str()
            ));
        }
    }
    Ok(())
}

/// Whether the code at `a` and at `b` belongs to one function. Functions with unwind data are
/// told apart by it, the ones without by the code around them (see [`leaf::around`]). `None`
/// when that does not say.
#[must_use]
pub fn same_function(image: &PeImage<'_>, a: Rva, b: Rva) -> Option<bool> {
    match (
        image.runtime_function_for(a.0),
        image.runtime_function_for(b.0),
    ) {
        (Some(x), Some(y)) => {
            Some(image.primary_function_start(x)? == image.primary_function_start(y)?)
        }
        (None, None) => {
            let gap = leaf::gap_around(image, a.0)?;
            if leaf::gap_around(image, b.0) != Some(gap) {
                return Some(false);
            }
            Some(leaf::around(image, a.0)?.start == leaf::around(image, b.0)?.start)
        }
        _ => Some(false),
    }
}

/// Refuses a pattern or string signature whose `offset` leaves the function it matches in.
///
/// Such a signature lands on the right place on the build it was made on, whatever it
/// matches: the offset is just the distance between two places. It says nothing about the
/// target, and an edit to any function in between makes it point somewhere else. A place
/// inside the matched bytes themselves is fine, since those bytes hold the distance.
///
/// # Errors
/// Says where the signature matches and what it reaches from there. A signature that matches
/// nowhere, or whose function cannot be told, passes: resolving it is another check.
pub fn check_reach(image: &PeImage<'_>, signature: &Signature) -> Result<(), String> {
    let (Some(Ok(anchor)), Some((offset, _))) = (signature.anchor(image), signature.follow())
    else {
        return Ok(());
    };
    let Ok(reached) = u32::try_from(i64::from(anchor.0) + i64::from(offset)) else {
        return Ok(());
    };
    let in_match = match signature {
        Signature::Pattern { pattern, .. } => {
            usize::try_from(offset).is_ok_and(|at| at < pattern.len())
        }
        _ => offset == 0,
    };
    if in_match || same_function(image, anchor, Rva(reached)) != Some(false) {
        return Ok(());
    }
    Err(format!(
        "it matches at {anchor}, in another function than {}, and only reaches it by a fixed distance of {offset} bytes; use a pattern or string of the target itself",
        Rva(reached)
    ))
}

/// Requires that at least one of a field's `signatures` reads it in the function at
/// `function`, the one the field was seen in. The same offset elsewhere can belong to another
/// structure, so a number that agrees proves nothing.
///
/// # Errors
/// When every signature that matches reads its instruction in another function.
pub fn check_field_function(
    image: &PeImage<'_>,
    function: Rva,
    signatures: &[Signature],
) -> Result<(), String> {
    let mut elsewhere = Vec::new();
    for signature in signatures {
        let Some(Ok(anchor)) = signature.code_anchor(image) else {
            continue;
        };
        if same_function(image, anchor, function) != Some(false) {
            return Ok(());
        }
        elsewhere.push(anchor.to_string());
    }
    if elsewhere.is_empty() {
        return Ok(());
    }
    Err(format!(
        "none of the signatures reads the field in the function it was seen in, {function}: they match at {}, where the same offset can belong to another structure",
        elsewhere.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA};
    use sledgehammer_scan::{BytePattern, RipOperand};

    fn fixture() -> Vec<u8> {
        let mut code = Blob::code(section_rva(0), 128);
        code.put_lea_rcx(0, code.rva + 32);
        code.put_call(7, code.rva + 64);
        code.put(32, &[0x8b, 0x81, 0x30, 0, 0, 0, 0xc3]);
        code.put(64, &[0xc3]);
        code.put_lea_rcx(80, section_rva(1));
        PeBuilder::new()
            .section(".text", SCN_CODE, code.bytes)
            .section(".data", SCN_DATA, vec![0; 32])
            .build_file()
    }

    fn pattern(text: &str, rip: Option<RipOperand>) -> Signature {
        Signature::Pattern {
            pattern: BytePattern::parse(text).unwrap(),
            offset: 0,
            rip,
        }
    }

    #[test]
    fn handler_and_local_agree_but_registrar_blocks_in_either_order() {
        let file = fixture();
        let image = PeImage::from_file_bytes(&file).unwrap();
        let check = |s: &[Signature]| {
            check_locators(&image, TargetKind::Function, Rva(section_rva(0) + 32), s)
        };
        let local = pattern("8B 81 ?? ?? ?? ?? C3", None);
        let handler = pattern(
            "48 8D 0D ?? ?? ?? ?? E8",
            Some(RipOperand {
                disp_at: 3,
                insn_len: 7,
            }),
        );
        let registrar = pattern(
            "E8 ?? ?? ?? ??",
            Some(RipOperand {
                disp_at: 1,
                insn_len: 5,
            }),
        );
        check(&[local.clone(), handler.clone()]).unwrap();
        for pair in [[handler.clone(), registrar.clone()], [registrar, handler]] {
            assert!(check(&pair).unwrap_err().contains("disagree"));
        }
        for invalid in ["48 8D 0D ?? ?? ?? ??", "AA BB CC DD EE", "8B 81"] {
            assert!(check(&[local.clone(), pattern(invalid, None)]).is_err());
        }
        assert!(check(&[]).is_err());
        assert!(check_locators(
            &image,
            TargetKind::Function,
            Rva(section_rva(0) + 64),
            &[local]
        )
        .is_err());
    }

    #[test]
    fn distinguishes_fields_from_addresses_and_checks_section_kind() {
        let file = fixture();
        let image = PeImage::from_file_bytes(&file).unwrap();
        let check = |kind, value, sig| check_locators(&image, kind, Rva(value), &[sig]);
        let field = Signature::FieldDisp {
            pattern: Some(BytePattern::parse("8B 81 ?? ?? ?? ?? C3").unwrap()),
            string: None,
            offset: 0,
            disp_at: 2,
            size: 4,
        };
        check(TargetKind::FieldOffset, 0x30, field.clone()).unwrap();
        assert!(check(TargetKind::Function, section_rva(0), field).is_err());
        let local = pattern("8B 81 ?? ?? ?? ?? C3", None);
        assert!(check(TargetKind::FieldOffset, section_rva(0) + 32, local.clone()).is_err());
        assert!(check(TargetKind::Vtable, section_rva(0) + 32, local).is_err());
        let data = pattern(
            "48 8D 0D ?? ?? ?? ?? CC",
            Some(RipOperand {
                disp_at: 3,
                insn_len: 7,
            }),
        );
        for kind in [TargetKind::Data, TargetKind::Vtable] {
            check(kind, section_rva(1), data.clone()).unwrap();
        }
        assert!(check(TargetKind::Function, section_rva(1), data).is_err());
    }
}
