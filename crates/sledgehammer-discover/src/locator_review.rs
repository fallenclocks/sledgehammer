//! Offline checks for the locators in a reviewed selection.

use sledgehammer_scan::{Anchor, PeImage, Rva, Signature, TargetKind};

/// Check each locator in isolation. The runtime's first-success fallback would
/// hide an ambiguous or conflicting result later in the reviewed list.
pub(crate) fn check_locators(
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
