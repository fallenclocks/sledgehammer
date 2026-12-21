//! The call graph decodes instructions: tail calls count, `E8` bytes inside other
//! instructions do not, and writes to globals are told from reads.

use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

fn rel(insn: u32, len: u32, target: u32) -> [u8; 4] {
    (i64::from(target) - i64::from(insn + len))
        .try_into()
        .map(|d: i32| d.to_le_bytes())
        .unwrap()
}

#[test]
fn tail_calls_hidden_calls_and_writes() {
    let mut text = Blob::code(section_rva(0), 0x1000);
    let mut rdata = Blob::data(section_rva(1), 0x100);
    let data = Blob::data(section_rva(2), 0x100);
    let global = data.rva + 0x10;
    let f: Vec<u32> = (0..5).map(|i| text.rva + 0x100 * (i + 1)).collect();
    // F0: a thin wrapper that tail-calls F1 (jmp rel32), like a script native thunk.
    let at = f[0];
    let mut b = vec![0xE9];
    b.extend_from_slice(&rel(at, 5, f[1]));
    text.put(0x100, &b);
    // F1: writes the global (mov [rip+d], rax), then returns.
    let at = f[1];
    let mut b = vec![0x48, 0x89, 0x05];
    b.extend_from_slice(&rel(at, 7, global));
    b.push(0xC3);
    text.put(0x200, &b);
    // F2: reads the global (mov rax, [rip+d]) and compares it (cmp byte ptr [rip+d], 0).
    text.put_mov_rax_rip(0x300, global);
    let at = f[2] + 7;
    let mut b = vec![0x80, 0x3D];
    b.extend_from_slice(&rel(at, 7, global));
    b.push(0x00);
    b.push(0xC3);
    text.put(0x307, &b);
    // F3: `mov eax, imm32` whose immediate starts with E8 and whose next four bytes,
    // read as call rel32, would land on F4. A byte search finds a call there; a decoder
    // does not. Then a jmp inside its own body, which is not a tail call.
    let at = f[3];
    let fake = rel(at + 1, 5, f[4]);
    text.put(0x400, &[0xB8, 0xE8, fake[0], fake[1], fake[2]]);
    text.put(0x405, &[fake[3], 0x90]);
    text.put(0x407, &[0xEB, 0x00, 0xC3]); // jmp +0 (to the ret)
                                          // F4: ret.
    text.put(0x500, &[0xC3]);

    rdata.put(0x80, &[0x01, 0x04, 0x00, 0x00]);
    let pdata_rva = section_rva(3);
    let mut pdata = Blob::data(pdata_rva, 5 * 12);
    let ends = [5u32, 8, 16, 10, 1];
    for (i, &b) in f.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, b + ends[i]);
        pdata.put_u32(i * 12 + 8, rdata.rva + 0x80);
    }
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 5 * 12)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let g = CallGraph::build(&image);

    assert_eq!(g.callees(Rva(f[0])), vec![Rva(f[1])], "tail call");
    assert!(
        g.callees(Rva(f[3])).is_empty(),
        "no call inside an immediate"
    );
    assert!(g.callers(Rva(f[4])).is_empty());
    assert_eq!(g.users(Rva(global)), vec![Rva(f[1]), Rva(f[2])]);
    assert!(g.writes(Rva(f[1]), Rva(global)));
    assert!(!g.writes(Rva(f[2]), Rva(global)));
    // The write survives a round trip through edge lists.
    let back = CallGraph::from_edges(&g.to_edges());
    assert!(back.writes(Rva(f[1]), Rva(global)));
    assert_eq!(g.to_edges().global_writes, vec![(f[1], global)]);
}
