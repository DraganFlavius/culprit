// SPDX-License-Identifier: Apache-2.0
//! Everything here is read from other people's processes, and a panic would stop
//! the agent for the whole node. So: damage real inputs in many ways and look at
//! them. Tests are built with overflow checks, which a release is not.
//!
//! `CULPRIT_FUZZ=300000 cargo test damaged` looks longer than the default.

use std::rc::Rc;

use super::{
    cfi::Cfi,
    elf::Elf,
    go::GoTable,
    jvm::{
        invented::{World, LAYOUTS},
        Jvm,
    },
    process::Memory,
    walk::{Registers, Snapshot},
};

/// xorshift: the same damage in every run, so a failure can be repeated.
struct Dice(u64);

impl Dice {
    fn roll(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.roll() % n.max(1) as u64) as usize
    }

    /// Changes a few bytes, more often into values that break arithmetic.
    fn damage(&mut self, bytes: &mut [u8]) {
        for _ in 0..=self.below(6) {
            let at = self.below(bytes.len());
            let value = match self.below(4) {
                0 => vec![0xff; 8],
                1 => vec![0; 4],
                2 => self.roll().to_le_bytes().to_vec(),
                _ => vec![bytes[at] ^ (1 << self.below(8))],
            };
            for (b, v) in bytes[at..].iter_mut().zip(value) {
                *b = v;
            }
        }
    }
}

fn rounds() -> usize {
    std::env::var("CULPRIT_FUZZ")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(3000)
}

/// A small Go program as its linker writes it: two functions, one file.
pub fn go_program() -> Vec<u8> {
    let mut table = Vec::new();
    let words = |v: &[u64]| v.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let halves = |v: &[u32]| v.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let names = b"\0main.verifyToken\0runtime.goexit\0";
    let files = b"\0/src/shop/shop.go\0";
    // Pairs of value and address, both as differences: the stack moves by 24 bytes
    // after 4 bytes of code; everything is in file 0; lines 10, then 12.
    let programs = [
        &[0u8][..],
        &[2, 4, 48, 60, 0],  // at 1: -1 + 1 = 0, then 24
        &[2, 64, 0],         // at 6: file 0
        &[22, 32, 4, 32, 0], // at 9: line 10, then 12
    ]
    .concat();
    let start = [8 + 8 * 8, names.len(), 4, files.len(), programs.len()]
        .iter()
        .scan(0, |at, n| {
            *at = (*at + *n as u64).next_multiple_of(8);
            Some(*at)
        })
        .collect::<Vec<u64>>();
    table.extend([0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8]);
    table.extend(words(&[
        2, 1, 0x40_1000, start[0], start[1], start[2], start[3], start[4],
    ]));
    let part = |table: &mut Vec<u8>, at: u64, bytes: &[u8]| {
        table.resize(at as usize, 0);
        table.extend_from_slice(bytes);
    };
    part(&mut table, start[0], names);
    part(&mut table, start[1], &halves(&[1]));
    part(&mut table, start[2], files);
    part(&mut table, start[3], &programs);
    // Two functions of 64 bytes, the end, then their descriptions.
    part(&mut table, start[4], &halves(&[0, 24, 64, 64, 128]));
    part(
        &mut table,
        start[4] + 24,
        &halves(&[0, 1, 0, 0, 1, 6, 9, 0, 0, 0]),
    );
    part(
        &mut table,
        start[4] + 64,
        &halves(&[64, 18, 0, 0, 1, 6, 9, 0, 0, 0]),
    );

    elf_file(&[
        (".text", 0, 0x40_1000, vec![0; 256]),
        (".gopclntab", 0, 0x40_1100, table),
    ])
}

/// A program of these sections: name, flags, address, content. Its first one is
/// at offset 0x1000, and everything is loaded at 0x400000.
pub fn elf_file(sections: &[(&str, u64, u64, Vec<u8>)]) -> Vec<u8> {
    let words = |v: &[u64]| v.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let mut file = vec![0; 0x1000];
    let mut names = b"\0.shstrtab\0".to_vec();
    let mut headers = vec![0; 64];
    let mut header = |name: usize, flags: u64, address: u64, offset: usize, size: usize| {
        headers.extend((name as u32).to_le_bytes());
        headers.extend(1u32.to_le_bytes());
        headers.extend(words(&[
            flags,
            address,
            offset as u64,
            size as u64,
            0,
            1,
            0,
        ]));
    };
    for (name, flags, address, content) in sections {
        header(names.len(), *flags, *address, file.len(), content.len());
        names.extend(name.as_bytes());
        names.push(0);
        file.extend(content);
        file.resize(file.len().next_multiple_of(8), 0);
    }
    header(1, 0, 0, file.len(), names.len());
    file.extend(&names);
    file.resize(file.len().next_multiple_of(8), 0);
    let (at, count) = (file.len() as u64, sections.len() as u16 + 2);
    file.extend(headers);

    file[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    file[16..24].copy_from_slice(&[2, 0, 62, 0, 1, 0, 0, 0]);
    file[32..48].copy_from_slice(&words(&[64, at]));
    file[52..64].copy_from_slice(&[
        64,
        0,
        56,
        0,
        1,
        0,
        64,
        0,
        count as u8,
        0,
        count as u8 - 1,
        0,
    ]);
    file[64..120].copy_from_slice(&words(&[5 << 32 | 1, 0, 0x40_0000, 0, at, at, 0x1000]));
    file
}

#[test]
fn a_go_program_is_read_as_written() {
    let go = GoTable::open(Rc::new(Elf::from_memory(go_program()).unwrap())).unwrap();
    let f = go.find(0x1000 + 40).unwrap();
    assert_eq!(f.name, "main.verifyToken");
    assert_eq!(f.location.as_deref(), Some("shop.go:12"));
    assert_eq!(
        go.find(0x1000).unwrap().location.as_deref(),
        Some("shop.go:10")
    );
    assert_eq!(go.find(0x1000 + 64).unwrap().name, "runtime.goexit");
    assert_eq!(go.find(0x1000 + 128), None);
    assert_eq!(
        (go.frame(0x1000), go.frame(0x1000 + 4)),
        (Some(0), Some(24))
    );
}

#[test]
fn damaged_go_programs_do_no_harm() {
    let whole = go_program();
    let mut dice = Dice(0x60);
    for _ in 0..rounds() {
        let mut copy = whole.clone();
        dice.damage(&mut copy);
        let Some(go) = Elf::from_memory(copy).and_then(|e| GoTable::open(Rc::new(e))) else {
            continue;
        };
        for at in [0x1000, 0x1000 + 40, 0x1000 + 100, dice.roll()] {
            go.find(at);
            go.frame(at);
        }
    }
}

/// A library that every program here uses: small, real, and with frame tables on
/// every architecture.
fn library() -> Vec<u8> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let line = maps.lines().find(|l| l.contains("/libgcc_s.so"));
    std::fs::read(line.unwrap().split_whitespace().last().unwrap()).unwrap()
}

#[test]
fn damaged_frame_tables_do_no_harm() {
    let whole = library();
    let open = |bytes: Vec<u8>| Elf::from_memory(bytes).and_then(|e| Cfi::open(Rc::new(e)));
    let mut intact = open(whole.clone()).unwrap();
    let mut described: Vec<u64> = (0..whole.len() as u64).step_by(16).collect();
    described.retain(|at| intact.rule(*at).is_some());
    let mut dice = Dice(0x5eed);
    let mut found = 0;
    for _ in 0..rounds() {
        let mut copy = whole.clone();
        dice.damage(&mut copy);
        let Some(mut cfi) = open(copy) else {
            continue;
        };
        for _ in 0..20 {
            let at = described[dice.below(described.len())];
            found += usize::from(cfi.rule(at).is_some());
        }
        cfi.rule(dice.below(whole.len()) as u64);
        cfi.rule(dice.roll());
    }
    assert!(found > rounds(), "the damage left too little to look at");
}

#[test]
fn damaged_jvms_do_no_harm() {
    let mut dice = Dice(0x1a7a);
    let mut memory = Memory::new(std::process::id());
    let mut found = 0;
    for kind in 0..LAYOUTS {
        let mut world = World::new(kind);
        let whole = world.memory.clone();
        let base = whole.len() as u64;
        let start = world.memory.as_ptr() as u64;
        // Only what is used: most of the memory is empty.
        let used: Vec<usize> = (0..whole.len()).filter(|i| whole[*i] != 0).collect();
        for _ in 0..rounds() {
            for _ in 0..=dice.below(3) {
                let at = used[dice.below(used.len())];
                let end = (at + 8).min(whole.len());
                if dice.below(3) == 0 {
                    // A pointer to somewhere else.
                    let word = (start + dice.roll() % base).to_le_bytes();
                    let at = at & !7;
                    world.memory[at..at + 8].copy_from_slice(&word);
                } else {
                    dice.damage(&mut world.memory[at..end]);
                }
            }
            memory.forget();
            for at in [2, 10, 40, 500] {
                let code = world.jvm.find(&mut memory, world.code + at);
                found += usize::from(code.is_some());
                world.jvm.frame(&mut memory, world.code + at);
            }
            let mut frame = world.frame;
            world.jvm.interpreted(&mut memory, &frame);
            frame.method = start + dice.roll() % base;
            frame.code[0] = dice.roll();
            world.jvm.interpreted(&mut memory, &frame);
            world.memory.copy_from_slice(&whole);
        }
    }
    assert!(found > rounds(), "the damage left too little to look at");

    // And a libjvm.so that is not one.
    let whole = library();
    for _ in 0..rounds() {
        let mut copy = whole.clone();
        dice.damage(&mut copy);
        memory.forget();
        assert!(Jvm::open(&mut memory, copy.as_ptr() as u64).is_err());
    }
}

#[test]
fn damaged_stacks_do_no_harm() {
    let mut dice = Dice(0x57ac);
    for _ in 0..rounds() {
        let sp = match dice.below(3) {
            0 => u64::MAX - dice.below(4096) as u64,
            1 => dice.below(4096) as u64,
            _ => dice.roll(),
        };
        let mut stack = vec![0u8; dice.below(2048)];
        for b in stack.chunks_mut(8) {
            let near = sp.wrapping_add(dice.below(4096) as u64);
            let v = [near, dice.roll(), u64::MAX, 0][dice.below(4)];
            b.copy_from_slice(&v.to_le_bytes()[..b.len()]);
        }
        let r = Registers {
            ip: dice.roll(),
            sp,
            fp: sp.wrapping_add(dice.below(4096) as u64),
            lr: dice.roll(),
        };
        let seen = Snapshot {
            registers: r,
            stack: [(sp, &stack), (sp.wrapping_add(70_000), &stack)],
            ..Default::default()
        };
        let any = [0, 8, 16, dice.roll(), u64::MAX][dice.below(5)];
        seen.go(r, any, dice.below(2) == 0);
        seen.sized(r, any);
        seen.pointed(r);
        seen.frameless(r);
        seen.interpreted(r);
    }
}

#[test]
fn damaged_names_and_mappings_do_no_harm() {
    let mut dice = Dice(0xab);
    let real: &[&[u8]] = &[
        b"7f12ab340c60 3f0 JS:*verifyToken /app/shop.js:3:21",
        b"0x7fc5aa441920 2dd void [Shop] Demo.Shop::Main(string[])[QuickJitted]",
        b"7f0000001000 40 py::Shop.verify_token:/app/shop.py",
        b"7f0000001000-7f0000002000 r-xp 00001000 fd:00 13   /opt/jdk/lib/server/libjvm.so",
        "void std::sort<shop::Item*>(\u{e9}(\u{e9} (anonymous namespace)::x<(a->b)>".as_bytes(),
    ];
    for i in 0..rounds() * 3 {
        let mut line = real[i % real.len()].to_vec();
        dice.damage(&mut line);
        let cut = dice.below(line.len() + 1);
        line.truncate(cut);
        super::perfmap::try_line(&line);
        let text = String::from_utf8_lossy(&line);
        super::is_runtime(&text);
        super::go::is_standard(&text);
        super::process::Mappings::parse(&text).find(dice.roll());
    }
}
