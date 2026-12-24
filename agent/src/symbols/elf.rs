// SPDX-License-Identifier: Apache-2.0
//! The few things we need from a 64-bit little-endian ELF file, read piece by
//! piece: a container may truncate its files, which would kill us if they were
//! mapped into memory.

use std::{fs::File, os::unix::fs::FileExt};

pub struct Elf {
    source: Source,
    /// Loaded parts: file offset, linked address, size in the file.
    loads: Vec<(u64, u64, u64)>,
    header: [u8; 64],
}

enum Source {
    File(File),
    Memory(Vec<u8>),
}

/// Where a section or segment is: linked address, file offset, size.
#[derive(Debug, Clone, Copy)]
pub struct Part {
    pub address: u64,
    pub offset: u64,
    pub size: u64,
}

const PT_LOAD: u32 = 1;
const MAX_HEADERS: u16 = 4096;

/// No address, offset or size in a program is this large. Whoever reads one from
/// outside checks it once, and may then add a few of them without overflow.
pub const LIMIT: u64 = 1 << 56;

impl Elf {
    pub fn open(file: File) -> Option<Self> {
        Self::new(Source::File(file))
    }

    /// An image that exists in memory only.
    pub fn from_memory(image: Vec<u8>) -> Option<Self> {
        Self::new(Source::Memory(image))
    }

    fn new(source: Source) -> Option<Self> {
        let mut elf = Self {
            source,
            loads: Vec::new(),
            header: [0; 64],
        };
        elf.header = elf.array(0)?;
        if elf.header[..6] != [0x7f, b'E', b'L', b'F', 2, 1] {
            return None;
        }
        elf.loads = elf
            .segments(PT_LOAD)
            .map(|p| (p.offset, p.address, p.size))
            .collect();
        Some(elf)
    }

    fn half(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.header[at], self.header[at + 1]])
    }

    fn long(&self, at: usize) -> Option<u64> {
        let v = u64::from_le_bytes(std::array::from_fn(|i| self.header[at + i]));
        (v < LIMIT).then_some(v)
    }

    pub fn segments(&self, kind: u32) -> impl Iterator<Item = Part> + '_ {
        let (at, size) = (self.long(32), u64::from(self.half(54)));
        (0..self.half(56).min(MAX_HEADERS)).filter_map(move |i| {
            let h = at? + u64::from(i) * size;
            (self.u32(h)? == kind).then_some(())?;
            Some(Part {
                offset: self.u64(h + 8)?,
                address: self.u64(h + 16)?,
                size: self.u64(h + 32)?,
            })
        })
    }

    /// The first section with one of these names.
    pub fn section(&self, names: &[&str]) -> Option<Part> {
        let (at, size, count) = (self.long(40)?, self.half(58), self.half(60));
        if size != 64 {
            return None;
        }
        let header = |i: u16| at + u64::from(i) * 64;
        let strings = self.u64(header(self.half(62)) + 24)?;
        (0..count.min(MAX_HEADERS)).find_map(|i| {
            let h = header(i);
            let name = self.text(strings + u64::from(self.u32(h)?), 64)?;
            names.contains(&name.as_str()).then_some(())?;
            Some(Part {
                address: self.u64(h + 16)?,
                offset: self.u64(h + 24)?,
                size: self.u64(h + 32)?,
            })
        })
    }

    /// Linked address of a file offset.
    pub fn address(&self, offset: u64) -> Option<u64> {
        let in_it = |l: &&(u64, u64, u64)| offset >= l.0 && offset - l.0 < l.2;
        let (from, address, _) = self.loads.iter().find(in_it)?;
        address.checked_add(offset - from)
    }

    /// File offset of a linked address.
    pub fn offset(&self, address: u64) -> Option<u64> {
        let in_it = |l: &&(u64, u64, u64)| address >= l.1 && address - l.1 < l.2;
        let (offset, from, _) = self.loads.iter().find(in_it)?;
        offset.checked_add(address - from)
    }

    /// Reads as much as there is, up to the size of the buffer.
    pub fn read(&self, at: u64, out: &mut [u8]) -> usize {
        match &self.source {
            Source::File(f) => f.read_at(out, at).unwrap_or(0),
            Source::Memory(m) => {
                let rest = usize::try_from(at).ok().and_then(|at| m.get(at..));
                let rest = rest.unwrap_or(&[]);
                let n = rest.len().min(out.len());
                out[..n].copy_from_slice(&rest[..n]);
                n
            }
        }
    }

    fn array<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        let mut b = [0; N];
        (self.read(at, &mut b) == N).then_some(b)
    }

    pub fn u8(&self, at: u64) -> Option<u8> {
        self.array::<1>(at).map(|b| b[0])
    }

    pub fn u32(&self, at: u64) -> Option<u32> {
        self.array(at).map(u32::from_le_bytes)
    }

    /// An address, an offset or a size.
    pub fn u64(&self, at: u64) -> Option<u64> {
        self.array(at)
            .map(u64::from_le_bytes)
            .filter(|v| *v < LIMIT)
    }

    /// A zero-terminated string, if it ends within `max` bytes.
    pub fn text(&self, at: u64, max: usize) -> Option<String> {
        let mut b = vec![0; max];
        let n = self.read(at, &mut b);
        let end = b[..n].iter().position(|c| *c == 0)?;
        Some(String::from_utf8_lossy(&b[..end]).into_owned())
    }
}
