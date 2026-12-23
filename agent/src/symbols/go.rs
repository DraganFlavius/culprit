// SPDX-License-Identifier: Apache-2.0
//! Function names from a Go binary's own line table. The Go runtime needs that
//! table for stack traces, so it survives `-ldflags="-s -w"` and `strip`.
//! Looked up in the file by binary search; nothing is loaded into memory.

use std::{fs::File, os::unix::fs::FileExt};

pub struct GoTable {
    file: File,
    /// File offsets of the table's parts.
    names: u64,
    units: u64,
    files: u64,
    programs: u64,
    functions: u64,
    count: u64,
    /// Entries hold offsets from here (Go 1.18 and later), or addresses.
    text: u64,
    wide: bool,
    quantum: u64,
    /// Loaded parts of the file: offset, linked address, size.
    loads: Vec<(u64, u64, u64)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GoFunction {
    pub name: String,
    /// "checkout.go:41"
    pub location: Option<String>,
}

const MAX_NAME: usize = 512;

impl GoTable {
    /// None when this is not a 64-bit little-endian Go binary we understand.
    pub fn open(file: File) -> Option<Self> {
        let r = Reader(&file);
        let mut head = [0u8; 64];
        file.read_exact_at(&mut head, 0).ok()?;
        if head[..6] != [0x7f, b'E', b'L', b'F', 2, 1] {
            return None;
        }
        let u16_at = |i: usize| u16::from_le_bytes([head[i], head[i + 1]]);
        let sections = u64::from_le_bytes(head[40..48].try_into().ok()?);
        let (size, count, strings) = (u16_at(58), u16_at(60), u16_at(62));
        if size != 64 {
            return None;
        }
        // (address, file offset) of section number i.
        let section = |i: u16| -> Option<(u32, u64, u64)> {
            let at = sections.checked_add(u64::from(i) * 64)?;
            Some((r.u32(at)?, r.u64(at + 16)?, r.u64(at + 24)?))
        };
        let (_, _, names) = section(strings)?;
        let (mut table, mut code, mut module) = (None, None, None);
        for i in 0..count {
            let (name, address, offset) = section(i)?;
            match r.text(names + u64::from(name), 40)?.as_str() {
                ".gopclntab" | ".data.rel.ro.gopclntab" => table = Some(offset),
                ".text" => code = Some(address),
                ".go.module" => module = Some(offset),
                _ => {}
            }
        }
        let table = table?;
        let headers = u64::from_le_bytes(head[32..40].try_into().ok()?);
        let mut loads = Vec::new();
        for i in 0..u64::from(u16_at(56)) {
            let at = headers.checked_add(i * u64::from(u16_at(54)))?;
            if r.u32(at)? == 1 {
                loads.push((r.u64(at + 8)?, r.u64(at + 16)?, r.u64(at + 32)?));
            }
        }
        let magic = r.u32(table)?;
        let quantum = u64::from(r.u8(table + 6)?);
        if r.u8(table + 7)? != 8 {
            return None;
        }
        let word = |i: u64| r.u64(table + 8 + i * 8);
        // Go 1.16 introduced this layout; 1.18 made entries relative to the text.
        let (wide, start, first) = match magic {
            0xffff_fff1 | 0xffff_fff0 => (false, word(2)?, 3),
            0xffff_fffa => (true, 0, 2),
            _ => return None,
        };
        // Later linkers leave the text start out of the table; the module data
        // has it, after the table pointer, six slices and three more words.
        let text = match (wide, start) {
            (true, _) => 0,
            (false, 0) => module
                .and_then(|m| r.u64(m + 22 * 8))
                .filter(|t| *t != 0)
                .or(code)?,
            (false, t) => t,
        };
        let part = |i: u64| Some(table + word(first + i)?);
        let (names, units, files) = (part(0)?, part(1)?, part(2)?);
        let (programs, functions, count) = (part(3)?, part(4)?, word(0)?);
        Some(Self {
            names,
            units,
            files,
            programs,
            functions,
            count,
            text,
            wide,
            quantum,
            loads,
            file,
        })
    }

    /// The function whose code sits at this offset of the file.
    pub fn find(&self, offset: u64) -> Option<GoFunction> {
        let r = Reader(&self.file);
        let (from, linked, _) = self
            .loads
            .iter()
            .find(|(from, _, size)| (*from..from + size).contains(&offset))?;
        let address = offset - from + linked;
        let pc = address.checked_sub(self.text)?;
        let entry = |i: u64| -> Option<(u64, u64)> {
            if self.wide {
                let at = self.functions + i * 16;
                Some((r.u64(at)?, r.u64(at + 8)?))
            } else {
                let at = self.functions + i * 8;
                Some((u64::from(r.u32(at)?), u64::from(r.u32(at + 4)?)))
            }
        };
        // One extra entry marks the end of the last function.
        if pc < entry(0)?.0 || pc >= entry(self.count)?.0 {
            return None;
        }
        let (mut low, mut high) = (0, self.count);
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if entry(mid)?.0 <= pc {
                low = mid;
            } else {
                high = mid;
            }
        }
        let (start, offset) = entry(low)?;
        let f = self.functions + offset + if self.wide { 8 } else { 4 };
        let name = r.text(self.names + u64::from(r.u32(f)?), MAX_NAME)?;
        // f: name, args, deferreturn, pcsp, pcfile, pcln, npcdata, unit
        let field = |i: u64| r.u32(f + i * 4);
        let location = || {
            let (files, lines, unit) = (field(4)?, field(5)?, u64::from(field(7)?));
            // Code inlined from another file says little about this function:
            // fall back to where the function itself begins.
            let own = self.value(files, start, start)?;
            let at = if self.value(files, start, pc)? == own {
                pc
            } else {
                start
            };
            let line = self.value(lines, start, at)?;
            let file = r.u32(self.units + (unit + u64::try_from(own).ok()?) * 4)?;
            let path = r.text(self.files.checked_add(u64::from(file))?, MAX_NAME)?;
            let short = path.rsplit('/').next()?;
            (!short.is_empty()).then(|| format!("{short}:{line}"))
        };
        Some(GoFunction {
            location: location(),
            name,
        })
    }

    /// Runs one of the table's delta-encoded programs up to `pc`.
    fn value(&self, program: u32, start: u64, pc: u64) -> Option<i32> {
        if program == 0 {
            return None;
        }
        let mut at = self.programs + u64::from(program);
        let mut buffer = [0u8; 256];
        let (mut have, mut used) = (0, 0);
        let mut byte = || -> Option<u8> {
            if used == have {
                have = self.file.read_at(&mut buffer, at).ok()?;
                at += have as u64;
                used = 0;
            }
            used += 1;
            buffer.get(used - 1).copied().filter(|_| used <= have)
        };
        let mut number = || -> Option<u32> {
            let (mut v, mut shift) = (0u32, 0);
            loop {
                let b = byte()?;
                v |= u32::from(b & 0x7f).checked_shl(shift)?;
                if b & 0x80 == 0 {
                    return Some(v);
                }
                shift += 7;
            }
        };
        let (mut value, mut now) = (-1i32, start);
        for step in 0..100_000 {
            let delta = number()?;
            if delta == 0 && step > 0 {
                return None;
            }
            value = value.wrapping_add((delta >> 1) as i32 ^ -((delta & 1) as i32));
            now += u64::from(number()?) * self.quantum;
            if pc < now {
                return Some(value);
            }
        }
        None
    }
}

struct Reader<'a>(&'a File);

impl Reader<'_> {
    fn bytes<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        let mut b = [0; N];
        self.0.read_exact_at(&mut b, at).ok()?;
        Some(b)
    }
    fn u8(&self, at: u64) -> Option<u8> {
        self.bytes::<1>(at).map(|b| b[0])
    }
    fn u32(&self, at: u64) -> Option<u32> {
        self.bytes(at).map(u32::from_le_bytes)
    }
    fn u64(&self, at: u64) -> Option<u64> {
        self.bytes(at).map(u64::from_le_bytes)
    }
    fn text(&self, at: u64, max: usize) -> Option<String> {
        let mut b = vec![0; max];
        let n = self.0.read_at(&mut b, at).ok()?;
        let end = b[..n].iter().position(|c| *c == 0)?;
        Some(String::from_utf8_lossy(&b[..end]).into_owned())
    }
}

/// Packages that ship with Go: they never own a cost, their caller does.
pub fn is_standard(name: &str) -> bool {
    const STANDARD: &str = " archive bufio bytes cmp compress container context crypto database \
        debug embed encoding errors expvar flag fmt go hash html image index internal io iter log \
        maps math mime net os path plugin reflect regexp runtime slices sort strconv strings \
        structs sync syscall testing text time type unicode unique unsafe vendor weak ";
    // "net/http.(*Client).do", "main.Sum[example.com/shop.Cents]", "type:.eq.T"
    let plain = name.split(['(', '[']).next().unwrap_or(name);
    let first = plain.split(['/', '.', ':']).next().unwrap_or(plain);
    !first.is_empty() && STANDARD.contains(&format!(" {first} "))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks every function of real binaries against Go's own tools. Lines of
    /// the list: binary, address, function, "file:line" there, "file:line" of
    /// the function's first instruction. See e2e/languages.
    #[test]
    #[ignore = "needs a list made by e2e/languages"]
    fn agrees_with_the_go_tools() {
        let list = std::fs::read_to_string(std::env::var("CULPRIT_GO_LIST").unwrap()).unwrap();
        let mut tables = std::collections::HashMap::new();
        let (mut checked, mut wrong) = (0, Vec::new());
        for line in list.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let [binary, address, name, here, entry] = f[..] else {
                panic!("{line}");
            };
            let t = tables.entry(binary.to_string()).or_insert_with(|| {
                GoTable::open(File::open(binary).unwrap()).expect("a Go binary")
            });
            let address = u64::from_str_radix(address, 16).unwrap();
            let (from, linked, _) = t
                .loads
                .iter()
                .find(|(_, linked, size)| (*linked..linked + size).contains(&address))
                .unwrap();
            let got = t.find(address - linked + from);
            let file = |l: &str| l.rsplit_once(':').unwrap().0.to_string();
            let short = |l: &str| l.rsplit('/').next().unwrap().to_string();
            let place = short(if file(here) == file(entry) {
                here
            } else {
                entry
            });
            let want = GoFunction {
                name: name.into(),
                location: Some(place),
            };
            checked += 1;
            if got.as_ref() != Some(&want) {
                wrong.push(format!("{binary} {address:x}: {got:?}, want {want:?}"));
            }
        }
        for w in wrong.iter().take(20) {
            eprintln!("{w}");
        }
        eprintln!("{} of {checked} agree", checked - wrong.len());
        assert!(checked > 1000 && wrong.is_empty());
    }

    #[test]
    fn the_standard_library_is_told_from_applications() {
        for n in [
            "runtime.mallocgc",
            "net/http.(*conn).serve",
            "encoding/json.Marshal",
            "vendor/golang.org/x/net/http2/hpack.(*Decoder).Write",
            "slices.SortFunc[go.shape.[]example.com/shop.Item]",
            "type:.eq.example.com/shop.Item",
        ] {
            assert!(is_standard(n), "{n}");
        }
        for n in [
            "main.verifyToken",
            "main.(*Shop).pay-fm",
            "example.com/shop/net.Dial",
            "github.com/jackc/pgx/v5.(*Conn).Exec",
            "main.Sum[encoding/json.Number]",
            "shop/checkout.Total",
        ] {
            assert!(!is_standard(n), "{n}");
        }
    }
}
