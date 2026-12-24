// SPDX-License-Identifier: Apache-2.0
//! `/tmp/perf-PID.map`: names a runtime writes down for code it generates. Node
//! does so with `--perf-basic-prof`, Python from 3.12 with `PYTHONPERFSUPPORT=1`,
//! .NET with `DOTNET_PerfMapEnabled=3`.
//! We keep addresses in memory and read a name only when a sample needs it.

use std::{
    collections::BTreeMap,
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
};

use super::{process, Frame, Origin};

const MAX_ENTRIES: usize = 300_000;
/// A file is read in rounds, so a huge one cannot hold the agent up.
const MAX_ROUND: u64 = 16 << 20;
const MAX_LINE: usize = 1024;

pub struct PerfMap {
    file: File,
    inode: u64,
    read: u64,
    /// start -> (size, where its line begins). Small: a busy Node has 100,000.
    code: BTreeMap<u64, (u32, u32)>,
}

impl PerfMap {
    pub fn open(pid: u32) -> Option<Self> {
        let inner = process::inner_pid(pid)?;
        Self::of(process::open_inside(pid, &format!("tmp/perf-{inner}.map"))?)
    }

    pub fn of(file: File) -> Option<Self> {
        Some(Self {
            inode: file.metadata().ok()?.ino(),
            file,
            read: 0,
            code: BTreeMap::new(),
        })
    }

    /// Whether newly written names have been taken in. Cheap when there are none, so
    /// it can be asked for every sample: a runtime reuses the place of old code at
    /// once, and the old name would get the cost of the new function.
    pub fn catch_up(&mut self) -> bool {
        let before = self.read;
        self.refresh() && self.read != before
    }

    /// Takes in what was appended. False when the file must be opened again.
    pub fn refresh(&mut self) -> bool {
        let Ok(meta) = self.file.metadata() else {
            return false;
        };
        if meta.ino() != self.inode || meta.nlink() == 0 || meta.len() < self.read {
            return false;
        }
        if meta.len() == self.read {
            return true;
        }
        let stop = meta.len().min(self.read + MAX_ROUND);
        let mut chunk = vec![0u8; 256 << 10];
        while self.read < stop {
            let want = chunk.len().min((stop - self.read) as usize);
            let Ok(n) = self.file.read_at(&mut chunk[..want], self.read) else {
                break;
            };
            // Only whole lines: the last one may still be being written.
            let Some(end) = chunk[..n].iter().rposition(|b| *b == b'\n') else {
                if n == want && n > MAX_LINE {
                    self.read += n as u64; // not a line of ours
                    continue;
                }
                break;
            };
            let mut at = self.read;
            for line in chunk[..end].split(|b| *b == b'\n') {
                self.add(line, at);
                at += line.len() as u64 + 1;
            }
            self.read = at;
        }
        true
    }

    fn add(&mut self, line: &[u8], at: u64) {
        let Some((start, size, _)) = split(line) else {
            return;
        };
        let (Ok(size), Ok(at)) = (u32::try_from(size), u32::try_from(at)) else {
            return;
        };
        if size == 0 || start.checked_add(u64::from(size)).is_none() {
            return;
        }
        let end = start + u64::from(size);
        // Newer code replaces what lived at these addresses before.
        let before = self.code.range(..start).next_back();
        let overlaps = before.filter(|(s, v)| **s + u64::from(v.0) > start);
        if let Some(old) = overlaps.map(|(s, _)| *s) {
            self.code.remove(&old);
        }
        while let Some(old) = self.code.range(start..end).next().map(|(s, _)| *s) {
            self.code.remove(&old);
        }
        if self.code.len() < MAX_ENTRIES {
            self.code.insert(start, (size, at));
        }
    }

    pub fn find(&self, address: u64) -> Option<Frame> {
        let (start, (size, at)) = self.code.range(..=address).next_back()?;
        if address - start >= u64::from(*size) {
            return None;
        }
        let mut b = [0; MAX_LINE];
        let n = self.file.read_at(&mut b, u64::from(*at)).ok()?;
        let line = b[..n].split(|b| *b == b'\n').next()?;
        let (_, _, name) = split(line).filter(|l| l.0 == *start)?;
        Some(frame(&String::from_utf8_lossy(name)))
    }
}

#[cfg(test)]
pub fn try_line(line: &[u8]) {
    if let Some((_, _, name)) = split(line) {
        frame(&String::from_utf8_lossy(name));
    }
}

/// "7f12ab340c60 3f0 name of the function"
fn split(line: &[u8]) -> Option<(u64, u64, &[u8])> {
    let mut parts = line.splitn(3, |b| *b == b' ');
    let mut hex = || {
        let s = std::str::from_utf8(parts.next()?).ok()?;
        u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
    };
    Some((hex()?, hex()?, parts.next()?))
}

/// Every runtime writes names its own way.
fn frame(raw: &str) -> Frame {
    let (name, location, app) = parse(raw);
    Frame {
        name,
        location,
        file: "generated code".into(),
        origin: Origin::Generated,
        app,
    }
}

/// Name, place, and whether it is the application's own code. Scripts have no
/// packages to tell two functions `run` apart, so their file goes into the name.
fn parse(raw: &str) -> (String, Option<String>, bool) {
    // Python: "py::verify_token:/app/shop.py"
    if let Some(rest) = raw.strip_prefix("py::") {
        let (name, path) = rest.rsplit_once(':').unwrap_or((rest, ""));
        if !path.starts_with('/') {
            return (name.into(), None, false); // "<frozen importlib._bootstrap>"
        }
        let library = path.contains("/lib/python") && !path.contains("-packages/");
        let file = short(path);
        return (format!("{name} ({file})"), Some(file.into()), !library);
    }
    // V8: "JS:*verifyToken /app/shop.js:3:21", with a mark for the compiler used
    const JS: [&str; 5] = ["JS:", "LazyCompile:", "Function:", "Eval:", "Script:"];
    if let Some(rest) = JS.iter().find_map(|p| raw.strip_prefix(p)) {
        let rest = rest.trim_start_matches(['*', '~', '^', '+', '\'']);
        // Both a name ("get total") and a path may hold spaces.
        let (name, place) = [" /", " file://", " node:"]
            .iter()
            .filter_map(|p| rest.find(p))
            .min()
            .or_else(|| rest.rfind(' '))
            .map_or((rest, ""), |i| (&rest[..i], &rest[i + 1..]));
        // path:line:column
        let mut parts = place.rsplitn(3, ':');
        let (_column, line) = (parts.next(), parts.next());
        let (Some(line), Some(path)) = (line, parts.next().filter(|p| !p.is_empty())) else {
            return (name.into(), None, false);
        };
        let file = short(path);
        let place = format!("{file}:{line}");
        let name = match name {
            "" => format!("(anonymous {place})"),
            _ => format!("{name} ({file})"),
        };
        return (name, Some(place), !path.starts_with("node:"));
    }
    if raw.starts_with("stub") {
        return (String::new(), None, false);
    }
    dotnet(raw).unwrap_or_else(|| (raw.into(), None, false))
}

/// "/srv/app/cart/index.js" -> "cart/index.js": half of all files are an index.
fn short(path: &str) -> &str {
    let mut slashes = path.rmatch_indices('/');
    slashes.next();
    slashes.next().map_or(path, |(i, _)| &path[i + 1..])
}

/// .NET: "instance void [Shop] Demo.Cart::PriceItems(int32)[OptimizedTier1]"
fn dotnet(raw: &str) -> Option<(String, Option<String>, bool)> {
    let (assembly, rest) = raw.match_indices("] ").find_map(|(end, _)| {
        let start = raw[..end].rfind('[')? + 1;
        (start < end).then(|| (&raw[start..end], &raw[end + 2..]))
    })?;
    let (class, method) = rest.split_once("::")?;
    let method = method.split('(').next()?;
    let library = ["System", "Microsoft", "mscorlib", "netstandard"]
        .iter()
        .any(|p| assembly.split('.').next() == Some(p));
    Some((format!("{class}.{method}"), None, !library))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_each_runtime() {
        let f = |raw: &str| {
            let f = frame(raw);
            (f.name, f.location.unwrap_or_default(), f.app)
        };
        let s = |a: &str, b: &str, c: bool| (a.to_string(), b.to_string(), c);
        for (raw, name, place, app) in [
            (
                "JS:*verifyToken /app/shop.js:3:21",
                "verifyToken (app/shop.js)",
                "app/shop.js:3",
                true,
            ),
            (
                "JS:*'pay /srv/shop/cart/index.js:3:21",
                "pay (cart/index.js)",
                "cart/index.js:3",
                true,
            ),
            (
                "LazyCompile:~Shop.pay file:///app/my shop.mjs:12:3",
                "Shop.pay (app/my shop.mjs)",
                "app/my shop.mjs:12",
                true,
            ),
            (
                "JS:*get total /app/cart.js:7:12",
                "get total (app/cart.js)",
                "app/cart.js:7",
                true,
            ),
            (
                "JS:^ /app/x.js:1:1",
                "(anonymous app/x.js:1)",
                "app/x.js:1",
                true,
            ),
            (
                "JS:*emit node:events:466:44",
                "emit (node:events)",
                "node:events:466",
                false,
            ),
            ("Builtin:ArrayMap", "Builtin:ArrayMap", "", false),
            (
                "py::Shop.verify_token:/app/shop.py",
                "Shop.verify_token (app/shop.py)",
                "app/shop.py",
                true,
            ),
            (
                "py::dumps:/usr/local/lib/python3.12/json/__init__.py",
                "dumps (json/__init__.py)",
                "json/__init__.py",
                false,
            ),
            (
                "py::get:/usr/lib/python3.12/site-packages/requests/api.py",
                "get (requests/api.py)",
                "requests/api.py",
                true,
            ),
            (
                "py::_load:<frozen importlib._bootstrap>",
                "_load",
                "",
                false,
            ),
        ] {
            assert_eq!(f(raw), s(name, place, app), "{raw}");
        }
        assert_eq!(
            f("instance void [Shop] Demo.Cart::PriceItems()[OptimizedTier1OSR]"),
            s("Demo.Cart.PriceItems", "", true)
        );
        assert_eq!(
            f("int32[] [Shop] Demo.Shop+<>c::<Main>b__4_0(class [System.Runtime]System.Action)[Tier0]"),
            s("Demo.Shop+<>c.<Main>b__4_0", "", true)
        );
        assert_eq!(
            f("class [System.Private.CoreLib]System.String [System.Private.CoreLib] System.String::Concat(!!0)[PreJIT]"),
            s("System.String.Concat", "", false)
        );
        assert_eq!(
            f("stub<610> AllocateTemporaryEntryPoints"),
            s("", "", false)
        );
    }

    #[test]
    fn new_code_replaces_old_and_half_lines_wait() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("crp-{}", std::process::id()));
        let mut w = File::create(&path).unwrap();
        let mut m = PerfMap::of(File::open(&path).unwrap()).unwrap();
        write!(w, "1000 100 Stub:a\n0x1100 100 Stub:b\nnonsense\n1200 1").unwrap();
        assert!(m.refresh());
        assert_eq!(m.find(0x10ff).unwrap().name, "Stub:a");
        assert_eq!(m.find(0x1100).unwrap().name, "Stub:b");
        assert!(m.find(0x1200).is_none(), "that line is not finished");
        writeln!(w, "00 Stub:c\n1080 100 Stub:d").unwrap();
        assert!(m.refresh());
        assert_eq!(m.find(0x1210).unwrap().name, "Stub:c");
        assert_eq!(m.find(0x1090).unwrap().name, "Stub:d");
        assert!(m.find(0x1010).is_none() && m.find(0x1190).is_none());
        w.set_len(0).unwrap();
        assert!(!m.refresh(), "started over: open it again");
        std::fs::remove_file(path).unwrap();
    }
}
