// SPDX-License-Identifier: Apache-2.0
//! Address -> function and line, in every language we know how to read.
//!
//! | code | where its names come from |
//! |---|---|
//! | C, C++, Rust | the binary's symbols and DWARF |
//! | Go | the binary's own line table, which survives stripping |
//! | Java | the JVM's method tables, read from its memory |
//! | Node, Python 3.12+ | the perf map the runtime writes when asked to |

mod go;
mod jvm;
mod perfmap;
mod process;

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    os::unix::fs::MetadataExt,
    rc::{Rc, Weak},
};

use blazesym::{
    symbolize::{
        source::{Process, Source},
        Input, Symbolizer,
    },
    Pid,
};

use go::GoTable;
use jvm::{JavaCode, Jvm};
use perfmap::PerfMap;
use process::{Mappings, Memory};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Function {
    pub name: String,
    pub location: Option<String>,
}

impl Function {
    /// A group of code that has no name of its own: "[kernel]".
    pub fn group(name: &str) -> Self {
        Self {
            name: format!("[{name}]"),
            location: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    /// The process's own executable.
    Program,
    /// The same, written in Go.
    Go,
    /// A shared library.
    Library,
    /// Compiled at run time: Java, JavaScript, Python.
    Generated,
}

#[derive(Clone, Debug)]
struct Frame {
    /// Empty when nothing names this code.
    name: String,
    location: Option<String>,
    /// File the code was loaded from, for when it has no name.
    file: String,
    origin: Origin,
    /// Written by the application, not part of its language or runtime.
    app: bool,
}

impl Frame {
    fn unnamed(file: &str, origin: Origin) -> Self {
        Self {
            name: String::new(),
            location: None,
            file: file.into(),
            origin,
            app: false,
        }
    }
}

/// What we know about one process.
struct Target {
    /// Code from files stays where it is: resolved once.
    fixed: HashMap<u64, Frame>,
    /// Generated code moves and dies: resolved again in every round. One address
    /// can stand for several methods, inlined into each other.
    moving: HashMap<u64, Vec<Frame>>,
    mappings: Option<Mappings>,
    go: Option<Rc<GoTable>>,
    memory: Memory,
    jvm: Option<Jvm>,
    attempts: u8,
    map: Option<PerfMap>,
    /// The run-time sources above are up to date for this round.
    current: bool,
}

impl Target {
    fn frames(&self, ip: u64) -> impl Iterator<Item = &Frame> {
        let moving = self.moving.get(&ip).into_iter().flatten();
        self.fixed.get(&ip).into_iter().chain(moving)
    }
}

pub struct Symbols {
    native: Symbolizer,
    targets: HashMap<u32, Target>,
    tables: Tables,
    /// Whether a JVM's memory may be read.
    java: bool,
}

/// One table per binary, however many processes run it; None for binaries that
/// are not written in Go. By device, inode and time of change.
type Tables = HashMap<(u64, u64, i64), Option<Weak<GoTable>>>;

/// More distinct addresses than this in one process, or binaries on this node:
/// start over.
const MAX_FIXED: usize = 50_000;
const MAX_TABLES: usize = 4096;
/// A JVM that cannot be read after this many rounds never will be.
const MAX_ATTEMPTS: u8 = 10;

impl Symbols {
    pub fn new(java: bool) -> Self {
        Self {
            native: Symbolizer::builder().enable_inlined_fns(true).build(),
            targets: HashMap::new(),
            tables: HashMap::new(),
            java,
        }
    }

    /// Call once per batch of samples: what processes look like may have changed.
    pub fn new_round(&mut self) {
        for t in self.targets.values_mut() {
            t.moving.clear();
            t.mappings = None;
            t.memory.forget();
            t.current = false;
        }
    }

    /// The function that owns this stack, innermost address first.
    pub fn owner(&mut self, tgid: u32, exe: &str, stack: &[u64]) -> Function {
        let stack: Vec<u64> = stack
            .iter()
            .enumerate()
            // All but the first are return addresses: the call is just before.
            .map(|(i, ip)| if i == 0 { *ip } else { ip.saturating_sub(1) })
            .collect();
        self.resolve(tgid, exe, &stack);
        let Some(t) = self.targets.get(&tgid) else {
            return Function::group("unresolved");
        };
        let frames: Vec<&Frame> = stack.iter().flat_map(|ip| t.frames(*ip)).collect();
        owner(&frames)
    }

    /// True when this return address belongs to the application's own code.
    pub fn is_app(&mut self, tgid: u32, exe: &str, ip: u64) -> bool {
        let ip = ip.saturating_sub(1);
        self.resolve(tgid, exe, &[ip]);
        self.targets
            .get(&tgid)
            .is_some_and(|t| t.frames(ip).any(|f| f.app))
    }

    pub fn forget(&mut self, tgid: u32) {
        self.targets.remove(&tgid);
    }

    pub fn retain(&mut self, alive: impl Fn(u32) -> bool) {
        self.targets.retain(|t, _| alive(*t));
        if self.tables.len() > MAX_TABLES {
            self.tables = HashMap::new();
        }
    }

    fn resolve(&mut self, tgid: u32, exe: &str, stack: &[u64]) {
        let t = match self.targets.get_mut(&tgid) {
            Some(t) => t,
            None => {
                let go = go_table(&mut self.tables, tgid);
                self.targets.entry(tgid).or_insert(Target {
                    fixed: HashMap::new(),
                    moving: HashMap::new(),
                    mappings: None,
                    go,
                    memory: Memory::new(tgid),
                    jvm: None,
                    attempts: 0,
                    map: None,
                    current: false,
                })
            }
        };
        let missing: HashSet<u64> = stack
            .iter()
            .copied()
            .filter(|ip| !t.fixed.contains_key(ip) && !t.moving.contains_key(ip))
            .collect();
        if missing.is_empty() {
            return;
        }
        if t.fixed.len() > MAX_FIXED {
            t.fixed = HashMap::new();
        }
        if t.mappings.is_none() {
            t.mappings = Mappings::read(tgid);
        }
        let Some(mappings) = &t.mappings else {
            return; // process already gone
        };
        let mut native = Vec::new();
        for ip in missing {
            let Some(region) = mappings.find(ip) else {
                continue; // not code: the stack was followed too far
            };
            // A program can itself live in memory only.
            let own = region.path == exe;
            if !own && region.is_generated() {
                if !t.current {
                    t.current = true;
                    match mappings.jvm {
                        Some(base) if self.java && t.jvm.is_none() && t.attempts < MAX_ATTEMPTS => {
                            t.attempts += 1;
                            match Jvm::open(&mut t.memory, base) {
                                Ok(jvm) => t.jvm = Some(jvm),
                                Err(e) if t.attempts == MAX_ATTEMPTS => {
                                    eprintln!("no Java names for process {tgid}: {e:#}");
                                }
                                Err(_) => {} // it may still be starting
                            }
                        }
                        _ => {}
                    }
                    if !t.map.as_mut().is_some_and(PerfMap::refresh) {
                        t.map = PerfMap::open(tgid);
                        if let Some(m) = &mut t.map {
                            m.refresh();
                        }
                    }
                }
                let java = t.jvm.as_ref().and_then(|j| j.find(&mut t.memory, ip));
                let frames = java
                    .map(java_frames)
                    .or_else(|| Some(vec![t.map.as_ref()?.find(ip)?]))
                    .unwrap_or_else(|| vec![Frame::unnamed("generated code", Origin::Generated)]);
                t.moving.insert(ip, frames);
                continue;
            }
            if region.path == process::VDSO {
                t.fixed.insert(ip, Frame::unnamed("vdso", Origin::Library));
                continue;
            }
            let go = t.go.as_ref().filter(|_| own);
            match go.and_then(|g| g.find(ip - region.start + region.offset)) {
                Some(f) => {
                    t.fixed.insert(
                        ip,
                        Frame {
                            app: !go::is_standard(&f.name),
                            name: f.name,
                            location: f.location,
                            file: file_name(&region.path),
                            origin: Origin::Go,
                        },
                    );
                }
                None => native.push((ip, own, file_name(&region.path))),
            }
        }
        if native.is_empty() {
            return;
        }
        // All at once is cheapest. But one file we cannot read fails the whole
        // call, so then every file stands on its own.
        let name = |some: &[(u64, bool, String)]| {
            let addresses: Vec<u64> = some.iter().map(|n| n.0).collect();
            names(&self.native, tgid, &addresses)
        };
        let found = match name(&native) {
            Some(names) => native.into_iter().zip(names).collect(),
            None => {
                native.sort_by(|a, b| a.2.cmp(&b.2));
                let mut found = Vec::new();
                for some in native.chunk_by(|a, b| a.2 == b.2) {
                    let names =
                        name(some).unwrap_or_else(|| vec![(String::new(), None); some.len()]);
                    found.extend(some.iter().cloned().zip(names));
                }
                found
            }
        };
        for ((ip, own, file), (name, location)) in found {
            t.fixed.insert(
                ip,
                Frame {
                    app: own && !name.is_empty() && !is_runtime(&name),
                    name,
                    location,
                    file,
                    origin: if own {
                        Origin::Program
                    } else {
                        Origin::Library
                    },
                },
            );
        }
    }
}

/// Function and place of each address in a file, from its symbols.
fn names(
    symbolizer: &Symbolizer,
    tgid: u32,
    addresses: &[u64],
) -> Option<Vec<(String, Option<String>)>> {
    // map_files also resolves deleted binaries but needs CAP_CHECKPOINT_RESTORE;
    // the plain path is enough for everything else. Debug information may be
    // broken or packed in a way we cannot read; names do not depend on it.
    let ways = [(true, true), (false, true), (true, false), (false, false)];
    let results = ways.into_iter().find_map(|(map_files, debug_syms)| {
        let mut p = Process::new(Pid::from(tgid));
        p.map_files = map_files;
        p.debug_syms = debug_syms;
        p.perf_map = false; // ours is bounded and stays inside the container
        let source = Source::Process(p);
        symbolizer
            .symbolize(&source, Input::AbsAddr(addresses))
            .ok()
    })?;
    let named = results.iter().map(|found| {
        // The emitted function, not a helper inlined into it: that is the unit a
        // developer can find, profile and fix.
        let Some(s) = found.as_sym() else {
            return (String::new(), None);
        };
        let place = s.code_info.as_deref().map(|c| {
            let file = c.file.to_string_lossy();
            c.line
                .map_or_else(|| file.to_string(), |l| format!("{file}:{l}"))
        });
        (s.name.to_string(), place)
    });
    Some(named.collect())
}

/// The table of this process's binary, shared with others that run the same one.
fn go_table(tables: &mut Tables, tgid: u32) -> Option<Rc<GoTable>> {
    let file = File::open(format!("/proc/{tgid}/exe")).ok()?;
    let meta = file.metadata().ok()?;
    let key = (meta.dev(), meta.ino(), meta.ctime());
    match tables.get(&key) {
        Some(None) => return None,
        Some(Some(known)) => {
            if let Some(table) = known.upgrade() {
                return Some(table);
            }
        }
        None => {}
    }
    let table = GoTable::open(file).map(Rc::new);
    tables.insert(key, table.as_ref().map(Rc::downgrade));
    table
}

fn java_frames(code: JavaCode) -> Vec<Frame> {
    let methods = match code {
        JavaCode::Methods(m) => m,
        JavaCode::Internal(kind) => {
            let what = match kind.as_str() {
                "Interpreter" => "java interpreter",
                _ => "java stubs",
            };
            return vec![Frame::unnamed(what, Origin::Generated)];
        }
    };
    methods
        .into_iter()
        .map(|m| Frame {
            app: !jvm::is_standard(&m.name),
            name: m.name,
            location: m.location,
            file: "java".into(),
            origin: Origin::Generated,
        })
        .collect()
}

/// Picks the frame that owns the cost of a stack, innermost first: the nearest
/// code the application's authors wrote. Runtime plumbing never owns a cost; the
/// code that called it does.
fn owner(frames: &[&Frame]) -> Function {
    let named = |f: &Frame| Function {
        name: f.name.clone(),
        location: f.location.clone(),
    };
    let first = |test: &dyn Fn(&Frame) -> bool| frames.iter().copied().find(|f| test(f));
    let named_and = |o: Origin| move |f: &Frame| f.origin == o && !f.name.is_empty();

    // Scripts first: below them the program is only their interpreter.
    if let Some(f) =
        first(&|f| f.app && f.origin == Origin::Generated).or_else(|| first(&|f| f.app))
    {
        return named(f);
    }
    if let Some(f) = go_background(frames) {
        return f;
    }
    if let Some(f) = first(&named_and(Origin::Generated)) {
        return named(f);
    }
    // The program's own code, but nothing says what it is called.
    if let Some(f) = first(&|f| f.origin == Origin::Program && f.name.is_empty()) {
        return Function::group(&f.file);
    }
    match frames.first() {
        Some(f) if f.name.is_empty() => Function::group(&f.file),
        Some(f) => named(f),
        None => Function::group("unresolved"),
    }
}

/// Work a Go program does with none of its own code on the stack: say what kind,
/// not which of a hundred runtime helpers was hit.
fn go_background(frames: &[&Frame]) -> Option<Function> {
    let go = || frames.iter().filter(|f| f.origin == Origin::Go);
    let outermost = go().next_back()?;
    const COLLECTOR: [&str; 5] = [
        "runtime.gcBgMarkWorker",
        "runtime.gcDrain",
        "runtime.gcStart",
        "runtime.bgsweep",
        "runtime.bgscavenge",
    ];
    if go().any(|f| COLLECTOR.iter().any(|c| f.name.starts_with(c))) {
        return Some(Function::group("go garbage collector"));
    }
    // Where the goroutine began: "net/http.(*conn).serve".
    let begin = go().rfind(|f| !f.name.starts_with("runtime."));
    Some(match begin {
        Some(f) if !f.name.starts_with("internal/runtime/") => Function {
            name: f.name.clone(),
            location: f.location.clone(),
        },
        _ if outermost.name.is_empty() => Function::group(&outermost.file),
        _ => Function::group("go runtime"),
    })
}

fn file_name(path: &str) -> String {
    let path = path.trim_end_matches(" (deleted)");
    path.rsplit('/').next().unwrap_or(path).into()
}

/// The language's own code inside a Rust or C program.
fn is_runtime(name: &str) -> bool {
    const PREFIX: [&str; 9] = [
        "std::", "core::", "alloc::", "<core::", "<alloc::", "<std::", "__rust", "_start", "__libc",
    ];
    PREFIX.iter().any(|p| name.starts_with(p))
        || [" as std::", " as core::", " as alloc::"]
            .iter()
            .any(|p| name.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_frames_are_never_owners() {
        for n in [
            "std::io::write",
            "<i32 as std::sys::IsMinusOne>::is_minus_one",
            "__libc_start_main",
        ] {
            assert!(is_runtime(n), "{n}");
        }
        for n in ["auth_worker::verify_token", "main", "standard_deviation"] {
            assert!(!is_runtime(n), "{n}");
        }
    }

    fn frame(origin: Origin, name: &str, app: bool) -> Frame {
        Frame {
            name: name.into(),
            location: None,
            file: match origin {
                Origin::Library => "libssl.so.3",
                Origin::Generated => "generated code",
                _ => "shop",
            }
            .into(),
            origin,
            app,
        }
    }

    fn owner_of(frames: &[Frame]) -> String {
        owner(&frames.iter().collect::<Vec<_>>()).name
    }

    #[test]
    fn the_nearest_application_code_owns_the_cost() {
        use Origin::*;
        let f = frame;
        for (want, stack) in [
            (
                "shop::pay",
                vec![
                    f(Library, "memcpy", false),
                    f(Program, "core::fmt::write", false),
                    f(Program, "shop::pay", true),
                    f(Program, "main", true),
                ],
            ),
            // The interpreter's own functions do not own what a script does.
            (
                "verifyToken",
                vec![
                    f(Program, "v8::internal::Runtime_StringAdd", true),
                    f(Generated, "Builtin:StringAdd", false),
                    f(Generated, "verifyToken", true),
                    f(Program, "node::Start", true),
                ],
            ),
            (
                "java.util.HashMap.get",
                vec![
                    f(Library, "memcpy", false),
                    f(Generated, "java.util.HashMap.get", false),
                ],
            ),
            (
                "[shop]",
                vec![f(Library, "memcpy", false), f(Program, "", false)],
            ),
            (
                "[libssl.so.3]",
                vec![f(Library, "", false), f(Library, "start_thread", false)],
            ),
            ("[generated code]", vec![f(Generated, "", false)]),
            ("[unresolved]", vec![]),
        ] {
            assert_eq!(owner_of(&stack), want);
        }
    }

    #[test]
    fn go_background_work_is_grouped() {
        let g = |n: &str| frame(Origin::Go, n, false);
        for (want, stack) in [
            (
                "[go garbage collector]",
                vec![
                    g("runtime.scanobject"),
                    g("runtime.gcDrain"),
                    g("runtime.systemstack"),
                ],
            ),
            (
                "net/http.(*conn).serve",
                vec![
                    g("internal/runtime/syscall.Syscall6"),
                    g("net.(*conn).Read"),
                    g("net/http.(*conn).serve"),
                    g("runtime.goexit"),
                ],
            ),
            ("[go runtime]", vec![g("runtime.futex"), g("runtime.mcall")]),
        ] {
            assert_eq!(owner_of(&stack), want);
        }
    }
}
