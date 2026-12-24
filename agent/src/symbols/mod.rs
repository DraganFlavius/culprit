// SPDX-License-Identifier: Apache-2.0
//! Address -> function and line, in every language we know how to read.
//!
//! | code | where its names come from |
//! |---|---|
//! | C, C++, Rust | the binary's symbols and DWARF |
//! | Go | the binary's own line table, which survives stripping |
//! | Java | the JVM's method tables, read from its memory |
//! | Node, Python 3.12+ | the perf map the runtime writes when asked to |

mod cfi;
mod elf;
#[cfg(test)]
mod fuzz;
mod go;
mod jvm;
pub mod native;
mod perfmap;
mod process;
mod walk;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fs::File,
    os::unix::fs::MetadataExt,
    rc::Rc,
};

use cfi::Cfi;
use elf::Elf;
use go::GoTable;
use jvm::{JavaCode, JavaFrame, JavaMethod, Jvm};
use native::{Native, Subject};
use perfmap::PerfMap;
use process::{Mappings, Memory, Region};
use walk::Interpreted;
pub use walk::{Registers, Snapshot};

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

/// Who pays for a sample.
#[derive(Debug)]
pub struct Owner {
    pub function: Function,
    /// No application code was found, but this address of the stack, which was not
    /// copied, leads on.
    pub missed: Option<u64>,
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
    tgid: u32,
    /// The path of its program, as the process sees it.
    exe: String,
    /// Code from files stays where it is: resolved once.
    fixed: HashMap<u64, Frame>,
    /// Generated code moves and dies: resolved again in every round. One address
    /// can stand for several methods, inlined into each other.
    moving: HashMap<u64, Vec<Frame>>,
    interpreted: HashMap<Interpreted, Option<Frame>>,
    java_frames: HashMap<u64, Option<JavaFrame>>,
    /// How far Go code has moved the stack pointer, by address.
    moved: HashMap<u64, Option<u64>>,
    mappings: Option<Mappings>,
    /// By start of their mapping.
    binaries: HashMap<u64, Option<Rc<Binary>>>,
    memory: Memory,
    jvm: Option<Jvm>,
    attempts: u8,
    map: Option<PerfMap>,
    /// The run-time sources above have been read in this round, and how often
    /// they may still be read again for something newer.
    current: bool,
    again: u8,
}

/// A frame of a walked stack.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// An address inside the call, not the one it returns to.
    Code(u64),
    Interpreted(Interpreted),
}

/// What one file tells about its code.
struct Binary {
    subject: Subject,
    go: Option<GoTable>,
    cfi: Option<RefCell<Cfi>>,
}

/// Addresses in one file, and where in it they are.
struct Unnamed {
    path: Rc<str>,
    binary: Rc<Binary>,
    origin: Origin,
    code: Vec<(u64, u64)>,
}

/// Device, inode and time of change.
type Identity = (u64, u64, i64);

pub struct Symbols {
    native: Native,
    targets: HashMap<u32, Target>,
    /// One per file, however many processes use it, and when it was last needed.
    binaries: HashMap<Identity, (Rc<Binary>, u32)>,
    vdso: Option<RefCell<Cfi>>,
    round: u32,
    /// Whether a JVM's memory may be read.
    java: bool,
}

/// More distinct addresses than this in one process: start over.
const MAX_FIXED: usize = 50_000;
/// A JVM that cannot be read after this many rounds never will be.
const MAX_ATTEMPTS: u8 = 10;
const MAX_FRAMES: usize = 64;
/// Files stay open this many rounds after their last use. Longer would keep the
/// disk space of a deleted container occupied.
const KEEP_OPEN: u32 = 2;
/// How often per round we look for code that is newer than what we have read.
const LOOK_AGAIN: u8 = 4;

impl Symbols {
    pub fn new(java: bool) -> Self {
        Self {
            native: Native::new(),
            targets: HashMap::new(),
            binaries: HashMap::new(),
            vdso: vdso().map(RefCell::new),
            round: 0,
            java,
        }
    }

    /// Call every few seconds: what processes look like may have changed.
    pub fn new_round(&mut self) {
        self.round = self.round.wrapping_add(1);
        for t in self.targets.values_mut() {
            t.moving.clear();
            t.interpreted.clear();
            t.java_frames.clear();
            t.mappings = None;
            t.memory.forget();
            t.current = false;
            t.again = LOOK_AGAIN;
        }
        self.native.new_round();
        let round = self.round;
        self.binaries.retain(|_, (b, used)| {
            Rc::strong_count(b) > 1 || round.wrapping_sub(*used) <= KEEP_OPEN
        });
    }

    /// The function that owns what a thread was doing.
    pub fn owner(&mut self, tgid: u32, exe: &str, seen: &Snapshot) -> Owner {
        let mut t = self
            .targets
            .remove(&tgid)
            .filter(|t| t.exe == exe)
            .unwrap_or_else(|| Target::new(tgid, exe));
        t.catch_up();
        let (places, missed) = self.walk(&mut t, seen);
        let code: Vec<u64> = places
            .iter()
            .filter_map(|p| match p {
                Place::Code(at) => Some(*at),
                Place::Interpreted(_) => None,
            })
            .collect();
        self.resolve(&mut t, &code);
        let mut frames: Vec<&Frame> = Vec::with_capacity(places.len());
        for p in &places {
            match p {
                Place::Code(at) => {
                    frames.extend(t.fixed.get(at));
                    frames.extend(t.moving.get(at).into_iter().flatten());
                }
                Place::Interpreted(i) => {
                    frames.extend(t.interpreted.get(i).and_then(Option::as_ref));
                }
            }
        }
        let background = background(&frames, seen.thread).is_some();
        let owner = Owner {
            function: owner(&frames, seen.thread),
            missed: missed.filter(|_| !background && !frames.iter().any(|f| f.app)),
        };
        self.targets.insert(tgid, t);
        owner
    }

    pub fn forget(&mut self, tgid: u32) {
        self.targets.remove(&tgid);
    }

    pub fn retain(&mut self, alive: impl Fn(u32) -> bool) {
        self.targets.retain(|t, _| alive(*t));
    }

    /// Every frame we can find, innermost first, and the address on the stack that
    /// would have led further.
    fn walk(&mut self, t: &mut Target, seen: &Snapshot) -> (Vec<Place>, Option<u64>) {
        let mut places = Vec::with_capacity(16);
        let mut r = seen.registers;
        let mut missed = None;
        for depth in 0..MAX_FRAMES {
            let innermost = depth == 0;
            let at = if innermost { r.ip } else { r.ip - 1 };
            let Some(region) = t.region(at) else {
                break; // the stack was followed too far
            };
            places.push(Place::Code(at));
            seen.missed.set(None);
            let next = if t.is_generated(&region) {
                self.step_generated(t, seen, r, at, innermost, &mut places)
            } else {
                self.step_binary(t, seen, r, at, innermost, &region)
            };
            match next {
                // A caller's frame is always further up.
                Some(n) if n.ip != 0 && n.sp >= r.sp && n != r => r = n,
                Some(_) => break,
                None => {
                    missed = seen.missed.get();
                    break;
                }
            }
        }
        // The kernel's own walk sees further, but not every function.
        let rest = seen.chain.iter().skip(1).map(|ip| ip.saturating_sub(1));
        let known = places.len();
        for at in rest {
            let again = |p: &Place| matches!(p, Place::Code(a) if *a == at);
            if !places[..known].iter().any(again) {
                places.push(Place::Code(at));
            }
        }
        (places, missed)
    }

    fn step_generated(
        &mut self,
        t: &mut Target,
        seen: &Snapshot,
        r: Registers,
        at: u64,
        innermost: bool,
        places: &mut Vec<Place>,
    ) -> Option<Registers> {
        t.read_runtime(self.java);
        match t.java_frame(at) {
            Some(JavaFrame::Sized(n)) => {
                let next = seen.sized(r, n);
                if !innermost || next.is_some_and(|n| t.is_return(n.ip)) {
                    return next;
                }
                // Stopped on its last instructions, with the frame half gone.
                let popped = Registers { sp: r.sp + 8, ..r };
                [r, popped]
                    .into_iter()
                    .filter_map(|r| seen.frameless(r))
                    .find(|n| t.is_return(n.ip))
            }
            Some(JavaFrame::Unfinished) if innermost => seen.frameless(r),
            Some(JavaFrame::Interpreter) => {
                let (next, what) = seen.interpreted(r)?;
                places.push(Place::Interpreted(what));
                if !t.interpreted.contains_key(&what) {
                    let method = t.java(|j, m| j.interpreted(m, &what));
                    t.interpreted.insert(what, method.map(java_frame));
                }
                Some(next)
            }
            // Hand-written: hashes and copies use every register there is.
            Some(JavaFrame::Pointed | JavaFrame::Unfinished) => seen
                .pointed(r)
                .filter(|n| t.is_return(n.ip) && t.follows_a_call(n.ip))
                .or_else(|| {
                    t.guess(seen, r, |t, ip| {
                        matches!(t.java_frame(ip), Some(JavaFrame::Sized(_)))
                    })
                }),
            // Every other runtime we know keeps frame pointers in what it compiles.
            None => seen.pointed(r),
        }
    }

    fn step_binary(
        &mut self,
        t: &mut Target,
        seen: &Snapshot,
        r: Registers,
        at: u64,
        innermost: bool,
        region: &Region,
    ) -> Option<Registers> {
        let offset = at - region.start + region.offset;
        let rule = if &*region.path == process::VDSO {
            self.vdso.as_ref().and_then(|c| c.borrow_mut().rule(offset))
        } else {
            let binary = self.binary(t, region)?;
            if let Some(go) = &binary.go {
                let moved = *t.moved.entry(at).or_insert_with(|| go.frame(offset));
                if let Some(moved) = moved {
                    return seen.go(r, moved, innermost);
                }
            }
            binary
                .cfi
                .as_ref()
                .and_then(|c| c.borrow_mut().rule(offset))
        };
        match rule {
            Some(rule) => seen.native(r, rule, innermost),
            None => seen
                .pointed(r)
                .filter(|n| t.is_return(n.ip))
                .or_else(|| t.guess(seen, r, |_, _| true)),
        }
    }

    fn binary(&mut self, t: &mut Target, region: &Region) -> Option<Rc<Binary>> {
        if let Some(b) = t.binaries.get(&region.start) {
            return b.clone();
        }
        let own = *region.path == *t.exe;
        let mut open = || {
            let pid = t.tgid;
            let exact = if own {
                format!("/proc/{pid}/exe")
            } else {
                format!("/proc/{pid}/map_files/{:x}-{:x}", region.start, region.end)
            };
            let file = File::open(exact)
                .ok()
                .or_else(|| process::open_inside(pid, &region.path))?;
            let meta = file.metadata().ok()?;
            let identity = (meta.dev(), meta.ino(), meta.ctime());
            let known = self.binaries.entry(identity);
            let (binary, used) = known.or_insert_with(|| {
                let elf = file.try_clone().ok().and_then(Elf::open).map(Rc::new);
                let binary = Binary {
                    subject: Subject::new(file),
                    go: elf.clone().filter(|_| own).and_then(GoTable::open),
                    cfi: elf.and_then(Cfi::open).map(RefCell::new),
                };
                (Rc::new(binary), 0)
            });
            *used = self.round;
            Some(binary.clone())
        };
        let binary = open();
        t.binaries.insert(region.start, binary.clone());
        binary
    }

    /// Names all these addresses, as far as anything names them.
    fn resolve(&mut self, t: &mut Target, code: &[u64]) {
        let missing: HashSet<u64> = code
            .iter()
            .copied()
            .filter(|at| !t.fixed.contains_key(at) && !t.moving.contains_key(at))
            .collect();
        if t.fixed.len() > MAX_FIXED {
            t.fixed = HashMap::new();
            t.moved = HashMap::new();
        }
        // Code that only symbols can name, by the file it is in.
        let mut native: HashMap<u64, Unnamed> = HashMap::new();
        for at in missing {
            let Some(region) = t.region(at) else {
                continue; // not code
            };
            if t.is_generated(&region) {
                t.read_runtime(self.java);
                let frames = t
                    .java(|j, m| j.find(m, at))
                    .map(java_frames)
                    .or_else(|| Some(vec![t.mapped(at)?]))
                    .unwrap_or_else(|| vec![Frame::unnamed("generated code", Origin::Generated)]);
                t.moving.insert(at, frames);
                continue;
            }
            let file = file_name(&region.path);
            if &*region.path == process::VDSO {
                t.fixed.insert(at, Frame::unnamed("vdso", Origin::Library));
                continue;
            }
            let origin = if *region.path == *t.exe {
                Origin::Program
            } else {
                Origin::Library
            };
            let Some(binary) = self.binary(t, &region) else {
                t.fixed.insert(at, Frame::unnamed(&file, origin));
                continue;
            };
            let offset = at - region.start + region.offset;
            let go = binary.go.as_ref().filter(|_| origin == Origin::Program);
            if let Some(f) = go.and_then(|go| go.find(offset)) {
                let frame = Frame {
                    app: !go::is_standard(&f.name),
                    name: f.name,
                    location: f.location,
                    file,
                    origin: Origin::Go,
                };
                t.fixed.insert(at, frame);
                continue;
            }
            native
                .entry(region.start)
                .or_insert_with(|| Unnamed {
                    path: region.path.clone(),
                    binary,
                    origin,
                    code: Vec::new(),
                })
                .code
                .push((at, offset));
        }
        for n in native.into_values() {
            let file = file_name(&n.path);
            let offsets: Vec<u64> = n.code.iter().map(|c| c.1).collect();
            let Some(names) = self.native.names(&n.path, &n.binary.subject, &offsets) else {
                // Not now, but perhaps in the next round.
                for (at, _) in n.code {
                    t.moving.insert(at, vec![Frame::unnamed(&file, n.origin)]);
                }
                continue;
            };
            for ((at, _), (name, location)) in n.code.into_iter().zip(names) {
                let frame = Frame {
                    app: n.origin == Origin::Program && !name.is_empty() && !is_runtime(&name),
                    name,
                    location,
                    file: file.clone(),
                    origin: n.origin,
                };
                t.fixed.insert(at, frame);
            }
        }
    }
}

impl Target {
    fn new(tgid: u32, exe: &str) -> Self {
        Self {
            tgid,
            exe: exe.into(),
            fixed: HashMap::new(),
            moving: HashMap::new(),
            interpreted: HashMap::new(),
            java_frames: HashMap::new(),
            moved: HashMap::new(),
            mappings: None,
            binaries: HashMap::new(),
            memory: Memory::new(tgid),
            jvm: None,
            attempts: 0,
            map: None,
            current: false,
            again: LOOK_AGAIN,
        }
    }

    /// Names found earlier in this round may belong to code that is gone.
    fn catch_up(&mut self) {
        if self.current && self.map.as_mut().is_some_and(PerfMap::catch_up) {
            self.moving.clear();
        }
    }

    /// Something was not where we looked: allows for one look at newer data.
    fn look_again(&mut self) -> bool {
        self.again = self.again.saturating_sub(1);
        self.again > 0
    }

    fn region(&mut self, at: u64) -> Option<Region> {
        if self.mappings.is_none() {
            self.mappings = Mappings::read(self.tgid);
        }
        if let Some(r) = self.mappings.as_ref()?.find(at) {
            return Some(r.clone());
        }
        None
    }

    /// A program can itself live in memory only; that is not generated code.
    fn is_generated(&self, region: &Region) -> bool {
        region.is_generated() && *region.path != *self.exe
    }

    /// Whether execution can return to this address.
    fn is_return(&mut self, ip: u64) -> bool {
        ip > 1 && self.region(ip - 1).is_some()
    }

    /// Gets ready to name what a runtime compiled.
    fn read_runtime(&mut self, java: bool) {
        if self.current {
            return;
        }
        self.current = true;
        let base = self.mappings.as_ref().and_then(|m| m.jvm);
        if let Some(base) = base.filter(|_| java && self.jvm.is_none()) {
            if self.attempts < MAX_ATTEMPTS {
                self.attempts += 1;
                match Jvm::open(&mut self.memory, base) {
                    Ok(jvm) => self.jvm = Some(jvm),
                    Err(e) if self.attempts == MAX_ATTEMPTS => {
                        eprintln!("no Java names for process {}: {e:#}", self.tgid);
                    }
                    Err(_) => {} // it may still be starting
                }
            }
        }
        if !self.map.as_mut().is_some_and(PerfMap::refresh) {
            self.map = PerfMap::open(self.tgid);
            if let Some(m) = &mut self.map {
                m.refresh();
            }
        }
    }

    /// Asks the JVM's tables, a second time if they may have changed since.
    fn java<T>(&mut self, ask: impl Fn(&Jvm, &mut Memory) -> Option<T>) -> Option<T> {
        let jvm = self.jvm.as_ref()?;
        if let Some(found) = ask(jvm, &mut self.memory) {
            return Some(found);
        }
        if !self.look_again() {
            return None;
        }
        self.memory.forget();
        ask(self.jvm.as_ref()?, &mut self.memory)
    }

    fn java_frame(&mut self, at: u64) -> Option<JavaFrame> {
        if let Some(known) = self.java_frames.get(&at) {
            return *known;
        }
        let frame = self.java(|j, m| j.frame(m, at));
        self.java_frames.insert(at, frame);
        frame
    }

    fn mapped(&mut self, at: u64) -> Option<Frame> {
        if let Some(f) = self.map.as_ref()?.find(at) {
            return Some(f);
        }
        if !self.look_again() || !self.map.as_mut()?.refresh() {
            return None;
        }
        self.map.as_ref()?.find(at)
    }

    /// For code that nothing describes, such as Alpine's C library: the nearest
    /// word on the stack that follows a call instruction.
    fn guess(
        &mut self,
        seen: &Snapshot,
        r: Registers,
        fits: impl Fn(&mut Self, u64) -> bool,
    ) -> Option<Registers> {
        let (from, bytes) = seen.stack[0];
        let words = bytes.len() as u64 / 8;
        let first = r.sp.checked_sub(from)?.div_ceil(8);
        for i in first..words {
            let slot = from.checked_add(i * 8)?;
            let ip = seen.word(slot)?;
            if !self.is_return(ip) || !self.follows_a_call(ip) || !fits(self, ip - 1) {
                continue;
            }
            // The caller's frame pointer was saved on the way, or never touched.
            let saved = (first..i).rev().find_map(|j| {
                let fp = seen.word(from + j * 8)?;
                let next = seen.word(fp.checked_add(8)?)?;
                self.is_return(next).then_some(fp)
            });
            return Some(Registers {
                ip,
                sp: slot + 8,
                fp: saved.unwrap_or(r.fp),
                lr: 0,
            });
        }
        None
    }

    fn follows_a_call(&mut self, ip: u64) -> bool {
        let mut b = [0u8; 8];
        if self.memory.read(ip.saturating_sub(8), &mut b).is_none() {
            return false;
        }
        if cfg!(target_arch = "aarch64") {
            let i = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            return i & 0xfc00_0000 == 0x9400_0000 || i & 0xffff_fc1f == 0xd63f_0000;
        }
        // call rel32, or call through a register or memory: ff /2, 2 to 7 bytes.
        b[3] == 0xe8 || (2..=7).any(|n| b[8 - n] == 0xff && b[9 - n] >> 3 & 7 == 2)
    }
}

/// The kernel's code in every process is the same as in ours.
fn vdso_image() -> Vec<u8> {
    // SAFETY: only asks the C library for a number.
    let base = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) };
    let mut memory = Memory::new(std::process::id());
    let mut image = Vec::new();
    let mut page = [0; 4096];
    while image.len() < 16 * page.len() {
        if memory.read(base + image.len() as u64, &mut page).is_none() {
            break;
        }
        image.extend_from_slice(&page);
    }
    image
}

fn vdso() -> Option<Cfi> {
    Cfi::open(Rc::new(Elf::from_memory(vdso_image())?))
}

fn java_frame(m: JavaMethod) -> Frame {
    Frame {
        app: !jvm::is_standard(&m.name),
        name: m.name,
        location: m.location,
        file: "java".into(),
        origin: Origin::Generated,
    }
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
    methods.into_iter().map(java_frame).collect()
}

/// Picks the frame that owns the cost of a stack, innermost first: the nearest
/// code the application's authors wrote. Runtime plumbing never owns a cost; the
/// code that called it does.
fn owner(frames: &[&Frame], thread: &str) -> Function {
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
    if let Some(f) = go_background(frames).or_else(|| background(frames, thread)) {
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

/// Threads on which a runtime works for itself. Collecting garbage and compiling
/// are costs of their own, not of whatever helper was hit.
fn background(frames: &[&Frame], thread: &str) -> Option<Function> {
    let thread = |names: &[&str]| names.iter().any(|n| thread.starts_with(n));
    let called = |names: &[&str]| {
        let mut all = frames.iter().map(|f| &f.name);
        all.any(|f| names.iter().any(|n| f.contains(n)))
    };
    let file = |name: &str| frames.iter().any(|f| f.file == name);
    let group = if file("libjvm.so") {
        if thread(&["C1 Comp", "C2 Comp"]) || called(&["CompileBroker::"]) {
            "java compiler"
        } else if thread(&[
            "GC Thread",
            "G1 ",
            "ParGC",
            "Shenandoah",
            "ZWorker",
            "ZDriver",
        ]) || called(&[
            "GangWorker::",
            "WorkerThread::",
            "GCTaskThread::",
            "GCThread::",
        ]) {
            "java garbage collector"
        } else {
            return None;
        }
    } else if file("libcoreclr.so") || file("libclrgc.so") || file("libclrjit.so") {
        if thread(&[".NET Server GC", ".NET BGC"]) || file("libclrgc.so") {
            ".net garbage collector"
        } else if thread(&[".NET Tiered"]) || file("libclrjit.so") {
            ".net compiler"
        } else {
            return None;
        }
    } else if called(&["v8::internal::"]) {
        if called(&["Marking", "Scaveng", "Sweep", "Evacuat"]) {
            "javascript garbage collector"
        } else if called(&["v8::internal::compiler::", "maglev::", "CompilationJob"]) {
            "javascript compiler"
        } else {
            return None;
        }
    } else {
        return None;
    };
    Some(Function::group(group))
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

/// The language's own code inside a Rust, C or C++ program.
fn is_runtime(name: &str) -> bool {
    // hashbrown is the hash table inside Rust's std.
    const CRATES: [&str; 4] = ["std::", "core::", "alloc::", "hashbrown::"];
    const PREFIX: [&str; 9] = [
        "__rust",
        "_start",
        "_init",
        "__libc",
        "__gnu_cxx::",
        // Node's program is only the runtime of what it runs.
        "v8::",
        "cppgc::",
        "node::",
        "Builtins_",
    ];
    let name = without_types(name);
    // "<core::iter::Map<..> as shop::Total>::total" is std's type in our trait,
    // "<shop::Cart as core::fmt::Display>::fmt" is ours in std's.
    let kind = name.trim_start_matches(['<', '&']);
    let of_std = |s: &str| CRATES.iter().any(|c| s.starts_with(c));
    let implements_std = || {
        let (this, of) = kind.split_once(" as ").unwrap_or((kind, ""));
        of_std(of) && !this.contains("::")
    };
    of_std(kind)
        || implements_std()
        || PREFIX.iter().any(|p| name.starts_with(p))
        || is_built_in(name)
}

/// "<u64>::fmt", "<[shop::Item]>::sort": only the language itself can add
/// functions to its built-in types.
fn is_built_in(name: &str) -> bool {
    const TYPES: [&str; 17] = [
        "bool", "char", "str", "f32", "f64", "i8", "i16", "i32", "i64", "i128", "isize", "u8",
        "u16", "u32", "u64", "u128", "usize",
    ];
    let Some(inner) = name.strip_prefix('<').filter(|n| !n.contains(" as ")) else {
        return false;
    };
    inner.starts_with(['[', '(', '*'])
        || TYPES
            .iter()
            .any(|t| inner.strip_prefix(t).is_some_and(|r| r.starts_with('>')))
}

/// C++ shows a template's return type and every parameter: the "std::sort<..>"
/// in "void std::sort<..>(..)".
fn without_types(name: &str) -> &str {
    let (mut depth, mut start, mut end) = (0u32, 0, name.len());
    for (i, c) in name.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if !name[..i].ends_with('-') => depth = depth.saturating_sub(1),
            '(' if depth == 0 => {
                let own = name[i..].starts_with("(anonymous") || name[..i].ends_with("operator");
                if !own {
                    end = i;
                    break;
                }
            }
            ' ' if depth == 0
                && !name[..i].ends_with("operator")
                && !name[..i].ends_with("(anonymous") =>
            {
                start = i + 1;
            }
            _ => {}
        }
    }
    if end == name.len() {
        return name; // no parameters: C or Rust
    }
    &name[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_frames_are_never_owners() {
        for n in [
            "std::io::write",
            "<i32 as std::sys::IsMinusOne>::is_minus_one",
            "<core::iter::adapters::map::Map<I, F> as shop::Total>::total",
            "<hashbrown::raw::RawTable<(u64, shop::Item)>>::reserve_rehash",
            "<[shop::Item]>::sort_unstable",
            "<T as alloc::string::ToString>::to_string",
            "<u64>::_fmt_inner",
            "core::num::<impl u64>::_fmt",
            "__libc_start_main",
            "void std::__introsort_loop<shop::Item*, long>(shop::Item*, shop::Item*, long)",
            "std::vector<shop::Item, std::allocator<shop::Item> >::operator[](unsigned long)",
        ] {
            assert!(is_runtime(n), "{n}");
        }
        for n in [
            "auth_worker::verify_token",
            "main",
            "standard_deviation",
            "<shop::Cart>::total",
            "<shop::Cart as shop::Total>::total",
            "<shop::Cart as core::fmt::Display>::fmt",
            "std::string shop::render<int>(std::vector<int> const&)",
            "(anonymous namespace)::price(std::string const&)",
            "shop::Cart::operator()(int) const",
            "shop::Cart::add(std::string)",
        ] {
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
        owner(&frames.iter().collect::<Vec<_>>(), "").name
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
                    f(Program, "v8::internal::Runtime_StringAdd", false),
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
    fn background_work_of_a_runtime_is_grouped() {
        let lib = |file: &str, name: &str| Frame {
            file: file.into(),
            ..frame(Origin::Library, name, false)
        };
        let group = |f: Frame, thread: &str| owner(&[&f], thread).name;
        for (want, file, name, thread) in [
            ("[java garbage collector]", "libjvm.so", "", "GC Thread#3"),
            (
                "[java garbage collector]",
                "libjvm.so",
                "GangWorker::loop()",
                "java",
            ),
            ("[java compiler]", "libjvm.so", "", "C2 CompilerThre"),
            ("[libjvm.so]", "libjvm.so", "", "VM Thread"),
            ("[.net compiler]", "libclrjit.so", "", ".NET TP Worker"),
            ("[libssl.so.3]", "libssl.so.3", "", "GC Thread#3"),
        ] {
            assert_eq!(group(lib(file, name), thread), want);
        }
        let v8 = "v8::internal::ConcurrentMarking::RunMajor";
        assert_eq!(
            group(frame(Origin::Program, v8, false), "node"),
            "[javascript garbage collector]"
        );
    }

    #[test]
    fn code_that_takes_the_place_of_other_code_gets_its_own_name() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("crn-{}", std::process::id()));
        let mut w = File::create(&path).unwrap();
        writeln!(w, "1000 100 JS:*priceItems /app/shop.js:1:1").unwrap();
        let mut t = Target::new(std::process::id(), "/usr/bin/node");
        t.map = PerfMap::of(File::open(&path).unwrap());
        t.current = true; // read once in this round already
        let ask = |t: &mut Target| {
            t.catch_up();
            if let Some(known) = t.moving.get(&0x1010) {
                return known[0].name.clone();
            }
            let f = t.mapped(0x1010).unwrap();
            t.moving.insert(0x1010, vec![f.clone()]);
            f.name
        };
        assert_eq!(ask(&mut t), "priceItems (app/shop.js)");
        writeln!(w, "1000 80 JS:*sendInvoices /app/shop.js:9:1").unwrap();
        assert_eq!(ask(&mut t), "sendInvoices (app/shop.js)");
        assert_eq!(t.moving.len(), 1, "nothing new, nothing forgotten");
        std::fs::remove_file(path).unwrap();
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
