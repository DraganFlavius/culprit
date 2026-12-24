// SPDX-License-Identifier: Apache-2.0
//! Function and line from symbols and DWARF, worked out by a process of its own.
//!
//! The files belong to whoever runs on this node. The library that reads them
//! maps them into memory: a file cut short meanwhile kills the reader, and so
//! does a section that claims to unpack to terabytes. So a helper reads them. It
//! has no capabilities, no network, limited memory and limited time, and gets
//! open files rather than paths. If it dies, one file goes with less detail and a
//! new helper takes over; the agent keeps measuring.

use std::{
    cell::Cell,
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{fs::MetadataExt, net::UnixStream, process::ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use blazesym::symbolize::{
    source::{Elf, Source},
    Input, Symbolizer,
};

/// The word that turns this program into the helper.
pub const COMMAND: &str = "read-symbols";

/// What the helper may allocate. Files it maps do not count.
const MAX_MEMORY: u64 = 256 << 20;
/// It keeps what it has read. Beyond this it is replaced by a fresh one.
const ENOUGH_MEMORY: u64 = 96 << 20;
/// Reading a program with a gigabyte of debug information takes a few seconds.
const PATIENCE: Duration = Duration::from_secs(10);
/// After failures only files that have worked before are read, so that somebody
/// who keeps making broken ones cannot keep us busy. One more try a minute.
const CREDIT: u32 = 4;
const ROUNDS_PER_CREDIT: u32 = 12;
/// The helper closes files nobody has asked about for this long.
const IDLE: Duration = Duration::from_secs(30);
/// Files that it could not open itself are copied for it up to this size.
const MAX_COPY: u64 = 32 << 20;
const MAX_ADDRESSES: usize = 4096;
/// Longer names exist, but nobody reads them.
const MAX_TEXT: usize = 4096;

/// Function, and "file:line" where it is known.
pub type Named = (String, Option<String>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effort {
    Everything,
    /// Debug information may be broken; names do not depend on it.
    NamesOnly,
    Nothing,
}

/// A file to be read by the helper.
pub struct Subject {
    id: u64,
    file: File,
    effort: Cell<Effort>,
    proven: Cell<bool>,
}

impl Subject {
    pub fn new(file: File) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed).into(),
            file,
            effort: Cell::new(Effort::Everything),
            proven: Cell::new(false),
        }
    }
}

/// Process id of the current helper, for those who measure us.
static HELPER: AtomicU32 = AtomicU32::new(0);
static LATEST: AtomicU32 = AtomicU32::new(0);

pub fn helper() -> Option<u32> {
    Some(HELPER.load(Ordering::Relaxed)).filter(|p| *p != 0)
}

/// Whether this is the agent or its helper. Some of what a helper did is only
/// looked at after its end.
pub fn is_ours(tgid: u32) -> bool {
    tgid == std::process::id() || tgid == LATEST.load(Ordering::Relaxed)
}

struct Helper {
    child: Child,
    socket: UnixStream,
}

impl Helper {
    fn start() -> Result<Self> {
        let (ours, theirs) = UnixStream::pair()?;
        let child = command()
            .env_clear() // secrets of the exporter
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        HELPER.store(child.id(), Ordering::Relaxed);
        LATEST.store(child.id(), Ordering::Relaxed);
        Ok(Self {
            child,
            socket: ours,
        })
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        HELPER.store(0, Ordering::Relaxed);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(not(test))]
fn command() -> Command {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new("/proc/self/exe");
    c.arg0("culprit").arg(COMMAND); // what `ps` shows
    c
}

/// Under test this program is the test runner, in which one test is the helper.
#[cfg(test)]
fn command() -> Command {
    let mut c = Command::new("/proc/self/exe");
    c.args(["--exact", "symbols::native::tests::helper", "--ignored"]);
    c
}

pub struct Native {
    helper: Option<Helper>,
    credit: u32,
    rounds: u32,
    /// Said once that there is no helper.
    told: bool,
    patience: Duration,
}

impl Native {
    pub fn new() -> Self {
        Self {
            helper: None,
            credit: CREDIT,
            rounds: 0,
            told: false,
            patience: PATIENCE,
        }
    }

    pub fn new_round(&mut self) {
        self.rounds = self.rounds.wrapping_add(1);
        if self.rounds.is_multiple_of(ROUNDS_PER_CREDIT) {
            self.credit = CREDIT.min(self.credit + 1);
        }
        let grown = |h: &Helper| allocated(h.child.id()) > ENOUGH_MEMORY;
        if self.helper.as_ref().is_some_and(grown) {
            self.helper = None;
        }
    }

    /// Names instructions of a file by their offsets in it; an empty name where
    /// there is none. `None` if it was not looked at now but may be later.
    pub fn names(&mut self, path: &str, of: &Subject, offsets: &[u64]) -> Option<Vec<Named>> {
        let mut all = Vec::with_capacity(offsets.len());
        for some in offsets.chunks(MAX_ADDRESSES) {
            all.extend(self.some_names(path, of, some)?);
        }
        Some(all)
    }

    fn some_names(&mut self, path: &str, of: &Subject, offsets: &[u64]) -> Option<Vec<Named>> {
        if !of.proven.get() && self.credit == 0 {
            return None;
        }
        loop {
            let effort = of.effort.get();
            if effort == Effort::Nothing {
                return Some(vec![Named::default(); offsets.len()]);
            }
            // Whatever ended it in between was not this file.
            let ended = |h: &mut Helper| !matches!(h.child.try_wait(), Ok(None));
            if self.helper.as_mut().is_some_and(ended) {
                self.helper = None;
            }
            if self.helper.is_none() {
                match Helper::start() {
                    Ok(h) => self.helper = Some(h),
                    Err(e) => {
                        if !std::mem::replace(&mut self.told, true) {
                            eprintln!("no names from symbols, cannot start the helper: {e:#}");
                        }
                        return None;
                    }
                }
            }
            let helper = self.helper.as_mut()?;
            match ask(&mut helper.socket, self.patience, of, effort, offsets) {
                Ok(names) => {
                    of.proven.set(true);
                    return Some(names);
                }
                Err(e) => {
                    // If it was already dying, this does not change of what.
                    let _ = helper.child.kill();
                    let end = helper.child.wait().ok().and_then(|s| s.signal());
                    let why = match end {
                        Some(signal) if signal != libc::SIGKILL => format!("signal {signal}"),
                        _ => format!("{e:#}"),
                    };
                    self.helper = None;
                    self.credit = self.credit.saturating_sub(1);
                    of.proven.set(false);
                    let (less, rest) = match effort {
                        Effort::Everything => (Effort::NamesOnly, "names without lines"),
                        _ => (Effort::Nothing, "no names"),
                    };
                    of.effort.set(less);
                    // The path is the container's choice: quoted.
                    eprintln!("reading {path:?} ended the helper ({why}): {rest} for this file");
                }
            }
        }
    }
}

/// Memory of its own that a process holds, without files.
fn allocated(pid: u32) -> u64 {
    let pages = |s: &str, i: usize| s.split(' ').nth(i)?.parse::<u64>().ok();
    fs::read_to_string(format!("/proc/{pid}/statm"))
        .ok()
        .and_then(|s| Some(pages(&s, 1)?.saturating_sub(pages(&s, 2)?) * 4096))
        .unwrap_or(0)
}

/// The most memory the current helper has held.
pub fn peak_kib() -> f64 {
    let read = |pid| fs::read_to_string(format!("/proc/{pid}/status")).ok();
    let peak = |s: String| {
        let line = s.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
        line.split_whitespace().next()?.parse().ok()
    };
    helper().and_then(read).and_then(peak).unwrap_or(0.0)
}

/// CPU time of the current helper so far.
pub fn cpu_seconds() -> f64 {
    let Some(pid) = helper() else { return 0.0 };
    // SAFETY: both calls only fill the integers we own.
    unsafe {
        let mut clock = 0;
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if libc::clock_getcpuclockid(pid as libc::pid_t, &mut clock) != 0
            || libc::clock_gettime(clock, &mut t) != 0
        {
            return 0.0;
        }
        t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
    }
}

// ------------------------------------------------------------ what is said ---
//
// Request:  id u64, number of offsets u32, with lines u32, and the file; offsets.
// Answer:   for each offset the name and the place, each as length u32 and bytes.

const REQUEST: usize = 16;

fn ask(
    socket: &mut UnixStream,
    patience: Duration,
    of: &Subject,
    effort: Effort,
    offsets: &[u64],
) -> Result<Vec<Named>> {
    let lines = u32::from(effort == Effort::Everything);
    let mut head = [0; REQUEST];
    head[..8].copy_from_slice(&of.id.to_le_bytes());
    head[8..12].copy_from_slice(&(offsets.len() as u32).to_le_bytes());
    head[12..].copy_from_slice(&lines.to_le_bytes());

    let until = Instant::now() + patience;
    socket.set_write_timeout(Some(patience))?;
    let copy = copy_if_private(&of.file)?;
    send_with_file(socket, &head, copy.as_ref().unwrap_or(&of.file))?;
    let bytes: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
    socket.write_all(&bytes)?;

    let mut text = |room: usize| -> Result<String> {
        let mut size = [0; 4];
        read_until(socket, &mut size, until)?;
        let size = u32::from_le_bytes(size) as usize;
        ensure!(size <= room, "the answer makes no sense");
        let mut b = vec![0; size];
        read_until(socket, &mut b, until)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    };
    offsets
        .iter()
        .map(|_| {
            Ok((
                text(MAX_TEXT)?,
                Some(text(MAX_TEXT)?).filter(|t| !t.is_empty()),
            ))
        })
        .collect()
}

fn read_until(socket: &mut UnixStream, mut out: &mut [u8], until: Instant) -> Result<()> {
    while !out.is_empty() {
        let left = until.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), "no answer in time");
        socket.set_read_timeout(Some(left))?;
        match socket.read(out) {
            Ok(0) => bail!("it ended"),
            Ok(n) => out = &mut out[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// The helper has no rights to a program that only its owner may read. It opens
/// what it was given once more, so it needs a file of its own then.
fn copy_if_private(file: &File) -> Result<Option<File>> {
    let meta = file.metadata()?;
    // SAFETY: only asks for a number.
    let me = unsafe { libc::geteuid() };
    if meta.mode() & 0o004 != 0 || meta.uid() == me && meta.mode() & 0o400 != 0 {
        return Ok(None);
    }
    if meta.len() > MAX_COPY {
        return Ok(None); // it will find that it cannot
    }
    // SAFETY: a constant name; the descriptor is checked before use.
    let fd = unsafe { libc::memfd_create(c"symbols".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("memfd_create");
    }
    // SAFETY: the kernel just returned this descriptor and nobody else owns it.
    let mut copy = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    // The position is shared with whoever else holds this file: read around it.
    let mut buffer = vec![0; 1 << 20];
    let mut at = 0;
    while at < MAX_COPY {
        let n = std::os::unix::fs::FileExt::read_at(file, &mut buffer, at)?;
        if n == 0 {
            break;
        }
        copy.write_all(&buffer[..n])?;
        at += n as u64;
    }
    Ok(Some(copy))
}

/// Room for one descriptor and its header, aligned as the header must be.
type Control = [u64; 4];

fn send_with_file(socket: &UnixStream, head: &[u8; REQUEST], file: &File) -> Result<()> {
    let mut control: Control = [0; 4];
    let mut data = libc::iovec {
        iov_base: head.as_ptr().cast_mut().cast(),
        iov_len: head.len(),
    };
    // SAFETY: all pointers in `message` are to live locals of the sizes given; the
    // one control header lies within `control`, which CMSG_SPACE says is enough.
    let n = unsafe {
        let space = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as usize;
        assert!(space <= size_of::<Control>());
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = space as _;
        let c = libc::CMSG_FIRSTHDR(&message);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        libc::CMSG_DATA(c)
            .cast::<RawFd>()
            .write_unaligned(file.as_raw_fd());
        libc::sendmsg(socket.as_raw_fd(), &message, libc::MSG_NOSIGNAL)
    };
    if n < 0 {
        return Err(io::Error::last_os_error()).context("ask the helper");
    }
    ensure!(n as usize == head.len(), "request was cut");
    Ok(())
}

// -------------------------------------------------------------- the helper ---

/// The next request, or `None` when nothing came for a while.
fn receive(socket: &UnixStream) -> Result<Option<([u8; REQUEST], File)>> {
    let mut head = [0u8; REQUEST];
    let mut control: Control = [0; 4];
    let mut data = libc::iovec {
        iov_base: head.as_mut_ptr().cast(),
        iov_len: head.len(),
    };
    // SAFETY: as in `send_with_file`; the kernel writes at most the sizes given,
    // and a descriptor it hands over belongs to us.
    let (n, file) = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of::<Control>() as _;
        let flags = libc::MSG_WAITALL | libc::MSG_CMSG_CLOEXEC;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut message, flags);
        let c = libc::CMSG_FIRSTHDR(&message);
        let file = (n > 0 && !c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS)
            .then(|| libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned())
            .map(|fd| File::from(OwnedFd::from_raw_fd(fd)));
        (n, file)
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
            _ => Err(e.into()),
        };
    }
    ensure!(n as usize == head.len(), "the agent is gone");
    Ok(Some((head, file.context("no file")?)))
}

/// What the helper has open.
struct Known {
    file: File,
    symbolizer: Symbolizer,
    used: Instant,
}

/// Answers requests that come in on standard input until the agent goes away.
pub fn serve() -> Result<()> {
    confine()?;
    // SAFETY: the agent has put a socket there, and nobody else uses it.
    let mut socket = UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) });
    socket.set_read_timeout(Some(IDLE))?;
    let mut known: HashMap<u64, Known> = HashMap::new();
    loop {
        let request = receive(&socket)?;
        known.retain(|_, k| k.used.elapsed() < IDLE);
        let Some((head, file)) = request else {
            continue;
        };
        let word = |i: usize| u32::from_le_bytes(std::array::from_fn(|j| head[i + j]));
        let id = u64::from(word(0)) | u64::from(word(4)) << 32;
        let mut offsets = vec![0; word(8) as usize * 8];
        socket.read_exact(&mut offsets)?;
        let offsets: Vec<u64> = offsets
            .as_chunks()
            .0
            .iter()
            .map(|b| u64::from_le_bytes(*b))
            .collect();
        let k = known.entry(id).or_insert_with(|| Known {
            file,
            symbolizer: Symbolizer::builder().enable_inlined_fns(true).build(),
            used: Instant::now(),
        });
        k.used = Instant::now();
        let mut answer = Vec::new();
        for (name, place) in look_up(k, word(12) != 0, &offsets) {
            for text in [name, place.unwrap_or_default()] {
                let text = &text.as_bytes()[..text.len().min(MAX_TEXT)];
                answer.extend((text.len() as u32).to_le_bytes());
                answer.extend(text);
            }
        }
        socket.write_all(&answer)?;
    }
}

fn look_up(k: &Known, lines: bool, offsets: &[u64]) -> Vec<Named> {
    let ways = if lines { &[true, false][..] } else { &[false] };
    let results = ways.iter().find_map(|lines| {
        let mut elf = Elf::new(format!("/proc/self/fd/{}", k.file.as_raw_fd()));
        elf.debug_syms = *lines;
        let source = Source::Elf(elf);
        k.symbolizer
            .symbolize(&source, Input::FileOffset(offsets))
            .ok()
    });
    let Some(results) = results else {
        return vec![Named::default(); offsets.len()];
    };
    let named = results.iter().map(|found| {
        // The emitted function, not a helper inlined into it: that is the unit a
        // developer can find, profile and fix.
        let Some(s) = found.as_sym() else {
            return Named::default();
        };
        let place = s.code_info.as_deref().map(|c| {
            let file = c.file.to_string_lossy();
            c.line
                .map_or_else(|| file.to_string(), |l| format!("{file}:{l}"))
        });
        (s.name.to_string(), place)
    });
    named.collect()
}

/// Gives up everything the helper does not need, for good.
fn confine() -> Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    let ok = |what: &str, result: i64| -> Result<()> {
        if result == 0 {
            return Ok(());
        }
        Err(io::Error::last_os_error()).with_context(|| what.to_string())
    };
    let limit = |max: u64| libc::rlimit {
        rlim_cur: max,
        rlim_max: max,
    };
    let filter = filter();
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: plain system calls; every pointer is to a live local of the type the
    // call expects, and none of them keeps it.
    unsafe {
        let on: libc::c_ulong = 1;
        ok(
            "PR_SET_PDEATHSIG",
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong).into(),
        )?;
        ok(
            "PR_SET_NAME",
            libc::prctl(libc::PR_SET_NAME, c"culprit-symbols".as_ptr()).into(),
        )?;
        ok(
            "RLIMIT_DATA",
            libc::setrlimit(libc::RLIMIT_DATA, &limit(MAX_MEMORY)).into(),
        )?;
        ok(
            "RLIMIT_CORE",
            libc::setrlimit(libc::RLIMIT_CORE, &limit(0)).into(),
        )?;
        // Version 3: effective, permitted and inheritable, in two halves.
        let header = Header {
            version: 0x2008_0522,
            pid: 0,
        };
        let none = [0u32; 6];
        ok(
            "capset",
            libc::syscall(libc::SYS_capset, &header, none.as_ptr()),
        )?;
        ok(
            "PR_SET_NO_NEW_PRIVS",
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, on, 0, 0, 0).into(),
        )?;
        ok(
            "seccomp",
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &program,
            )
            .into(),
        )
    }
}

/// System calls the helper makes. Everything else fails: it can start nothing,
/// connect to nothing, write no file and look into no other process.
fn filter() -> Vec<libc::sock_filter> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7;
    #[cfg(target_arch = "x86_64")]
    const OLD: &[i64] = &[
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_readlink,
        libc::SYS_poll,
        libc::SYS_access,
    ];
    #[cfg(not(target_arch = "x86_64"))]
    const OLD: &[i64] = &[];
    const ALLOWED: &[i64] = &[
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_pread64,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_recvmsg,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_lseek,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_getcwd,
        libc::SYS_fcntl,
        libc::SYS_fadvise64,
        libc::SYS_setsockopt,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_futex,
        libc::SYS_ppoll,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    const LOAD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    const RETURN: u32 = libc::BPF_RET | libc::BPF_K;
    // Offsets in struct seccomp_data.
    let (number, machine, third) = (0, 4, 32);
    let step = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let write = (libc::O_ACCMODE | libc::O_CREAT) as u32;
    let mut f = vec![
        step(LOAD, machine, 0, 0),
        step(EQUAL, ARCH, 1, 0),
        step(RETURN, libc::SECCOMP_RET_KILL_PROCESS, 0, 0),
        step(LOAD, number, 0, 0),
        // Files are opened for reading only.
        step(EQUAL, libc::SYS_openat as u32, 0, 5),
        step(LOAD, third, 0, 0),
        step(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, write, 0, 0),
        step(EQUAL, 0, 0, 1),
        step(RETURN, libc::SECCOMP_RET_ALLOW, 0, 0),
        step(RETURN, refuse, 0, 0),
    ];
    for call in ALLOWED.iter().chain(OLD) {
        f.push(step(EQUAL, *call as u32, 0, 1));
        f.push(step(RETURN, libc::SECCOMP_RET_ALLOW, 0, 0));
    }
    f.push(step(RETURN, refuse, 0, 0));
    f
}

#[cfg(test)]
mod tests {
    use super::{super::fuzz::elf_file, *};

    /// Not a test: what the others start, as the agent starts itself.
    #[test]
    #[ignore = "the helper of other tests"]
    fn helper() {
        let _ = serve();
    }

    /// Not a test of its own either: runs inside `the_helper_can_do_no_more`.
    #[test]
    #[ignore = "gives up its rights for good"]
    fn confined() {
        let elsewhere = std::env::temp_dir().join("culprit-confined");
        confine().unwrap();
        let mut b = [0; 4];
        let mut own = File::open("/proc/self/exe").unwrap();
        own.read_exact(&mut b).unwrap();
        assert_eq!(b, *b"\x7fELF", "it can read what it is given");

        let refused = |r: io::Result<()>| r.unwrap_err().raw_os_error() == Some(libc::EPERM);
        assert!(refused(File::create(elsewhere).map(drop)));
        assert!(refused(UnixStream::pair().map(drop)));
        assert!(refused(
            std::net::TcpListener::bind("127.0.0.1:0").map(drop)
        ));
        assert!(refused(Command::new("/bin/true").spawn().map(drop)));
        let status = fs::read_to_string("/proc/thread-self/status").unwrap();
        for line in [
            "CapPrm:\t0000000000000000",
            "CapEff:\t0000000000000000",
            "NoNewPrivs:\t1",
            "Seccomp:\t2",
        ] {
            assert!(status.contains(line), "{line} not in {status}");
        }
        let too_much = MAX_MEMORY as usize + 1;
        assert!(Vec::<u8>::new().try_reserve_exact(too_much).is_err());
    }

    #[test]
    fn the_helper_can_do_no_more() {
        let run = Command::new("/proc/self/exe")
            .args(["--exact", "symbols::native::tests::confined", "--ignored"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && said.contains("1 passed"), "{said}");
    }

    /// A function of this program: its file, and where in it the function is.
    fn own() -> (Subject, u64) {
        let at = own as fn() -> (Subject, u64) as usize as u64;
        let maps = super::super::Mappings::read(std::process::id()).unwrap();
        let region = maps.find(at).unwrap();
        let file = File::open("/proc/self/exe").unwrap();
        (Subject::new(file), at - region.start + region.offset)
    }

    fn file_with(bytes: &[u8]) -> Subject {
        // SAFETY: a constant name; the descriptor is ours if it is one.
        let mut f =
            File::from(unsafe { OwnedFd::from_raw_fd(libc::memfd_create(c"test".as_ptr(), 0)) });
        f.write_all(bytes).unwrap();
        Subject::new(f)
    }

    /// Debug information that claims to unpack to 32 terabytes.
    fn bomb() -> Subject {
        const COMPRESSED: u64 = 0x800;
        let zlib = |size: u64| [1, size, 1].map(u64::to_le_bytes).concat();
        let sections = [".debug_info", ".debug_abbrev", ".debug_line"];
        file_with(&elf_file(
            &sections.map(|name| (name, COMPRESSED, 0, zlib(1 << 45))),
        ))
    }

    fn is_own(named: &Option<Vec<Named>>) -> bool {
        let first = named.as_ref().and_then(|n| n.first()).unwrap();
        assert!(first.0.ends_with("::own"), "{first:?}");
        first.1.as_ref().is_some_and(|p| p.contains("native.rs:"))
    }

    #[test]
    fn a_broken_file_costs_no_more_than_itself() {
        let mut n = Native::new();
        let (good, at) = own();
        assert!(is_own(&n.names("own", &good, &[at])));
        let before = n.helper.as_ref().unwrap().child.id();

        let bad = bomb();
        let got = n.names("bomb", &bad, &[0x1000, 0x1010]).unwrap();
        assert_eq!(got, [Named::default(), Named::default()]);
        assert_eq!(bad.effort.get(), Effort::NamesOnly, "it did not go off");
        assert_ne!(n.helper.as_ref().unwrap().child.id(), before);
        assert!(is_own(&n.names("own", &good, &[at])), "others go on");

        // Whoever keeps making them is not waited for.
        for _ in 1..CREDIT {
            assert!(n.names("bomb", &bomb(), &[0x1000]).is_some());
        }
        assert_eq!(n.names("bomb", &bomb(), &[0x1000]), None, "later");
        assert!(is_own(&n.names("own", &good, &[at])), "known to work");
        for _ in 0..ROUNDS_PER_CREDIT {
            n.new_round();
        }
        assert!(n.names("bomb", &bomb(), &[0x1000]).is_some());
    }

    #[test]
    fn a_helper_that_is_gone_or_stuck_is_replaced() {
        // Small, so that no machine needs long for it.
        let image = super::super::vdso_image();
        let all: Vec<u64> = (0..image.len() as u64).step_by(64).collect();
        let file = file_with(&image);
        let mut n = Native::new();
        let named = |n: &mut Native| {
            let names = n.names("vdso", &file, &all).unwrap();
            assert!(names.iter().any(|f| !f.0.is_empty()));
            file.effort.get()
        };
        assert_eq!(named(&mut n), Effort::Everything);

        // SAFETY: our own child, which nobody has waited for.
        let signal = |pid: u32, s| unsafe { libc::kill(pid as libc::pid_t, s) };
        let helper = |n: &Native| n.helper.as_ref().unwrap().child.id();
        assert_eq!(signal(helper(&n), libc::SIGKILL), 0);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(named(&mut n), Effort::Everything, "not to blame");

        assert_eq!(signal(helper(&n), libc::SIGSTOP), 0);
        let stopped = |t: fs::DirEntry| {
            let stat = fs::read_to_string(t.path().join("stat")).unwrap();
            stat.rsplit(") ").next().unwrap().starts_with('T')
        };
        let threads = format!("/proc/{}/task", helper(&n));
        while !fs::read_dir(&threads).unwrap().all(|t| stopped(t.unwrap())) {
            std::thread::sleep(Duration::from_millis(10));
        }
        n.patience = Duration::from_secs(2);
        assert_eq!(named(&mut n), Effort::NamesOnly, "took too long");
    }

    #[test]
    fn a_private_program_is_read_too() {
        let path = std::env::temp_dir().join(format!("culprit-private-{}", std::process::id()));
        fs::write(&path, b"content").unwrap();
        let mode = |m| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(m)).unwrap();
        };
        let file = File::open(&path).unwrap();
        mode(0o600);
        assert!(copy_if_private(&file).unwrap().is_none(), "it is ours");
        mode(0o100);
        let copy = copy_if_private(&file).unwrap().expect("a copy");
        let mut b = [0; 16];
        let n = std::os::unix::fs::FileExt::read_at(&copy, &mut b, 0).unwrap();
        assert_eq!(&b[..n], b"content");
        fs::remove_file(path).unwrap();
    }
}
