// SPDX-License-Identifier: Apache-2.0
//! What another process looks like from outside: its mappings and its memory.
//! Nothing here writes, stops or signals it. Its contents are untrusted: every
//! read may fail, and the caller bounds every loop.

use std::{
    collections::HashMap,
    ffi::CString,
    fs::{self, File},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    rc::Rc,
};

use super::elf::LIMIT;

/// Small pieces: the structures we follow are, and they lie far apart. A piece
/// never crosses a page, so it is readable as a whole or not at all.
const PIECE: usize = 512;
/// 8 MiB per process and round; more means the data makes no sense.
const MAX_PIECES: usize = 16 << 10;

/// Kernel code that runs in the process itself, such as reading the clock.
pub const VDSO: &str = "[vdso]";

/// An executable mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    /// Empty for memory with no file behind it, such as compiled-at-run-time code.
    pub path: Rc<str>,
}

impl Region {
    /// Code made at run time. Some runtimes keep it in memory that merely looks
    /// like a file, so that it is never writable and executable at one address.
    pub fn is_generated(&self) -> bool {
        self.path.is_empty()
            || ["/memfd:", "/anon_hugepage", "/dev/zero", "/SYSV"]
                .iter()
                .any(|p| self.path.starts_with(p))
    }
}

pub struct Mappings {
    code: Vec<Region>,
    /// First address of each mapped file, by path, for the few we look up.
    pub jvm: Option<u64>,
}

impl Mappings {
    pub fn read(pid: u32) -> Option<Self> {
        Some(Self::parse(
            &fs::read_to_string(format!("/proc/{pid}/maps")).ok()?,
        ))
    }

    pub fn parse(text: &str) -> Self {
        let mut m = Self {
            code: Vec::new(),
            jvm: None,
        };
        for line in text.lines() {
            // start-end perms offset dev inode   path
            let mut rest = line;
            let mut field = || {
                rest = rest.trim_start_matches(' ');
                let (f, tail) = rest.split_once(' ').unwrap_or((rest, ""));
                rest = tail;
                f
            };
            let (range, perms, offset) = (field(), field(), field());
            let (_dev, _inode) = (field(), field());
            let path = rest.trim_start_matches(' ');
            let hex = |s: &str| u64::from_str_radix(s, 16).ok();
            let Some((start, end)) = range
                .split_once('-')
                .and_then(|(a, b)| Some((hex(a)?, hex(b)?)))
            else {
                continue;
            };
            let offset = hex(offset).unwrap_or(0);
            let file = path.trim_end_matches(" (deleted)");
            if m.jvm.is_none() && offset == 0 && file.ends_with("/libjvm.so") {
                m.jvm = Some(start);
            }
            if perms.contains('x') {
                m.code.push(Region {
                    start,
                    end,
                    offset,
                    // "[anon:...]" and "//anon" are names for memory, not files.
                    path: if path == VDSO || path.starts_with('/') && !path.starts_with("//") {
                        path.into()
                    } else {
                        "".into()
                    },
                });
            }
        }
        m
    }

    pub fn find(&self, address: u64) -> Option<&Region> {
        let i = self.code.partition_point(|r| r.end <= address);
        self.code.get(i).filter(|r| r.start <= address)
    }
}

/// Reads memory piece by piece and remembers it until `forget`.
pub struct Memory {
    pid: u32,
    pieces: HashMap<u64, Option<Box<[u8; PIECE]>>>,
}

impl Memory {
    pub fn new(pid: u32) -> Self {
        Self {
            pid,
            pieces: HashMap::new(),
        }
    }

    pub fn forget(&mut self) {
        self.pieces = HashMap::new();
    }

    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.pieces.len()
    }

    fn piece(&mut self, base: u64) -> Option<&[u8; PIECE]> {
        if !self.pieces.contains_key(&base) {
            if self.pieces.len() >= MAX_PIECES {
                return None;
            }
            let mut piece = Box::new([0u8; PIECE]);
            let local = libc::iovec {
                iov_base: piece.as_mut_ptr().cast(),
                iov_len: PIECE,
            };
            let remote = libc::iovec {
                iov_base: base as *mut libc::c_void,
                iov_len: PIECE,
            };
            // SAFETY: `local` points at a live buffer of its stated length; the
            // kernel checks the remote side and only ever reads from it.
            let n = unsafe {
                libc::process_vm_readv(self.pid as libc::pid_t, &local, 1, &remote, 1, 0)
            };
            self.pieces
                .insert(base, (n == PIECE as isize).then_some(piece));
        }
        self.pieces.get(&base)?.as_deref()
    }

    pub fn read(&mut self, mut at: u64, mut out: &mut [u8]) -> Option<()> {
        while !out.is_empty() {
            let (base, skip) = (at & !(PIECE as u64 - 1), at as usize % PIECE);
            let n = out.len().min(PIECE - skip);
            let (now, later) = out.split_at_mut(n);
            now.copy_from_slice(&self.piece(base)?[skip..skip + n]);
            out = later;
            at = at.checked_add(n as u64)?;
        }
        Some(())
    }

    pub fn u8(&mut self, at: u64) -> Option<u8> {
        let mut b = [0; 1];
        self.read(at, &mut b)?;
        Some(b[0])
    }

    pub fn u16(&mut self, at: u64) -> Option<u16> {
        let mut b = [0; 2];
        self.read(at, &mut b)?;
        Some(u16::from_le_bytes(b))
    }

    pub fn u32(&mut self, at: u64) -> Option<u32> {
        let mut b = [0; 4];
        self.read(at, &mut b)?;
        Some(u32::from_le_bytes(b))
    }

    /// An address, an offset or a size.
    pub fn u64(&mut self, at: u64) -> Option<u64> {
        let mut b = [0; 8];
        self.read(at, &mut b)?;
        Some(u64::from_le_bytes(b)).filter(|v| *v < LIMIT)
    }

    /// A zero-terminated string of at most 128 bytes.
    pub fn text(&mut self, at: u64) -> Option<String> {
        let mut s = Vec::new();
        while s.len() < 128 {
            let at = at.checked_add(s.len() as u64)?;
            let skip = at as usize % PIECE;
            let rest = &self.piece(at - skip as u64)?[skip..];
            let end = rest.iter().position(|c| *c == 0);
            s.extend_from_slice(&rest[..end.unwrap_or(rest.len())]);
            if end.is_some() {
                break;
            }
        }
        s.truncate(128);
        Some(String::from_utf8_lossy(&s).into_owned())
    }
}

/// The process's own number inside its container.
pub fn inner_pid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
    line.split_whitespace().last()?.parse().ok()
}

/// Opens a regular file as the process sees it. Links are followed only inside
/// its own root, so a container cannot point us at a file of the host.
pub fn open_inside(pid: u32, path: &str) -> Option<File> {
    let root = File::open(format!("/proc/{pid}/root")).ok()?;
    let path = CString::new(path.trim_start_matches('/')).ok()?;
    // SAFETY: open_how is plain integers, for which zero is a valid value.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    // Non-blocking: a pipe with that name must not hang us.
    how.flags = (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_IN_ROOT;
    // SAFETY: both pointers are live for the call and `how` has the size given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: the kernel just returned this descriptor and nobody else owns it.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    file.metadata().ok()?.is_file().then_some(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappings_tell_files_from_generated_code() {
        let m = Mappings::parse(
            "400000-500000 r-xp 00001000 fd:00 12                         /srv/my app (deleted)\n\
             7f0000000000-7f0000001000 r--p 00000000 fd:00 13             /opt/jdk/lib/server/libjvm.so\n\
             7f0000001000-7f0000002000 r-xp 00001000 fd:00 13             /opt/jdk/lib/server/libjvm.so\n\
             7f1000000000-7f1000010000 rwxp 00000000 00:00 0 \n\
             7f1100000000-7f1100010000 r-xs 00000000 00:01 9              /memfd:doublemapper (deleted)\n\
             7f2000000000-7f2000010000 rw-p 00000000 00:00 0              [heap]\n",
        );
        assert_eq!(m.jvm, Some(0x7f00_0000_0000));
        assert_eq!(&*m.find(0x40_0010).unwrap().path, "/srv/my app (deleted)");
        assert!(m.find(0x7f10_0000_0000).unwrap().is_generated());
        assert!(m.find(0x7f11_0000_0000).unwrap().is_generated());
        assert!(!m.find(0x40_0010).unwrap().is_generated());
        assert!(m.find(0x7f20_0000_0000).is_none(), "data is not code");
        assert!(m.find(0x50_0000).is_none());
    }

    #[test]
    fn memory_reads_cross_pages_and_fail_softly() {
        let data: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
        let mut m = Memory::new(std::process::id());
        let mut out = vec![0; 4196];
        m.read(data.as_ptr() as u64 + 50, &mut out).unwrap();
        assert_eq!(out, data[50..4246]);
        let text = format!("{}\0rest", "x".repeat(700));
        let at = text.as_ptr() as u64;
        assert_eq!(m.text(at + 600).unwrap().len(), 100);
        assert_eq!(m.text(at).unwrap().len(), 128, "cut");
        assert_eq!(m.u64(8), None, "nothing is mapped there");
        assert_eq!(m.u64(u64::MAX - 3), None);
    }

    #[test]
    fn only_regular_files_inside_the_root_are_opened() {
        let dir = std::env::temp_dir().join(format!("cri-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
        fs::write(path("file"), "x").unwrap();
        std::os::unix::fs::symlink(path("file"), path("link")).unwrap();
        let fifo = CString::new(path("fifo")).unwrap();
        // SAFETY: a valid path, freshly made for this test.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let me = std::process::id();
        assert!(open_inside(me, &path("file")).is_some());
        for bad in ["link", "fifo", ".", "missing"] {
            assert!(open_inside(me, &path(bad)).is_none(), "{bad}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
