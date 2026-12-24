// SPDX-License-Identifier: Apache-2.0
//! Steps from a function to its caller, using a copy of the top of the stack.
//! Every kind of code has its own rule; none needs frame pointers in the program.

use std::cell::Cell;

use super::{
    cfi::{Base, Rule, Saved},
    elf::LIMIT,
};

/// The registers a caller is found by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub ip: u64,
    pub sp: u64,
    pub fp: u64,
    /// Return address on ARM, while a function keeps it in its register.
    pub lr: u64,
}

/// What a probe saw of one thread.
#[derive(Debug, Default)]
pub struct Snapshot<'a> {
    pub registers: Registers,
    /// Pieces of the stack, each from an address upwards; the first one is around
    /// the stack pointer.
    pub stack: [(u64, &'a [u8]); 2],
    /// Return addresses the kernel found by following frame pointers, the current
    /// instruction first. Reaches further than the copy, but skips functions
    /// that keep no frame pointer.
    pub chain: &'a [u64],
    /// Runtimes name the threads that collect garbage and compile.
    pub thread: &'a str,
    /// The last address that was looked for on the stack but is not in a copy.
    pub missed: Cell<Option<u64>>,
}

/// No frame we want to step over is larger.
const LARGEST_FRAME: u64 = 1 << 20;

/// The interpreter of a JVM keeps the method it runs next to its frame pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Interpreted {
    pub method: u64,
    /// Address of the current bytecode, in the two places it can be.
    pub code: [u64; 2],
}

const X86: bool = cfg!(target_arch = "x86_64");

/// Return addresses can carry a signature in their upper bits on ARM.
fn plain(address: u64) -> u64 {
    if X86 {
        address
    } else {
        address & 0x0000_ffff_ffff_ffff
    }
}

impl Snapshot<'_> {
    /// Finds nothing at an address so large that adding to it could overflow.
    pub fn word(&self, address: u64) -> Option<u64> {
        if address >= LIMIT {
            return None;
        }
        let found = self.stack.iter().find_map(|(from, bytes)| {
            let at = usize::try_from(address.checked_sub(*from)?).ok()?;
            bytes.get(at..at.checked_add(8)?)
        });
        let Some(bytes) = found else {
            let above = address.wrapping_sub(self.stack[0].0);
            if !self.stack[0].1.is_empty() && above < LARGEST_FRAME {
                self.missed.set(Some(address));
            }
            return None;
        };
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    /// Native code, as its compiler described it.
    pub fn native(&self, r: Registers, rule: Rule, innermost: bool) -> Option<Registers> {
        let frame = match rule.frame {
            Base::Sp(o) => r.sp.checked_add_signed(o)?,
            Base::Fp(o) => r.fp.checked_add_signed(o)?,
            Base::Kept(at, add) => self
                .word(r.sp.checked_add_signed(at)?)?
                .checked_add_signed(add)?,
        };
        let ip = match rule.ret {
            Saved::At(o) => self.word(frame.checked_add_signed(o)?)?,
            Saved::InPlace if innermost => r.lr,
            Saved::InPlace => return None,
        };
        let fp = match rule.fp {
            Saved::At(o) => frame.checked_add_signed(o).and_then(|a| self.word(a)),
            Saved::InPlace => Some(r.fp),
        };
        Some(Registers {
            ip: plain(ip),
            sp: frame,
            fp: fp.unwrap_or(0),
            lr: 0,
        })
    }

    /// Go, which knows how far each instruction has moved the stack pointer.
    pub fn go(&self, r: Registers, moved: u64, innermost: bool) -> Option<Registers> {
        let frame = r.sp.checked_add(moved)?;
        if X86 {
            return Some(Registers {
                ip: self.word(frame)?,
                sp: frame + 8,
                fp: if moved >= 8 {
                    self.word(frame - 8)?
                } else {
                    r.fp
                },
                lr: 0,
            });
        }
        // On ARM the return address is at the bottom of the frame.
        let ip = match moved {
            0 if innermost => r.lr,
            0 => return None,
            _ => self.word(r.sp)?,
        };
        Some(Registers {
            ip: plain(ip),
            sp: frame,
            fp: 0,
            lr: 0,
        })
    }

    /// Code with a frame of known size, as a JVM compiles it: the return address
    /// on top and the caller's frame pointer below.
    pub fn sized(&self, r: Registers, size: u64) -> Option<Registers> {
        let frame = r.sp.checked_add(size)?;
        Some(Registers {
            ip: plain(self.word(frame.checked_sub(8)?)?),
            sp: frame,
            fp: self.word(frame.checked_sub(16)?).unwrap_or(0),
            lr: 0,
        })
    }

    /// A function that has not built its frame yet, or already removed it.
    pub fn frameless(&self, r: Registers) -> Option<Registers> {
        if X86 {
            return Some(Registers {
                ip: self.word(r.sp)?,
                sp: r.sp + 8,
                ..r
            });
        }
        Some(Registers {
            ip: plain(r.lr),
            lr: 0,
            ..r
        })
    }

    /// Code that keeps a frame pointer.
    pub fn pointed(&self, r: Registers) -> Option<Registers> {
        let fp = self.word(r.fp)?;
        Some(Registers {
            ip: plain(self.word(r.fp.checked_add(8)?)?),
            // On ARM the pair is at the bottom of the frame, where the caller's
            // stack pointer usually is as well.
            sp: if X86 { r.fp + 16 } else { fp },
            fp,
            lr: 0,
        })
    }

    pub fn interpreted(&self, r: Registers) -> Option<(Registers, Interpreted)> {
        let below = |n: u64| self.word(r.fp.checked_sub(n * 8)?);
        let caller = Registers {
            sp: below(1)?,
            ..self.pointed(r)?
        };
        let what = Interpreted {
            method: below(3)?,
            code: [below(8).unwrap_or(0), below(7).unwrap_or(0)],
        };
        Some((caller, what))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP: u64 = 0x7ffc_0000_1000;

    fn bytes(words: &[u64]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn at(stack: &[u8], fp: u64) -> Snapshot<'_> {
        Snapshot {
            registers: Registers {
                ip: 0x1000,
                sp: SP,
                fp,
                lr: 0x5555,
            },
            stack: [(SP, stack), (0, &[])],
            ..Default::default()
        }
    }

    #[test]
    fn native_frames_follow_the_compiler() {
        // Two saved registers, one of them the frame pointer, then the return address.
        let stack = bytes(&[11, 22, 0x4000, 33]);
        let s = at(&stack, 0xdead);
        let rule = Rule {
            frame: Base::Sp(24),
            ret: Saved::At(-8),
            fp: Saved::At(-16),
        };
        let r = s.native(s.registers, rule, true).unwrap();
        assert_eq!((r.ip, r.sp, r.fp), (0x4000, SP + 24, 22));
        let far = Rule {
            frame: Base::Sp(1 << 20),
            ..rule
        };
        assert_eq!(s.native(s.registers, far, true), None, "not in the copy");
        let kept = Rule {
            frame: Base::Kept(8, 2),
            ..rule
        };
        assert_eq!(s.native(s.registers, kept, true), None, "22 is no address");
        let kept = Rule {
            ret: Saved::InPlace,
            ..rule
        };
        assert_eq!(s.native(s.registers, kept, true).unwrap().ip, 0x5555);
        assert_eq!(s.native(s.registers, kept, false), None);
    }

    #[test]
    fn interpreted_frames_name_their_method() {
        // bytecode at fp-64, method at fp-24, sender's sp at fp-8, then the pair.
        let stack = bytes(&[0xb0, 0, 0, 0, 0, 0x3e7, 0, SP + 80, SP + 200, 0x4000]);
        let s = at(&stack, SP + 64);
        let (r, what) = s.interpreted(s.registers).unwrap();
        assert_eq!((r.ip, r.sp, r.fp), (0x4000, SP + 80, SP + 200));
        assert_eq!((what.method, what.code[0]), (0x3e7, 0xb0));
    }

    #[test]
    fn nothing_outside_the_copy_is_read() {
        let stack = bytes(&[1, 2]);
        let s = at(&stack, SP - 8);
        assert_eq!(s.word(SP + 8), Some(2));
        assert_eq!(s.missed.get(), None);
        assert_eq!(s.word(SP + 9), None);
        assert_eq!(s.word(SP - 8), None);
        assert_eq!(s.missed.replace(None), Some(SP + 9));
        assert_eq!(s.word(u64::MAX), None);
        assert_eq!(s.missed.get(), None, "no copy would reach that");
        assert_eq!(s.pointed(s.registers), None);
        assert_eq!(s.sized(s.registers, 32), None);
        let more = bytes(&[7]);
        let s = Snapshot {
            stack: [s.stack[0], (SP + 70_000, &more)],
            ..s
        };
        assert_eq!(s.word(SP + 70_000), Some(7));
    }
}
