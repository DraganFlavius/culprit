// SPDX-License-Identifier: Apache-2.0
//! How to step from a function to its caller without frame pointers: compilers
//! describe it for exception handling in `.eh_frame`, which survives `strip`.

use std::{collections::HashMap, rc::Rc};

use gimli::{BaseAddresses, CfaRule, EhFrame, LittleEndian, Register, RegisterRule, UnwindSection};

use super::elf::Elf;

pub struct Cfi {
    elf: Rc<Elf>,
    /// Linked address of the search table's header, and where its rows start.
    header: u64,
    rows: u64,
    count: u64,
    /// By file offset. A rule never changes, so each is worked out once.
    known: HashMap<u64, Option<Rule>>,
}

/// Where the caller's registers are, given the current ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub frame: Base,
    pub ret: Saved,
    pub fp: Saved,
}

/// The value the stack pointer had before the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    Sp(i64),
    Fp(i64),
    /// The function keeps it on the stack: read at this distance from the stack
    /// pointer, then add. Common in assembly, such as OpenSSL's.
    Kept(i64, i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// Still in its register.
    InPlace,
    /// At this distance from `frame`.
    At(i64),
}

#[cfg(target_arch = "x86_64")]
const FP_SP_RET: (Register, Register, Register) =
    (gimli::X86_64::RBP, gimli::X86_64::RSP, gimli::X86_64::RA);
#[cfg(target_arch = "aarch64")]
const FP_SP_RET: (Register, Register, Register) =
    (gimli::AArch64::X29, gimli::AArch64::SP, gimli::AArch64::X30);

type Slice<'a> = gimli::EndianSlice<'a, LittleEndian>;

const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const MAX_KNOWN: usize = 100_000;
/// Longer descriptions exist only in broken files.
const MAX_ENTRY: u64 = 64 << 10;

impl Cfi {
    pub fn open(elf: Rc<Elf>) -> Option<Self> {
        let header = elf.segments(PT_GNU_EH_FRAME).next()?;
        // Version 1, a table of pairs of 32-bit numbers relative to this header.
        // Every linker writes this form.
        let form = elf.u32(header.offset)?.to_le_bytes();
        if form[0] != 1 || form[2] != 0x03 || form[3] != 0x3b {
            return None;
        }
        let skip = if form[1] & 0x0f == 0x0c { 8 } else { 4 };
        Some(Self {
            count: u64::from(elf.u32(header.offset + 4 + skip)?),
            rows: header.offset + 8 + skip,
            header: header.address,
            elf,
            known: HashMap::new(),
        })
    }

    pub fn rule(&mut self, offset: u64) -> Option<Rule> {
        if let Some(r) = self.known.get(&offset) {
            return *r;
        }
        let r = self.work_out(offset);
        if self.known.len() >= MAX_KNOWN {
            self.known.clear();
        }
        self.known.insert(offset, r);
        r
    }

    fn work_out(&self, offset: u64) -> Option<Rule> {
        let address = self.elf.address(offset)?;
        let relative = |at: u64| {
            let v = self.elf.u32(at)? as i32;
            self.header.checked_add_signed(i64::from(v))
        };
        let (mut low, mut high) = (0, self.count);
        while low < high {
            let mid = low + (high - low) / 2;
            if relative(self.rows + mid * 8)? <= address {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let row = self.rows + low.checked_sub(1)? * 8;
        let entry = relative(row + 4)?;

        // Entry and the common part it refers to, side by side as if they were a
        // whole section, so that nothing else has to be read.
        let read = |address: u64| {
            let at = self.elf.offset(address)?;
            let size = 4 + u64::from(self.elf.u32(at)?);
            let mut b = vec![0; usize::try_from(size.min(MAX_ENTRY)).ok()?];
            (self.elf.read(at, &mut b) as u64 == size).then_some(b)
        };
        let mut function = read(entry)?;
        let back = u32::from_le_bytes(function.get(4..8)?.try_into().ok()?);
        let mut section = read((entry + 4).checked_sub(u64::from(back))?)?;
        let start = section.len();
        function[4..8].copy_from_slice(&(start as u32 + 4).to_le_bytes());
        section.append(&mut function);
        // Addresses inside are relative to where the entry really is.
        let bases = BaseAddresses::default().set_eh_frame(entry.wrapping_sub(start as u64));
        let mut frames = EhFrame::new(&section, LittleEndian);
        if cfg!(target_arch = "aarch64") {
            frames.set_vendor(gimli::Vendor::AArch64); // signed return addresses
        }
        let function = frames
            .fde_from_offset(&bases, start.into(), EhFrame::cie_from_offset)
            .ok()?;
        let mut context = gimli::UnwindContext::new();
        let row = function
            .unwind_info_for_address(&frames, &bases, &mut context, address)
            .ok()?;

        let (fp, sp, ret) = FP_SP_RET;
        let saved = |r: Register| match row.register(r) {
            Some(RegisterRule::Offset(o)) => Some(Saved::At(o)),
            // Compilers leave out what a function does not touch.
            None | Some(RegisterRule::SameValue) => Some(Saved::InPlace),
            _ => None,
        };
        let frame = match row.cfa() {
            CfaRule::RegisterAndOffset { register, offset } if *register == sp => Base::Sp(*offset),
            CfaRule::RegisterAndOffset { register, offset } if *register == fp => Base::Fp(*offset),
            CfaRule::Expression(e) => {
                let code = e.get(&frames).ok()?;
                jump_table(code.0.slice(), address).or_else(|| kept(code, function.cie()))?
            }
            _ => return None,
        };
        // The outermost function says that it has no caller. On x86 the call put
        // the return address on the stack, so it is never in a register.
        let ret = saved(ret)?;
        if cfg!(target_arch = "x86_64") && ret == Saved::InPlace {
            return None;
        }
        Some(Rule {
            frame,
            ret,
            // Lost where it is not known; the return address is enough to go on.
            fp: saved(fp).unwrap_or(Saved::InPlace),
        })
    }
}

/// "The word at sp + 88, plus 8."
fn kept(
    code: gimli::Expression<Slice>,
    common: &gimli::CommonInformationEntry<Slice>,
) -> Option<Base> {
    use gimli::Operation::{Deref, PlusConstant, RegisterOffset};
    let mut steps = code.operations(common.encoding());
    let mut next = || steps.next().ok().flatten();
    let at = match next()? {
        RegisterOffset {
            register, offset, ..
        } if register == FP_SP_RET.1 => offset,
        _ => return None,
    };
    let (Deref { .. }, PlusConstant { value }) = (next()?, next()?) else {
        return None;
    };
    next().is_none().then_some(Base::Kept(at, value as i64))
}

/// Entries of the procedure linkage table share one expression: 8 bytes above the
/// stack pointer, 16 once the entry has pushed its number.
fn jump_table(code: &[u8], address: u64) -> Option<Base> {
    // breg7 8, breg16 0, lit15, and, lit<n>, ge, lit3, shl, plus
    match code {
        [0x77, 8, 0x80, 0, 0x3f, 0x1a, n @ 0x30..=0x4f, 0x2a, 0x33, 0x24, 0x22] => {
            let pushed = address & 15 >= u64::from(n - 0x30);
            Some(Base::Sp(if pushed { 16 } else { 8 }))
        }
        _ => None,
    }
}
