// SPDX-License-Identifier: Apache-2.0
//! Java method names without asking the JVM for anything. HotSpot publishes the
//! layout of its own structures (`gHotSpotVMStructs`, meant for the
//! serviceability agent), so the compiled method behind an address can be found
//! by reading memory alone: address -> code heap -> nmethod -> Method -> name.
//! The compiler inlines freely, so the nmethod's debug information is followed
//! too: it says which method each instruction came from, and which line.

use std::collections::HashMap;

use anyhow::{Context, Result};

#[cfg(test)]
pub mod invented;

use super::{elf::LIMIT, process::Memory, walk::Interpreted};

/// Offsets of the fields we follow, as this JVM published them.
#[derive(Debug)]
pub struct Jvm {
    heaps: Heaps,
    heap: Heap,
    /// Size of the header in front of every block, and of its "in use" flag.
    block: u64,
    used: u64,
    blob_name: u64,
    frame: FrameFields,
    method: u64,
    debug: Option<Debug>,
    const_method: u64,
    constants: u64,
    name_index: u64,
    flags: u64,
    code_size: u64,
    /// Size of ConstMethod: the bytecode follows it, then the line numbers.
    code: u64,
    source: Source,
    holder: u64,
    pool: u64,
    class_name: u64,
    symbol_length: u64,
    symbol_body: u64,
}

#[derive(Debug)]
enum Heaps {
    /// Java 9 and later: address of a pointer to a growable array of heaps.
    Many { at: u64, len: u64, data: u64 },
    /// Java 8: address of a pointer to the only heap.
    One { at: u64 },
}

/// How a piece of code uses the stack.
#[derive(Debug)]
struct FrameFields {
    size: u64,
    /// Length of the code that builds the frame, 32 or, since Java 23, 16 bits.
    complete: u64,
    narrow: bool,
    code: CodeStart,
}

#[derive(Debug, Clone, Copy)]
enum CodeStart {
    Offset(u64),
    Pointer(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JavaFrame {
    /// Size in bytes, return address included.
    Sized(u64),
    /// Still being built at this instruction.
    Unfinished,
    Interpreter,
    /// A stub that keeps a frame pointer.
    Pointed,
}

/// Where a compiled method keeps what it knows about its instructions.
#[derive(Debug)]
struct Debug {
    layout: Layout,
    pcs_offset: u64,
    /// Fields of PcDesc, and its size.
    pc: u64,
    scope: u64,
    pc_size: u64,
    /// Added to every byte of a compressed number since Java 20.
    excess: u32,
}

#[derive(Debug)]
enum Layout {
    /// Java 8: everything at an offset from the blob.
    Inside {
        code: u64,
        scopes: u64,
        end: u64,
        metadata: u64,
    },
    /// Java 9 to 22: some of it as pointers.
    Pointers {
        code: u64,
        scopes: u64,
        end: u64,
        metadata: u64,
    },
    /// Java 23 and later: in memory of its own.
    Apart {
        code: u64,
        data: u64,
        scopes: u64,
        metadata: Metadata,
    },
}

#[derive(Debug)]
enum Metadata {
    /// Java 23 and 24: in the blob's data part.
    InBlob { data: u64, offset: u64 },
    /// Java 25: with the relocations, after them.
    Apart { data: u64, relocations: u64 },
}

/// Which structure knows the name of the source file.
#[derive(Debug)]
enum Source {
    Pool(u64),
    Class(u64),
    Unknown,
}

#[derive(Debug)]
struct Heap {
    /// Start and end of the code, and start of the segment map.
    low: u64,
    high: u64,
    segments: u64,
    log2: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum JavaCode {
    /// The method this instruction was written in, then those it is inlined into.
    Methods(Vec<JavaMethod>),
    /// The interpreter, a stub or an adapter, by the JVM's own name for it.
    Internal(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct JavaMethod {
    /// "com.shop.Checkout.verifyToken"
    pub name: String,
    /// "Checkout.java:41"
    pub location: Option<String>,
}

const MAX_ENTRIES: u64 = 20_000;
const MAX_HEAPS: u32 = 16;
/// No structure is larger, so no offset or size in the tables can be.
const MAX_STRUCTURE: u64 = 1 << 20;
/// The compiler stops inlining long before this.
const MAX_INLINED: usize = 64;

impl Jvm {
    /// `base` is where the first page of libjvm.so is mapped.
    pub fn open(m: &mut Memory, base: u64) -> Result<Self> {
        let exports = Exports::open(m, base).context("no dynamic symbols")?;
        let mut variable = |name: &str| {
            let at = exports.find(m, name);
            at.and_then(|at| m.u64(at))
                .with_context(|| format!("no symbol {name}"))
        };
        let table = variable("gHotSpotVMStructs")?;
        let types = variable("gHotSpotVMTypes")?;
        let mut variable = |name: &str| {
            let small = variable(name)?;
            anyhow::ensure!(small < MAX_STRUCTURE, "{name} is {small}");
            Ok(small)
        };
        let stride = variable("gHotSpotVMStructEntryArrayStride")?;
        let type_at = variable("gHotSpotVMStructEntryTypeNameOffset")?;
        let field_at = variable("gHotSpotVMStructEntryFieldNameOffset")?;
        let offset_at = variable("gHotSpotVMStructEntryOffsetOffset")?;
        let address_at = variable("gHotSpotVMStructEntryAddressOffset")?;
        let type_stride = variable("gHotSpotVMTypeEntryArrayStride")?;
        let type_name = variable("gHotSpotVMTypeEntryTypeNameOffset")?;
        let type_size = variable("gHotSpotVMTypeEntrySizeOffset")?;

        // Offset of each field, and address of each static one.
        let mut fields: HashMap<(String, String), (u64, u64)> = HashMap::new();
        let mut read_fields = || {
            for i in 0..MAX_ENTRIES {
                let entry = table + i * stride;
                let name = m.u64(entry + type_at)?;
                if name == 0 {
                    break;
                }
                let ty = m.text(name)?;
                if !WANTED.contains(&ty.as_str()) {
                    continue;
                }
                let field = m.u64(entry + field_at)?;
                let value = (m.u64(entry + offset_at)?, m.u64(entry + address_at)?);
                (value.0 < MAX_STRUCTURE).then_some(())?;
                fields.insert((ty, m.text(field)?), value);
            }
            Some(())
        };
        read_fields().context("cannot read the table of fields")?;
        let mut sizes: HashMap<String, u64> = HashMap::new();
        let mut read_sizes = || {
            for i in 0..MAX_ENTRIES {
                let entry = types + i * type_stride;
                let name = m.u64(entry + type_name)?;
                if name == 0 {
                    break;
                }
                let ty = m.text(name)?;
                if SIZED.contains(&ty.as_str()) {
                    let size = m.u64(entry + type_size)?;
                    (size < MAX_STRUCTURE).then_some(())?;
                    sizes.insert(ty, size);
                }
            }
            Some(())
        };
        read_sizes().context("cannot read the table of types")?;
        // The first of several places a field has lived in over the versions.
        let any = |places: &[(&str, &str)]| {
            places
                .iter()
                .find_map(|(t, f)| fields.get(&(t.to_string(), f.to_string())))
                .with_context(|| format!("no field {places:?}"))
        };
        let at = |t: &str, f: &str| any(&[(t, f)]).map(|v| v.0);
        let size = |t: &str| {
            let size = sizes.get(t).copied();
            size.with_context(|| format!("no size of {t}"))
        };

        let heaps = match any(&[("CodeCache", "_heaps")]) {
            Ok((_, address)) => Heaps::Many {
                at: *address,
                len: any(&[
                    ("GrowableArrayBase", "_len"),
                    ("GenericGrowableArray", "_len"),
                ])?
                .0,
                data: at("GrowableArray<int>", "_data")?,
            },
            Err(_) => Heaps::One {
                at: any(&[("CodeCache", "_heap")])?.1,
            },
        };
        let mut debug = || {
            let pcs_offset = at("nmethod", "_scopes_pcs_offset")?;
            let version = any(&[("Abstract_VM_Version", "_vm_major_version")]);
            let version = version.ok().and_then(|v| m.u32(v.1)).unwrap_or(0);
            let (layout, excess) = if let Ok(data) = at("nmethod", "_immutable_data") {
                let metadata = match at("CodeBlob", "_mutable_data") {
                    Ok(data) => Metadata::Apart {
                        data,
                        relocations: at("CodeBlob", "_relocation_size")?,
                    },
                    Err(_) => Metadata::InBlob {
                        data: at("CodeBlob", "_data_offset")?,
                        offset: at("nmethod", "_metadata_offset")?,
                    },
                };
                let layout = Layout::Apart {
                    code: at("CodeBlob", "_code_offset")?,
                    data,
                    scopes: at("nmethod", "_scopes_data_offset")?,
                    metadata,
                };
                (layout, 1)
            } else {
                let end = at("nmethod", "_dependencies_offset")?;
                let metadata = at("nmethod", "_metadata_offset")?;
                match at("CodeBlob", "_code_begin") {
                    Ok(code) => {
                        let scopes = at("CompiledMethod", "_scopes_data_begin")?;
                        let layout = Layout::Pointers {
                            code,
                            scopes,
                            end,
                            metadata,
                        };
                        (layout, u32::from(version >= 20))
                    }
                    Err(_) => {
                        let layout = Layout::Inside {
                            code: at("CodeBlob", "_code_offset")?,
                            scopes: at("nmethod", "_scopes_data_offset")?,
                            end,
                            metadata,
                        };
                        (layout, 0)
                    }
                }
            };
            anyhow::Ok(Debug {
                layout,
                pcs_offset,
                pc: at("PcDesc", "_pc_offset")?,
                scope: at("PcDesc", "_scope_decode_offset")?,
                pc_size: size("PcDesc")?,
                excess,
            })
        };
        let source = "_source_file_name_index";
        let low = at("VirtualSpace", "_low")?;
        let memory = at("CodeHeap", "_memory")?;
        Ok(Self {
            heaps,
            heap: Heap {
                low: memory + low,
                high: memory + at("VirtualSpace", "_high")?,
                segments: at("CodeHeap", "_segmap")? + low,
                log2: at("CodeHeap", "_log2_segment_size")?,
            },
            block: size("HeapBlock")?,
            used: at("HeapBlock", "_header").unwrap_or(0) + at("HeapBlock::Header", "_used")?,
            blob_name: at("CodeBlob", "_name")?,
            frame: FrameFields {
                size: at("CodeBlob", "_frame_size")?,
                complete: at("CodeBlob", "_frame_complete_offset")?,
                narrow: at("nmethod", "_immutable_data").is_ok(),
                code: match at("CodeBlob", "_code_begin") {
                    Ok(o) => CodeStart::Pointer(o),
                    Err(_) => CodeStart::Offset(at("CodeBlob", "_code_offset")?),
                },
            },
            method: any(&[("nmethod", "_method"), ("CompiledMethod", "_method")])?.0,
            // Names without lines and inlining are better than none.
            debug: debug().ok(),
            flags: any(&[("ConstMethod", "_flags"), ("ConstMethod", "_flags._flags")])?.0,
            code_size: at("ConstMethod", "_code_size")?,
            code: size("ConstMethod")?,
            source: match (at("ConstantPool", source), at("InstanceKlass", source)) {
                (Ok(o), _) => Source::Pool(o),
                (_, Ok(o)) => Source::Class(o),
                _ => Source::Unknown,
            },
            const_method: at("Method", "_constMethod")?,
            constants: at("ConstMethod", "_constants")?,
            name_index: at("ConstMethod", "_name_index")?,
            holder: at("ConstantPool", "_pool_holder")?,
            pool: size("ConstantPool")?,
            class_name: at("Klass", "_name")?,
            symbol_length: at("Symbol", "_length")?,
            symbol_body: any(&[("Symbol", "_body"), ("Symbol", "_body[0]")])?.0,
        })
    }

    pub fn find(&self, m: &mut Memory, address: u64) -> Option<JavaCode> {
        let blob = self.blob(m, address)?;
        let kind = m.u64(blob + self.blob_name)?;
        let kind = m.text(kind)?;
        if !kind.ends_with("nmethod") {
            return Some(JavaCode::Internal(kind));
        }
        let methods = self
            .debug
            .as_ref()
            .and_then(|d| self.inlined(m, d, blob, address))
            .filter(|v| !v.is_empty());
        Some(JavaCode::Methods(match methods {
            Some(v) => v,
            None => {
                let method = m.u64(blob + self.method)?;
                vec![self.describe(m, method, None)?]
            }
        }))
    }

    /// How to get from this instruction to the caller.
    pub fn frame(&self, m: &mut Memory, address: u64) -> Option<JavaFrame> {
        let blob = self.blob(m, address)?;
        let kind = m.u64(blob + self.blob_name)?;
        if m.text(kind)? == "Interpreter" {
            return Some(JavaFrame::Interpreter);
        }
        let words = m.u32(blob + self.frame.size)?;
        if !(1..1 << 20).contains(&words) {
            return Some(JavaFrame::Pointed);
        }
        let code = match self.frame.code {
            CodeStart::Offset(o) => blob + u64::from(m.u32(blob + o)?),
            CodeStart::Pointer(o) => m.u64(blob + o)?,
        };
        let complete = if self.frame.narrow {
            i64::from(m.u16(blob + self.frame.complete)? as i16)
        } else {
            i64::from(m.u32(blob + self.frame.complete)? as i32)
        };
        let into = address.checked_sub(code)?;
        Some(if (into as i64) < complete {
            JavaFrame::Unfinished
        } else {
            JavaFrame::Sized(u64::from(words) * 8)
        })
    }

    /// The method an interpreter frame points at. The pointer comes from a stack,
    /// so it can be anything.
    pub fn interpreted(&self, m: &mut Memory, i: &Interpreted) -> Option<JavaMethod> {
        if i.method >= LIMIT {
            return None;
        }
        let details = m.u64(i.method + self.const_method)?;
        let start = details + self.code;
        let size = u64::from(m.u16(details + self.code_size)?);
        let into = i.code.iter().find_map(|c| {
            let into = c.checked_sub(start)?;
            (into < size).then_some(into as u32)
        });
        let excess = self.debug.as_ref().map_or(0, |d| d.excess);
        self.describe(m, i.method, into.map(|b| (b, excess)))
    }

    /// The method an instruction came from and its callers, up to the one that
    /// was compiled. The compiler describes calls and safepoints only: between
    /// two of them the next one counts.
    fn inlined(
        &self,
        m: &mut Memory,
        d: &Debug,
        blob: u64,
        address: u64,
    ) -> Option<Vec<JavaMethod>> {
        let mut int = |at: u64| m.u32(at).map(u64::from);
        let pcs = int(blob + d.pcs_offset)?;
        let (code, scopes, pcs, end, metadata) = match &d.layout {
            Layout::Inside {
                code,
                scopes,
                end,
                metadata,
            } => (
                blob + int(blob + code)?,
                blob + int(blob + scopes)?,
                blob + pcs,
                blob + int(blob + end)?,
                blob + int(blob + metadata)?,
            ),
            Layout::Pointers {
                code,
                scopes,
                end,
                metadata,
            } => (
                m.u64(blob + code)?,
                m.u64(blob + scopes)?,
                blob + pcs,
                blob + u64::from(m.u32(blob + end)?),
                blob + u64::from(m.u32(blob + metadata)?),
            ),
            Layout::Apart {
                code,
                data,
                scopes,
                metadata,
            } => {
                let code = blob + int(blob + code)?;
                let scopes = int(blob + scopes)?;
                let data = m.u64(blob + data)?;
                let metadata = match metadata {
                    Metadata::InBlob { data, offset } => {
                        blob + u64::from(m.u32(blob + data)?) + u64::from(m.u16(blob + offset)?)
                    }
                    Metadata::Apart { data, relocations } => {
                        m.u64(blob + data)? + u64::from(m.u32(blob + relocations)?)
                    }
                };
                (code, data + scopes, data + pcs, data + scopes, metadata)
            }
        };
        let pc = i32::try_from(address.checked_sub(code)?).ok()?;
        // Sorted by address, between two sentinels.
        let (mut low, mut high) = (0, end.checked_sub(pcs)?.checked_div(d.pc_size)?);
        let count = high;
        while low < high {
            let mid = low + (high - low) / 2;
            if (m.u32(pcs + mid * d.pc_size + d.pc)? as i32) < pc {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        if low + 1 >= count {
            return None;
        }
        let mut scope = m.u32(pcs + low * d.pc_size + d.scope)?;
        let mut out = Vec::new();
        while scope != 0 && out.len() < MAX_INLINED {
            let mut s = Stream {
                at: scopes + u64::from(scope),
                excess: d.excess,
            };
            let (outer, index, bci) = (s.number(m)?, s.number(m)?, s.number(m)?);
            let method = m.u64(metadata + u64::from(index.checked_sub(1)?) * 8)?;
            // Entry points have no bytecode of their own: -1, stored as zero.
            out.push(self.describe(m, method, Some((bci.saturating_sub(1), d.excess)))?);
            scope = outer;
        }
        Some(out)
    }

    fn describe(&self, m: &mut Memory, method: u64, at: Option<(u32, u32)>) -> Option<JavaMethod> {
        let details = m.u64(method + self.const_method)?;
        let pool = m.u64(details + self.constants)?;
        let holder = m.u64(pool + self.holder)?;
        let index = m.u16(details + self.name_index)?;
        let name = self.pooled(m, pool, index)?;
        let class = m.u64(holder + self.class_name)?;
        let class = self.symbol(m, class)?.replace('/', ".");
        let location = at.and_then(|(bci, excess)| {
            let line = self.line(m, details, bci, excess)?;
            let index = match self.source {
                Source::Pool(o) => m.u16(pool + o),
                Source::Class(o) => m.u16(holder + o),
                Source::Unknown => None,
            };
            let file = self.pooled(m, pool, index.filter(|i| *i != 0)?)?;
            Some(format!("{file}:{line}"))
        });
        Some(JavaMethod {
            name: format!("{}.{name}", stable(&class)),
            location,
        })
    }

    /// Line of a bytecode, from the table behind the method's code.
    fn line(&self, m: &mut Memory, details: u64, bci: u32, excess: u32) -> Option<u32> {
        if m.u16(details + self.flags)? & 1 == 0 {
            return None; // compiled without line numbers
        }
        let mut s = Stream {
            at: details + self.code + u64::from(m.u16(details + self.code_size)?),
            excess,
        };
        let (mut at, mut line) = (0i32, 0i32);
        let mut best = None;
        for _ in 0..MAX_ENTRIES {
            match s.byte(m)? {
                0 => break,
                0xff => {
                    let mut signed = || s.number(m).map(|v| (v >> 1) as i32 ^ -((v & 1) as i32));
                    at = at.wrapping_add(signed()?);
                    line = line.wrapping_add(signed()?);
                }
                b => {
                    at = at.wrapping_add(i32::from(b >> 3));
                    line = line.wrapping_add(i32::from(b & 7));
                }
            }
            if i64::from(at) <= i64::from(bci) && best.is_none_or(|(b, _)| at >= b) {
                best = Some((at, line));
            }
        }
        best.and_then(|(_, l)| u32::try_from(l).ok())
    }

    /// A name by its index in the constant pool, whose entries follow its header.
    fn pooled(&self, m: &mut Memory, pool: u64, index: u16) -> Option<String> {
        // The low bit marks entries of another kind.
        let at = m.u64(pool + self.pool + u64::from(index) * 8)? & !1;
        self.symbol(m, at)
    }

    /// The code blob an address lies in, as the JVM itself would find it.
    fn blob(&self, m: &mut Memory, address: u64) -> Option<u64> {
        for heap in self.heaps(m)? {
            let (low, high) = (m.u64(heap + self.heap.low)?, m.u64(heap + self.heap.high)?);
            if !(low..high).contains(&address) {
                continue;
            }
            let map = m.u64(heap + self.heap.segments)?;
            let log2 = m.u32(heap + self.heap.log2)?.min(20);
            let mut segment = (address - low) >> log2;
            // Each byte says how far back to step; zero is the start of a block.
            for _ in 0..4096 {
                match u64::from(m.u8(map + segment)?) {
                    0xff => return None,
                    0 => {
                        let block = low + (segment << log2);
                        let used = m.u8(block + self.used)? != 0;
                        return used.then_some(block + self.block);
                    }
                    back => segment = segment.checked_sub(back)?,
                }
            }
            return None;
        }
        None
    }

    fn heaps(&self, m: &mut Memory) -> Option<Vec<u64>> {
        match self.heaps {
            Heaps::One { at } => Some(vec![m.u64(at)?]),
            Heaps::Many { at, len, data } => {
                let array = m.u64(at)?;
                let n = m.u32(array + len)?.min(MAX_HEAPS);
                let data = m.u64(array + data)?;
                (0..u64::from(n)).map(|i| m.u64(data + i * 8)).collect()
            }
        }
    }

    fn symbol(&self, m: &mut Memory, at: u64) -> Option<String> {
        let n = usize::from(m.u16(at + self.symbol_length)?);
        let mut b = vec![0; n.min(256)];
        m.read(at + self.symbol_body, &mut b)?;
        let text = String::from_utf8_lossy(&b).into_owned();
        // Anything else means that we followed a pointer to nowhere.
        (!text.is_empty() && !text.contains(char::is_control)).then_some(text)
    }
}

/// Classes made at run time carry numbers that change with every start.
fn stable(class: &str) -> &str {
    let end = match class.find("$$Lambda") {
        Some(i) => i + "$$Lambda".len(),
        None => class.find("+0x").unwrap_or_else(|| {
            let bare = class.trim_end_matches(|c: char| c.is_ascii_digit());
            if bare.ends_with('.') {
                bare.len() - 1
            } else {
                class.len()
            }
        }),
    };
    &class[..end]
}

/// HotSpot's compressed numbers: up to five bytes, low bits first.
struct Stream {
    at: u64,
    excess: u32,
}

impl Stream {
    fn byte(&mut self, m: &mut Memory) -> Option<u8> {
        let b = m.u8(self.at)?;
        self.at += 1;
        Some(b)
    }

    fn number(&mut self, m: &mut Memory) -> Option<u32> {
        let mut sum = 0u32;
        for i in 0..5 {
            let b = u32::from(self.byte(m)?);
            sum = sum.wrapping_add(b.checked_sub(self.excess)? << (6 * i));
            if b < 192 {
                break;
            }
        }
        Some(sum)
    }
}

const SIZED: [&str; 4] = ["HeapBlock", "ConstantPool", "ConstMethod", "PcDesc"];
const WANTED: [&str; 19] = [
    "CodeCache",
    "CodeHeap",
    "VirtualSpace",
    "HeapBlock",
    "HeapBlock::Header",
    "CodeBlob",
    "CompiledMethod",
    "nmethod",
    "Method",
    "ConstMethod",
    "ConstantPool",
    "Klass",
    "InstanceKlass",
    "PcDesc",
    "Abstract_VM_Version",
    "Symbol",
    "GrowableArrayBase",
    "GenericGrowableArray",
    "GrowableArray<int>",
];

/// Classes that ship with the JDK or a language on top of it.
pub fn is_standard(name: &str) -> bool {
    const PREFIX: [&str; 9] = [
        "java.", "javax.", "jdk.", "sun.", "com.sun.", "kotlin.", "kotlinx.", "scala.", "groovy.",
    ];
    PREFIX.iter().any(|p| name.starts_with(p))
}

/// The dynamic symbols of a shared object, read from where it is mapped.
struct Exports {
    bias: u64,
    symbols: u64,
    strings: u64,
    hash: Hash,
}

/// Table to look a name up in. Older linkers write only the first kind.
enum Hash {
    Classic(u64),
    Gnu(u64),
}

impl Exports {
    fn open(m: &mut Memory, base: u64) -> Option<Self> {
        if m.u32(base)? != u32::from_le_bytes(*b"\x7fELF") {
            return None;
        }
        let headers = base + m.u64(base + 32)?;
        let count = u64::from(m.u16(base + 56)?);
        let (mut first, mut dynamic) = (None, None);
        for i in 0..count {
            let h = headers + i * 56;
            let address = m.u64(h + 16)?;
            match m.u32(h)? {
                1 if first.is_none() => first = Some(address & !0xfff),
                2 => dynamic = Some(address),
                _ => {}
            }
        }
        let bias = base.wrapping_sub(first?);
        let dynamic = bias.wrapping_add(dynamic?);
        let (mut symbols, mut strings) = (None, None);
        let (mut classic, mut gnu) = (None, None);
        for i in 0..512 {
            let (tag, value) = (m.u64(dynamic + i * 16)?, m.u64(dynamic + i * 16 + 8)?);
            // glibc has already added the load address here, musl has not.
            let at = if value >= base {
                value
            } else {
                bias.wrapping_add(value)
            };
            if at >= LIMIT {
                continue;
            }
            match tag {
                0 => break,
                4 => classic = Some(at),
                5 => strings = Some(at),
                6 => symbols = Some(at),
                0x6fff_fef5 => gnu = Some(at),
                _ => {}
            }
        }
        Some(Self {
            bias,
            symbols: symbols?,
            strings: strings?,
            hash: gnu.map(Hash::Gnu).or(classic.map(Hash::Classic))?,
        })
    }

    /// Address of an exported symbol.
    fn find(&self, m: &mut Memory, name: &str) -> Option<u64> {
        match self.hash {
            Hash::Classic(hash) => self.find_classic(m, hash, name),
            Hash::Gnu(hash) => self.find_gnu(m, hash, name),
        }
    }

    fn find_classic(&self, m: &mut Memory, hash: u64, name: &str) -> Option<u64> {
        let h = name.bytes().fold(0u32, |h, c| {
            let h = (h << 4).wrapping_add(u32::from(c));
            let top = h & 0xf000_0000;
            (h ^ (top >> 24)) & !top
        });
        let (buckets, chains) = (m.u32(hash)?, hash + 8 + u64::from(m.u32(hash)?) * 4);
        let mut i = m.u32(hash + 8 + u64::from(h.checked_rem(buckets)?) * 4)?;
        for _ in 0..4096 {
            if i == 0 {
                break;
            }
            if let Some(address) = self.symbol(m, i, name) {
                return Some(address);
            }
            i = m.u32(chains + u64::from(i) * 4)?;
        }
        None
    }

    fn find_gnu(&self, m: &mut Memory, hash: u64, name: &str) -> Option<u64> {
        let h = name.bytes().fold(5381u32, |h, c| {
            h.wrapping_mul(33).wrapping_add(u32::from(c))
        });
        let (buckets, first, bloom) = (m.u32(hash)?, m.u32(hash + 4)?, m.u32(hash + 8)?);
        let table = hash + 16 + u64::from(bloom) * 8;
        let chain = table + u64::from(buckets) * 4;
        let start = m.u32(table + u64::from(h.checked_rem(buckets)?) * 4)?;
        for i in (0..4096).map(|n| start.wrapping_add(n)) {
            let seen = m.u32(chain + u64::from(i.checked_sub(first)?) * 4)?;
            if seen | 1 == h | 1 {
                if let Some(address) = self.symbol(m, i, name) {
                    return Some(address);
                }
            }
            if seen & 1 == 1 {
                break;
            }
        }
        None
    }

    /// Address of symbol `i`, if this is its name.
    fn symbol(&self, m: &mut Memory, i: u32, name: &str) -> Option<u64> {
        let symbol = self.symbols + u64::from(i) * 24;
        let text = self.strings + u64::from(m.u32(symbol)?);
        (m.text(text)? == name).then_some(self.bias.wrapping_add(m.u64(symbol + 8)?))
    }
}

#[cfg(test)]
mod tests {
    use super::{super::process::Mappings, *};

    /// Checks a running JVM against its own list of compiled methods: lines of
    /// "address, class.method". See e2e/languages.
    #[test]
    #[ignore = "needs a JVM and a list made by e2e/languages"]
    fn agrees_with_the_jvm() {
        let pid = std::env::var("CULPRIT_JAVA_PID").unwrap().parse().unwrap();
        let list = std::fs::read_to_string(std::env::var("CULPRIT_JAVA_LIST").unwrap()).unwrap();
        let mut m = Memory::new(pid);
        let base = Mappings::read(pid).unwrap().jvm.expect("libjvm.so");
        let jvm = Jvm::open(&mut m, base).unwrap();
        eprintln!("{} pieces for {jvm:?}", m.held());
        let (mut checked, mut wrong) = (0, Vec::new());
        for (i, line) in list.lines().enumerate() {
            if i % 1000 == 0 {
                m.forget(); // as between rounds of samples
            }
            let (address, want) = line.split_once('\t').unwrap();
            let address = u64::from_str_radix(address, 16).unwrap();
            // The method that was compiled comes last, or the whole chain is given:
            // "Cart.total@Cart.java:12 Shop.pay@Shop.java:40".
            let got = match jvm.find(&mut m, address) {
                Some(JavaCode::Methods(v)) => v,
                other => {
                    wrong.push(format!("{address:x}: {other:?}, want {want}"));
                    vec![]
                }
            };
            let same = |g: &JavaMethod, w: &str| {
                let (name, place) = w.split_once('@').unwrap_or((w, ""));
                g.name == name && (place.is_empty() || g.location.as_deref() == Some(place))
            };
            let wanted: Vec<&str> = want.split(' ').collect();
            let skip = got.len().saturating_sub(wanted.len());
            checked += 1;
            if !got.is_empty()
                && (got.len() < wanted.len()
                    || want.contains('@') && skip != 0
                    || !got[skip..].iter().zip(&wanted).all(|(g, w)| same(g, w)))
            {
                wrong.push(format!("{address:x}: {got:?}, want {want}"));
            }
        }
        for w in wrong.iter().take(20) {
            eprintln!("{w}");
        }
        eprintln!(
            "{} of {checked} agree, {} pieces",
            checked - wrong.len(),
            m.held()
        );
        // Code may be freed between the list and our look at it.
        assert!(checked > 500 && wrong.len() * 200 < checked);
    }

    /// The kernel's own small library is in every process and its exports are
    /// known, whichever kind of hash table it has.
    #[test]
    fn exported_symbols_are_found() {
        // SAFETY: only asks the C library for a number.
        let base = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) };
        let mut m = Memory::new(std::process::id());
        let e = Exports::open(&mut m, base).unwrap();
        let known = ["__vdso_clock_gettime", "__kernel_clock_gettime"];
        assert!(known.iter().any(|n| e.find(&mut m, n).is_some()));
        assert_eq!(e.find(&mut m, "no_such_symbol"), None);
        let same = |h: &Hash| matches!(h, Hash::Classic(_));
        eprintln!("classic table: {}", same(&e.hash));
    }

    #[test]
    fn generated_classes_keep_one_name() {
        for (raw, want) in [
            ("Shop$$Lambda$14.0x0000000100060840", "Shop$$Lambda"),
            ("Shop$$Lambda+0x00007f2658001000", "Shop$$Lambda"),
            (
                "java.lang.invoke.LambdaForm$MH+0x00007f2658001000",
                "java.lang.invoke.LambdaForm$MH",
            ),
            (
                "java.lang.invoke.LambdaForm$MH.325333723",
                "java.lang.invoke.LambdaForm$MH",
            ),
            ("com.shop.Cart$1", "com.shop.Cart$1"),
            ("com.shop.V2", "com.shop.V2"),
        ] {
            assert_eq!(stable(raw), want);
        }
    }

    #[test]
    fn the_jdk_is_told_from_applications() {
        assert!(is_standard("java.util.HashMap.get"));
        assert!(is_standard("sun.nio.ch.IOUtil.write"));
        assert!(!is_standard("javashop.Main.run"));
        assert!(!is_standard("com.sunrise.Shop.pay"));
    }
}
