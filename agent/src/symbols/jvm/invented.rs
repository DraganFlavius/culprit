// SPDX-License-Identifier: Apache-2.0
//! A JVM small enough to write down: one heap with one compiled method, into
//! which another one is inlined. In each of the four layouts HotSpot has had.

use super::*;

pub const LAYOUTS: usize = 4;
const SIZE: usize = 20 << 10;

pub struct World {
    pub jvm: Jvm,
    /// Everything the JVM's pointers point at.
    pub memory: Vec<u8>,
    /// First instruction of the compiled method.
    pub code: u64,
    /// What an interpreter frame would hold: the method and its bytecode.
    pub frame: Interpreted,
}

impl Jvm {
    fn invented(kind: usize, heaps: u64, mut o: impl FnMut() -> u64) -> Self {
        let layout = match kind {
            0 => Layout::Inside {
                code: o(),
                scopes: o(),
                end: o(),
                metadata: o(),
            },
            1 => Layout::Pointers {
                code: o(),
                scopes: o(),
                end: o(),
                metadata: o(),
            },
            _ => Layout::Apart {
                code: o(),
                data: o(),
                scopes: o(),
                metadata: match kind {
                    2 => Metadata::InBlob {
                        data: o(),
                        offset: o(),
                    },
                    _ => Metadata::Apart {
                        data: o(),
                        relocations: o(),
                    },
                },
            },
        };
        Self {
            heaps: match kind {
                0 => Heaps::One { at: heaps },
                _ => Heaps::Many {
                    at: heaps,
                    len: o(),
                    data: o(),
                },
            },
            heap: Heap {
                low: o(),
                high: o(),
                segments: o(),
                log2: o(),
            },
            // In this order: the flag is inside the header.
            used: o(),
            block: o(),
            blob_name: o(),
            frame: FrameFields {
                size: o(),
                complete: o(),
                narrow: kind > 1,
                code: match kind {
                    1 => CodeStart::Pointer(o()),
                    _ => CodeStart::Offset(o()),
                },
            },
            method: o(),
            debug: Some(Debug {
                layout,
                pcs_offset: o(),
                pc: o(),
                scope: o(),
                pc_size: o(),
                excess: u32::from(kind > 1),
            }),
            const_method: o(),
            constants: o(),
            name_index: o(),
            flags: o(),
            code_size: o(),
            code: o(),
            source: match kind {
                0 => Source::Pool(o()),
                1 => Source::Class(o()),
                _ => Source::Unknown,
            },
            holder: o(),
            pool: o(),
            class_name: o(),
            symbol_length: o(),
            symbol_body: o(),
        }
    }
}

impl World {
    pub fn new(kind: usize) -> Self {
        let mut memory = vec![0u8; SIZE];
        let base = memory.as_ptr() as u64;
        // No two fields share an offset, so mixing them up cannot go unnoticed.
        let mut field = 0;
        let jvm = Jvm::invented(kind, base, || {
            field += 8;
            field
        });
        let mut put = |at: u64, bytes: &[u8]| {
            let at = (at - base) as usize;
            memory[at..at + bytes.len()].copy_from_slice(bytes);
        };
        // One object per kilobyte.
        let object = |i: u64| base + i * 1024;

        let (array, list, heap, map, low) = (object(1), object(2), object(3), object(4), object(5));
        let first = match jvm.heaps {
            Heaps::One { .. } => heap,
            Heaps::Many { len, data, .. } => {
                put(array + len, &[1]);
                put(array + data, &list.to_le_bytes());
                put(list, &heap.to_le_bytes());
                array
            }
        };
        put(base, &first.to_le_bytes());
        put(heap + jvm.heap.low, &low.to_le_bytes());
        put(heap + jvm.heap.high, &object(7).to_le_bytes());
        put(heap + jvm.heap.segments, &map.to_le_bytes());
        put(heap + jvm.heap.log2, &[7]);
        // Sixteen segments of 128 bytes; each says how far back the block begins.
        put(map, &std::array::from_fn::<u8, 16, _>(|i| i as u8));
        put(low + jvm.used, &[1]);

        let (blob, code, kind_name) = (low + jvm.block, low + 1024, object(7));
        put(blob + jvm.blob_name, &kind_name.to_le_bytes());
        put(kind_name, b"nmethod\0");
        put(blob + jvm.frame.size, &[6]);
        put(blob + jvm.frame.complete, &[4]);
        match jvm.frame.code {
            CodeStart::Offset(o) => put(blob + o, &((code - blob) as u32).to_le_bytes()),
            CodeStart::Pointer(o) => put(blob + o, &code.to_le_bytes()),
        }

        let debug = jvm.debug.as_ref().unwrap();
        let (data, metadata) = (object(8), object(10));
        let scopes = data + 4 * debug.pc_size;
        let from_blob = |at: u64| ((at - blob) as u32).to_le_bytes();
        match &debug.layout {
            Layout::Inside {
                code: c,
                scopes: s,
                end,
                metadata: m,
            } => {
                put(blob + c, &from_blob(code));
                put(blob + s, &from_blob(scopes));
                put(blob + end, &from_blob(scopes));
                put(blob + m, &from_blob(metadata));
                put(blob + debug.pcs_offset, &from_blob(data));
            }
            Layout::Pointers {
                code: c,
                scopes: s,
                end,
                metadata: m,
            } => {
                put(blob + c, &code.to_le_bytes());
                put(blob + s, &scopes.to_le_bytes());
                put(blob + end, &from_blob(scopes));
                put(blob + m, &from_blob(metadata));
                put(blob + debug.pcs_offset, &from_blob(data));
            }
            Layout::Apart {
                code: c,
                data: d,
                scopes: s,
                metadata: m,
            } => {
                put(blob + c, &from_blob(code));
                put(blob + d, &data.to_le_bytes());
                put(blob + s, &((scopes - data) as u32).to_le_bytes());
                match m {
                    Metadata::InBlob { data: d, offset } => {
                        put(blob + d, &from_blob(metadata - 32));
                        put(blob + offset, &[32]);
                    }
                    Metadata::Apart {
                        data: d,
                        relocations,
                    } => {
                        put(blob + d, &(metadata - 32).to_le_bytes());
                        put(blob + relocations, &[32]);
                    }
                }
            }
        }
        // Up to instruction 16 the inlined method, up to 64 the compiled one.
        for (i, (pc, scope)) in [(-1, 0), (16, 1), (64, 8), (i32::MAX, 0)]
            .into_iter()
            .enumerate()
        {
            let at = data + i as u64 * debug.pc_size;
            put(at + debug.pc, &i32::to_le_bytes(pc));
            put(at + debug.scope, &[scope]);
        }
        let excess = debug.excess as u8;
        // Caller's scope, number of the method, bytecode + 1.
        put(scopes + 1, &[8, 1, 6].map(|v| v + excess));
        put(scopes + 8, &[0, 2, 3].map(|v| v + excess));

        let mut method = |at: u64, class: &str, name: &str, file: &str, lines: &[u8]| {
            // Method, ConstMethod, pool and class next to each other, then names.
            let (details, pool, holder) = (at + 512, at + 1024, at + 1536);
            put(at + jvm.const_method, &details.to_le_bytes());
            put(details + jvm.constants, &pool.to_le_bytes());
            put(details + jvm.name_index, &[1]);
            put(details + jvm.flags, &[1]);
            put(details + jvm.code_size, &[10]);
            put(details + jvm.code + 10, lines);
            put(pool + jvm.holder, &holder.to_le_bytes());
            let mut symbol = |i: u64, text: &str| {
                let at = at + 1536 + i * 512;
                put(at + jvm.symbol_length, &[text.len() as u8]);
                put(at + jvm.symbol_body, text.as_bytes());
                at
            };
            let names = [symbol(1, name), symbol(2, file), symbol(3, class)];
            put(pool + jvm.pool + 8, &names[0].to_le_bytes());
            put(pool + jvm.pool + 16, &names[1].to_le_bytes());
            put(holder + jvm.class_name, &names[2].to_le_bytes());
            match jvm.source {
                Source::Pool(o) => put(pool + o, &[2]),
                Source::Class(o) => put(holder + o, &[2]),
                Source::Unknown => {}
            }
            details + jvm.code
        };
        // Lines: a long step (0xff, two signed numbers), a short one, the end.
        let (inner, outer) = (object(11), object(15));
        let long = |line: u8| [0xff, excess, line * 2 + excess];
        let bytecode = method(
            inner,
            "com/shop/Auth",
            "verifyToken",
            "Auth.java",
            &[&long(41)[..], &[4 << 3 | 2, 0]].concat(),
        );
        method(
            outer,
            "com/shop/Shop",
            "pay",
            "Shop.java",
            &[&long(7)[..], &[2 << 3 | 1, 0]].concat(),
        );
        put(metadata, &inner.to_le_bytes());
        put(metadata + 8, &outer.to_le_bytes());
        Self {
            jvm,
            memory,
            code,
            frame: Interpreted {
                method: inner,
                code: [0, bytecode + 3],
            },
        }
    }
}

#[test]
fn every_layout_is_followed_to_names_and_lines() {
    for kind in 0..LAYOUTS {
        let world = World::new(kind);
        let mut m = Memory::new(std::process::id());
        let known = !matches!(world.jvm.source, Source::Unknown);
        let method = |name: &str, place: &str| JavaMethod {
            name: name.to_string(),
            location: known.then(|| place.to_string()),
        };
        let shop = method("com.shop.Shop.pay", "Shop.java:8");
        let both = vec![method("com.shop.Auth.verifyToken", "Auth.java:43"), shop];
        let mut find = |at: u64| world.jvm.find(&mut m, world.code + at);
        assert_eq!(find(10), Some(JavaCode::Methods(both)), "layout {kind}");
        let shop = method("com.shop.Shop.pay", "Shop.java:8");
        assert_eq!(find(40), Some(JavaCode::Methods(vec![shop])));

        let mut frame = |at: u64| world.jvm.frame(&mut m, world.code + at);
        assert_eq!(frame(2), Some(JavaFrame::Unfinished));
        assert_eq!(frame(10), Some(JavaFrame::Sized(48)));
        let method = method("com.shop.Auth.verifyToken", "Auth.java:41");
        assert_eq!(world.jvm.interpreted(&mut m, &world.frame), Some(method));
    }
}
