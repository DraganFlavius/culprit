// SPDX-License-Identifier: Apache-2.0
#![no_std]
//! The contract between the eBPF object and the daemon, written once.
//!
//! `abi!` emits the Rust struct and the matching C definition. The agent's build
//! script writes [`C_HEADER`] to `abi.h`, so the two sides cannot drift, and a
//! struct with implicit padding does not compile.

#[allow(non_camel_case_types)]
pub type s32 = i32;

macro_rules! abi {
    (@ty $t:ident) => { $t };
    (@ty $t:ident $len:literal) => { [$t; $len] };
    ($( $(#[$doc:meta])* struct $name:ident { $( $f:ident : $t:ident $([$len:literal])? ),* $(,)? } )*) => {
        $(
            $(#[$doc])*
            #[repr(C)]
            #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
            pub struct $name { $( pub $f: abi!(@ty $t $($len)?) ),* }
            const _: () = assert!(
                0 $( + core::mem::size_of::<abi!(@ty $t $($len)?)>() )* == core::mem::size_of::<$name>(),
                concat!(stringify!($name), " has hidden padding: uninitialised kernel bytes would leak")
            );
        )*
        const STRUCTS: &str = concat!( $(
            "struct ", stringify!($name), " {\n",
            $( "\t__", stringify!($t), " ", stringify!($f), $( "[", stringify!($len), "]", )? ";\n", )*
            "};\n",
        )* );
    };
}

macro_rules! constants {
    ($( $(#[$doc:meta])* $name:ident = $v:literal; )*) => {
        $( $(#[$doc])* pub const $name: u32 = $v; )*
        const CONSTANTS: &str = concat!( $( "#define ", stringify!($name), " ", stringify!($v), "\n", )* );
    };
}

constants! {
    SIG_EXEC = 1;
    SIG_SENSITIVE_OPEN = 2;
    SIG_BPF_LOAD = 3;
    SAMPLE_CPU = 1;
    SAMPLE_NET = 2;
    /// Return addresses and stack bytes in one sample. The function that owns a
    /// cost is near the top, but libraries keep large buffers there: Rust's sort
    /// alone uses 4 KiB.
    SAMPLE_CALLS = 48;
    SAMPLE_STACK = 8192;
    /// A second piece, for processes that need it, from where the agent says:
    /// Java 8 and 11 keep a buffer of 64 KiB on the stack while they send.
    SAMPLE_MORE = 16384;
    /// The copy starts this far below the stack pointer: a function may use that
    /// much without moving it, and assembly does.
    SAMPLE_BELOW = 128;
    /// Counters in DROPS. NET and DETAIL count bytes; the others count records.
    DROP_CPU = 0;
    DROP_NET = 1;
    DROP_CONN = 2;
    DROP_SIGNAL = 3;
    DROP_DETAIL = 4;
    DROP_KINDS = 5;
    /// Same map, after the losses: nanoseconds spent inside our own probes.
    SPENT_NS = 5;
    COUNTERS = 6;
}

abi! {
    /// Written by the daemon, read by every probe.
    struct Ctrl { epoch: u32, stack_every: u32, cpu_one_in: u32, net_one_in: u32 }
    /// What one thread was doing, for CPU time or for traffic: its registers and
    /// the top of its stack. `weight` is samples or bytes. Return addresses and
    /// the stack follow; a kernel thread has neither and sends only this.
    struct SampleHead {
        cgroup: u64, weight: u64, ip: u64, sp: u64, fp: u64, lr: u64, peer: u8[16],
        thread: u8[16], tgid: u32, kind: u32, class_id: u16, peer_port: u16, calls_len: u16, stack_len: u16,
        more_at: u32, more_len: u32,
    }
    /// Bounded by design: processes x traffic classes, never ports or addresses.
    struct NetKey { cgroup: u64, tgid: u32, class_id: u16, epoch: u16 }
    struct NetVal { tx: u64, rx: u64, calls: u64 }
    struct ConnKey { cgroup: u64, peer: u8[16], tgid: u32, epoch: u32, peer_port: u16, class_id: u16, pad: u32 }
    /// Connection as the application sees it (virtual service address).
    struct NatKey { saddr: u8[16], daddr: u8[16], sport: u16, dport: u16, proto: u32 }
    /// Where NAT really sent it. `at` is seconds since boot.
    struct NatVal { daddr: u8[16], dport: u16, class_id: u16, at: u32 }

    /// Per-socket accumulator; `class_plus1` is 0 until the destination is known.
    struct SockState {
        cgroup: u64, tx: u64, rx: u64, peer: u8[16], tgid: u32, class_plus1: u32,
        calls: u32, epoch: u16, peer_port: u16,
    }
    struct Signal { cgroup: u64, tgid: u32, kind: u32, path: u8[128] }
}

const PARTS: [&str; 3] = [
    "#pragma once\n#include <linux/types.h>\n",
    CONSTANTS,
    STRUCTS,
];

/// The generated C header, in pieces to be written in order.
pub const C_HEADER: [&str; 3] = PARTS;
