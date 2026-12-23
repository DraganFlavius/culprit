// SPDX-License-Identifier: Apache-2.0
//! Demo service. `v1` derives the signing key once; `v2` ships a classic bug:
//! it derives the key again on every request. Prints its own CPU ground truth.
use std::{env, thread, time::{Duration, Instant}};

fn thread_cpu() -> f64 {
    #[repr(C)]
    struct Ts { s: i64, n: i64 }
    extern "C" { fn clock_gettime(id: i32, t: *mut Ts) -> i32; }
    let mut t = Ts { s: 0, n: 0 };
    unsafe { clock_gettime(3, &mut t) };
    t.s as f64 + t.n as f64 / 1e9
}

#[inline(always)]
fn mix(mut h: u64, rounds: u64) -> u64 {
    for i in 0..rounds {
        h = (h ^ i).wrapping_mul(0x100000001b3).rotate_left(17);
    }
    h
}

mod auth_worker {
    #[inline(never)]
    pub fn verify_token(token: u64, unit: u64, rederive_key: bool) -> u64 {
        let derivations = if rederive_key { 12 } else { 1 };
        let mut key = token;
        for _ in 0..derivations {
            key = super::mix(key, unit);
        }
        std::hint::black_box(key)
    }
}

mod cart {
    #[inline(never)]
    pub fn price_items(seed: u64, unit: u64) -> u64 {
        std::hint::black_box(super::mix(seed, unit * 3))
    }
}

fn main() {
    let v2 = env::args().nth(1).as_deref() == Some("v2");
    let secs: u64 = env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(30);
    // Rounds per millisecond, calibrated once per machine by `loads calibrate`.
    let unit = env::var("UNIT").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(500_000) * 3 / 2;
    let mut acc = 1;
    let (start, mut verify, total0) = (Instant::now(), 0.0, thread_cpu());
    let mut next = start;
    while start.elapsed().as_secs() < secs {
        let c = thread_cpu();
        acc ^= auth_worker::verify_token(acc, unit, v2);
        verify += thread_cpu() - c;
        acc ^= cart::price_items(acc, unit);
        next += Duration::from_millis(60);
        thread::sleep(next.saturating_duration_since(Instant::now()));
    }
    let total = thread_cpu() - total0;
    println!("truth checkout verify_token_share={:.4} cpu={total:.3} acc={acc}", verify / total);
}
