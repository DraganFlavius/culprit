//! The same shop as shop.go: verify_token costs three times as much as price_items.
use std::{
    env,
    hint::black_box,
    io::Write,
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};

#[inline(never)]
fn verify_token(rounds: u32) {
    let mut h = 17u32;
    for i in 0..rounds {
        h = black_box(h.wrapping_mul(31).wrapping_add(h >> 7) ^ i);
    }
    black_box(h);
}

struct Cart {
    items: Vec<String>,
}

impl Cart {
    #[inline(never)]
    fn price_items(&mut self) {
        self.items.clear();
        for i in 0..500u32 {
            self.items.push(format!("item {}", i * 7919 % 10007));
        }
        self.items.sort(); // the library's work is this function's cost
        black_box(&self.items);
    }
}

#[inline(never)]
fn send_invoices(to: &mut TcpStream) {
    let page = vec![0u8; 32 << 10];
    for _ in 0..32 {
        to.write_all(&page).expect("the peer takes everything");
    }
}

fn spend(millis: u64, mut work: impl FnMut()) {
    let end = Instant::now() + Duration::from_millis(millis);
    while Instant::now() < end {
        work();
    }
}

fn main() {
    let mut to = env::args().nth(1).map(|a| TcpStream::connect(a).expect("the peer"));
    let mut cart = Cart { items: Vec::new() };
    loop {
        spend(60, || verify_token(20_000));
        spend(20, || cart.price_items());
        if let Some(to) = &mut to {
            send_invoices(to);
        }
        thread::sleep(Duration::from_millis(20));
    }
}
