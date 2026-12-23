// SPDX-License-Identifier: Apache-2.0
//! Address helpers. Everything is stored as 16 bytes, IPv4 in v4-mapped form.

use std::net::{IpAddr, Ipv6Addr};

use anyhow::{Context, Result};

pub fn octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    }
}

pub fn address(a: &[u8; 16]) -> IpAddr {
    Ipv6Addr::from(*a).to_canonical()
}

/// `10.0.0.0/8` or `fd00::/8` to a 128-bit prefix.
pub fn parse_cidr(s: &str) -> Result<([u8; 16], u32)> {
    let (ip, len) = s
        .split_once('/')
        .with_context(|| format!("not a CIDR: {s}"))?;
    let len: u32 = len.parse().with_context(|| format!("bad prefix in {s}"))?;
    let ip: IpAddr = ip.parse().with_context(|| format!("bad address in {s}"))?;
    let (max, shift) = if ip.is_ipv4() { (32, 96) } else { (128, 0) };
    anyhow::ensure!(len <= max, "bad prefix in {s}");
    Ok((octets(ip), len + shift))
}

/// A parsed CIDR without the bits its prefix does not cover.
pub fn network((address, len): ([u8; 16], u32)) -> ([u8; 16], u32) {
    let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
    let net = u128::from_be_bytes(address) & mask;
    (net.to_be_bytes(), len)
}

/// Whether an address lies in a parsed CIDR.
pub fn contains(cidr: ([u8; 16], u32), ip: IpAddr) -> bool {
    network(cidr) == network((octets(ip), cidr.1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_is_the_same_however_it_is_written() {
        let c = |s: &str| parse_cidr(s).unwrap();
        assert_eq!(network(c("10.0.2.77/24")), c("10.0.2.0/24"));
        assert!(contains(c("10.0.2.77/24"), "10.0.2.1".parse().unwrap()));
        assert!(!contains(c("10.0.2.77/24"), "10.0.3.1".parse().unwrap()));
        assert!(contains(c("0.0.0.0/0"), "203.0.113.9".parse().unwrap()));
        assert!(!contains(c("0.0.0.0/0"), "2001:db8::1".parse().unwrap()));
        assert!(contains(c("::/0"), "2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn cidr_v4_is_mapped() {
        let (a, l) = parse_cidr("10.0.2.0/24").unwrap();
        assert_eq!(l, 120);
        assert_eq!(address(&a).to_string(), "10.0.2.0");
    }

    #[test]
    fn cidr_rejects_garbage() {
        for bad in ["10.0.0.0", "10.0.0.0/33", "x/8", "fd00::/129"] {
            assert!(parse_cidr(bad).is_err(), "{bad} accepted");
        }
    }
}
