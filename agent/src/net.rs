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

#[cfg(test)]
mod tests {
    use super::*;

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
