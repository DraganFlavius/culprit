// SPDX-License-Identifier: Apache-2.0
//! Reads the kernel's connection table over netlink: which open connections were
//! translated, and to whom. Needed once at start (connection pools and HTTP/2
//! streams live for days) and as a fallback for IPVS.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use anyhow::{bail, Context, Result};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Translation {
    pub proto: u8,
    pub source: SocketAddr,
    /// The address the application connected to.
    pub seen: SocketAddr,
    /// The address that really answers.
    pub real: SocketAddr,
}

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const CTNETLINK_GET: u16 = (1 << 8) | 1;
const REQUEST_DUMP: u16 = 0x1 | 0x300;
const TUPLE_ORIG: u16 = 1;
const TUPLE_REPLY: u16 = 2;

pub fn translations() -> Result<Vec<Translation>> {
    let mut out = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        dump(family, &mut out).context("read connection table")?;
    }
    Ok(out)
}

fn dump(family: u8, out: &mut Vec<Translation>) -> Result<()> {
    // SAFETY: plain socket(2); the fd is checked and then owned.
    let fd = unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("netlink socket");
        }
        OwnedFd::from_raw_fd(fd)
    };
    let timeout = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    // SAFETY: valid fd, correctly sized option value.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            std::mem::size_of_val(&timeout) as u32,
        );
    }
    let mut req = Vec::with_capacity(20);
    req.extend(20u32.to_ne_bytes());
    req.extend(CTNETLINK_GET.to_ne_bytes());
    req.extend(REQUEST_DUMP.to_ne_bytes());
    req.extend([0; 8]); // sequence, port id
    req.extend([family, 0, 0, 0]);
    // SAFETY: the buffer outlives the call and its length is exact.
    let sent = unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error()).context("send");
    }
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        // SAFETY: writes at most buf.len() bytes into buf.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("receive");
        }
        if parse_messages(&buf[..n as usize], out)? {
            return Ok(());
        }
    }
}

/// Returns true at the end of the dump.
fn parse_messages(mut b: &[u8], out: &mut Vec<Translation>) -> Result<bool> {
    while b.len() >= 16 {
        let len = u32::from_ne_bytes(b[..4].try_into()?) as usize;
        let kind = u16::from_ne_bytes(b[4..6].try_into()?);
        if len < 16 || len > b.len() {
            bail!("malformed netlink message");
        }
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = b
                    .get(16..20)
                    .map_or(0, |c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
                if code == 0 {
                    return Ok(true);
                }
                bail!("{}", io::Error::from_raw_os_error(-code));
            }
            _ => out.extend(b.get(20..len).and_then(translation)),
        }
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    Ok(false)
}

fn translation(attrs: &[u8]) -> Option<Translation> {
    let (proto, source, seen) = tuple(find(attrs, TUPLE_ORIG)?)?;
    let (_, real, _) = tuple(find(attrs, TUPLE_REPLY)?)?;
    (real != seen).then_some(Translation {
        proto,
        source,
        seen,
        real,
    })
}

fn tuple(b: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (ip, l4) = (find(b, 1)?, find(b, 2)?);
    let v4 = |k| {
        find(ip, k)
            .and_then(|a| <[u8; 4]>::try_from(a).ok())
            .map(|a| IpAddr::V4(Ipv4Addr::from(a)))
    };
    let v6 = |k| {
        find(ip, k)
            .and_then(|a| <[u8; 16]>::try_from(a).ok())
            .map(|a| IpAddr::V6(Ipv6Addr::from(a)))
    };
    let port = |k| {
        find(l4, k)
            .and_then(|p| <[u8; 2]>::try_from(p).ok())
            .map(u16::from_be_bytes)
    };
    let src = v4(1).or_else(|| v6(3))?;
    let dst = v4(2).or_else(|| v6(4))?;
    Some((
        *find(l4, 1)?.first()?,
        SocketAddr::new(src, port(2)?),
        SocketAddr::new(dst, port(3)?),
    ))
}

fn find(mut b: &[u8], want: u16) -> Option<&[u8]> {
    while b.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([b[0], b[1]]));
        let kind = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff; // strip nested / byte-order flags
        if len < 4 || len > b.len() {
            return None;
        }
        if kind == want {
            return Some(&b[4..len]);
        }
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 4) as u16).to_ne_bytes().to_vec();
        v.extend(kind.to_ne_bytes());
        v.extend(body);
        v.resize(v.len().next_multiple_of(4), 0);
        v
    }

    fn tuple_attr(kind: u16, src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let ip = [attr(1, &src), attr(2, &dst)].concat();
        let l4 = [
            attr(1, &[6]),
            attr(2, &sport.to_be_bytes()),
            attr(3, &dport.to_be_bytes()),
        ]
        .concat();
        attr(
            kind | 0x8000,
            &[attr(1 | 0x8000, &ip), attr(2 | 0x8000, &l4)].concat(),
        )
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 16) as u32).to_ne_bytes().to_vec();
        v.extend(kind.to_ne_bytes());
        v.extend([0; 10]);
        v.extend(body);
        v
    }

    #[test]
    fn service_address_maps_to_the_real_pod() {
        let mut body = vec![2, 0, 0, 0];
        body.extend(tuple_attr(
            TUPLE_ORIG,
            [10, 0, 1, 5],
            41000,
            [10, 96, 0, 20],
            80,
        ));
        body.extend(tuple_attr(
            TUPLE_REPLY,
            [10, 0, 2, 10],
            8080,
            [10, 0, 1, 5],
            41000,
        ));
        let mut out = vec![];
        let mut b = message(CTNETLINK_GET, &body);
        b.extend(message(NLMSG_DONE, &[0; 4]));
        assert!(parse_messages(&b, &mut out).unwrap());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seen.to_string(), "10.96.0.20:80");
        assert_eq!(out[0].real.to_string(), "10.0.2.10:8080");
        assert_eq!(out[0].source.to_string(), "10.0.1.5:41000");
    }

    #[test]
    fn untranslated_and_truncated_entries_are_ignored() {
        let mut body = vec![2, 0, 0, 0];
        body.extend(tuple_attr(
            TUPLE_ORIG,
            [10, 0, 1, 5],
            41000,
            [10, 0, 2, 10],
            80,
        ));
        body.extend(tuple_attr(
            TUPLE_REPLY,
            [10, 0, 2, 10],
            80,
            [10, 0, 1, 5],
            41000,
        ));
        let mut out = vec![];
        assert!(!parse_messages(&message(CTNETLINK_GET, &body), &mut out).unwrap());
        assert!(!parse_messages(&message(CTNETLINK_GET, &body[..30]), &mut out).unwrap());
        assert!(out.is_empty());
        assert!(parse_messages(
            &[200, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &mut out
        )
        .is_err());
    }
}
