// SPDX-License-Identifier: Apache-2.0
use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=../ebpf/culprit.bpf.c");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("abi.h"), culprit_abi::C_HEADER.concat()).expect("write abi.h");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("target arch");
    let define = if arch == "aarch64" { "arm64" } else { "x86" };
    let status = Command::new("clang")
        .args(["-g", "-O2", "-Wall", "-Werror", "-target", "bpf"])
        .arg(format!("-D__TARGET_ARCH_{define}"))
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .arg(format!("-I{}", out.display()))
        .args(["-c", "../ebpf/culprit.bpf.c", "-o"])
        .arg(out.join("culprit.bpf.o"))
        .status()
        .expect("clang is required to build the eBPF object");
    assert!(
        status.success(),
        "clang failed to compile ebpf/culprit.bpf.c"
    );
}
