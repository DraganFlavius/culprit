# Contributing

Bug reports, kernels it fails on, and pull requests are welcome. For anything larger than a fix, open an issue first.

## Build and test

You need Rust (the version in `rust-toolchain.toml` installs itself), `clang` and `libbpf-dev`.

```sh
make check    # format, lints, unit tests, chart
make e2e      # needs Docker: Linux 5.15 and 6.8, a Kubernetes node, the overhead
```

On Windows, double-click `e2e/all.cmd` with Docker Desktop running. With KVM the full run takes about half an hour; without it, several times longer.

## Rules

- **Fix the code, not the test.** Never relax an assertion or a security control to get a green run.
- **Numbers need a source.** State which are exact, which are sampled, and what was measured where.
- A bug fix comes with the test that would have caught it.
- A change that an operator will notice gets a line in `CHANGELOG.md`. It becomes the text of the release.
- Kernel code must load on Linux 5.15 and on RHEL 9, and must not lose data silently. No classic tracepoints: Red Hat's kernels have another layout. And nothing from the caller's memory that a judgement rests on: it may not be there yet, or be changed at the right moment. Take the kernel's own copy.

## Licence and sign-off

Contributions are accepted under the licence of the files they change: Apache-2.0, or `GPL-2.0-only OR BSD-2-Clause` in `ebpf/`. There is no contributor agreement. Sign off each commit (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
