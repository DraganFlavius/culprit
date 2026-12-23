# Languages

What the agent needs to split a workload's cost into functions. Without it the workload's own cost stays exact, and the report shows a group such as `[generated code]` or `[libjvm.so]` instead.

| Language | Set this | Tested versions |
|---|---|---|
| Go | nothing | 1.16 to 1.27 |
| Java and other JVM languages, on HotSpot | nothing for CPU; `-XX:+PreserveFramePointer` for network | 8 to 26 |
| Node | `NODE_OPTIONS=--perf-basic-prof` | 20, 22, 24, 26 |
| Python | `PYTHONPERFSUPPORT=1` | 3.12 to 3.15 |
| .NET | `DOTNET_PerfMapEnabled=3` | 8, 10 |
| C, C++, Rust | a binary with symbols and frame pointers | |

## Who owns a cost

The nearest function on the stack that the application's authors wrote or added as a dependency. The language's own library never owns a cost, its caller does: sorting in `sort.Ints` belongs to the function that called it. Only when no such function is on the stack is the library or the runtime named, for example `[go garbage collector]`.

## Go

Names, files and lines come from the table the Go runtime uses for its own stack traces. It survives `-ldflags="-s -w"` and `strip`. Assembly routines that use the frame pointer for something else, such as SHA-256 and other cryptography, appear under their own name instead of their caller's.

## Java

The compiler inlines aggressively. The agent reads the compiler's own description of that, so a cost lands on the method it was written in, with file and line.

- The compiler describes only calls and safepoints, and between two of them the next one counts. A tight loop without either can therefore land on the method it was inlined into. `-XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints` makes the JVM describe every instruction; profilers commonly ask for it.
- Code that is still interpreted shows as `[java interpreter]`.
- Without `-XX:+PreserveFramePointer` only the innermost method is known. CPU spent inside the JDK is then named after the JDK method, and traffic after the system library that sent it.
- OpenJ9 and GraalVM native images are not supported.

## Node

`--perf-basic-prof` makes V8 append a line to `/tmp/perf-PID.map` for each function it compiles. V8 does not say what it inlined, so a cost lands on the function that was compiled. The file grows while the process runs; `--perf-basic-prof-only-functions` keeps it smaller. Neither made our two benchmarks measurably slower.

## Python

`PYTHONPERFSUPPORT=1` works from 3.12 and needs an interpreter built with frame pointers, as the official Docker images and Ubuntu's packages are. It is not free: every call of a Python function gets slower. A program that does nothing but call a tiny function took 50% to 90% longer in our measurement, one that loops inside a function took no longer. Real services lie in between, so try it on one replica first.

## .NET

`DOTNET_PerfMapEnabled=3` writes the perf map alone. The runtime does not say what it inlined, and gives no lines.

## When names are missing

- **Read-only root file system:** Node, Python and .NET write to `/tmp`. Mount an `emptyDir` there.
- **`[name-of-the-program]`:** the binary was stripped. Keep its symbols; debug information is optional and adds lines.
- **Cost on the wrong caller, or none:** a library without frame pointers cut the stack. Rebuild with `-fno-omit-frame-pointer`, or in Rust with `-C force-frame-pointers=yes`.
- **Traffic owned by `send`, `write` or `[ld-musl-x86_64.so.1]`:** the image's own C library was built without frame pointers. Seen on x86 with Debian 12 under .NET 8 and with Alpine under Java. Go is not affected. Ubuntu 24.04 images are built with them.
