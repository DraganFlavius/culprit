# Languages

What the agent needs to split a workload's cost into functions. Without it the workload's own cost stays exact, and the report shows a group such as `[generated code]` instead.

| Language | Set this | Tested versions |
|---|---|---|
| Go | nothing | 1.16 to 1.27 |
| Java and other JVM languages, on HotSpot | nothing | 8 to 26 |
| C, C++, Rust | keep the symbol table: do not run `strip` | gcc 12, Rust stable |
| Node | `NODE_OPTIONS=--perf-basic-prof` | 20, 22, 24, 26 |
| Python | `PYTHONPERFSUPPORT=1` | 3.12 to 3.15 |
| .NET | `DOTNET_PerfMapEnabled=3` | 8, 10 |

No language needs frame pointers. CI runs a program in each of them, in the official images, on x86 and ARM, and compares the report with what the program is known to do.

## Who owns a cost

The nearest function on the stack that the application's authors wrote or added as a dependency. The language's own library never owns a cost, its caller does: sorting in `sort.Ints` belongs to the function that called it, and so does compression in zlib or a hash in OpenSSL. Only when no such function is on the stack is the library or the runtime named, for example `[go garbage collector]` or `[java compiler]`.

## How the caller is found

Following frame pointers fails in most programs, because compilers leave them out. Instead a sample carries the registers and the top 2 KiB of the stack, and the agent steps through it with what each kind of code says about itself:

| Code | Says how to find its caller |
|---|---|
| C, C++, Rust and their libraries | the tables for exception handling (`.eh_frame`), which survive `strip` |
| Go | the table its garbage collector uses |
| Java | frame sizes in the JVM's tables; interpreted methods from the interpreter's frames |
| JavaScript, Python, C# | frame pointers, which their compilers always keep |

Where a library keeps a large buffer on the stack, that is not enough. The agent notices, and from then on samples of that process bring another 8 KiB from where the walk ended. Where nothing describes the code, as in Alpine's C library, the agent takes the nearest word on the stack that follows a call instruction.

`copy_stacks = false` under `[agent]` turns the copying off. Then only programs and libraries built with frame pointers are split correctly.

## Go

Names, files and lines come from the table the Go runtime uses for its own stack traces. It survives `-ldflags="-s -w"` and `strip`.

## Java

The compiler inlines aggressively. The agent reads the compiler's own description of that, so a cost lands on the method it was written in, with file and line.

- The compiler describes only calls and safepoints, and between two of them the next one counts. A tight loop without either can therefore land on the method it was inlined into. `-XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints` makes the JVM describe every instruction; profilers commonly ask for it.
- OpenJ9 and GraalVM native images are not supported.

## Node

`--perf-basic-prof` makes V8 append a line to `/tmp/perf-PID.map` for each function it compiles. V8 does not say what it inlined, so a cost lands on the function that was compiled. The file grows while the process runs; `--perf-basic-prof-only-functions` keeps it smaller. Neither made our two benchmarks measurably slower.

## Python

`PYTHONPERFSUPPORT=1` works from 3.12. It is not free: every call of a Python function gets slower. A program that does nothing but call a tiny function took 50% to 90% longer in our measurement, one that loops inside a function took no longer. Real services lie in between, so try it on one replica first.

## .NET

`DOTNET_PerfMapEnabled=3` writes the perf map alone. The runtime does not say what it inlined, and gives no lines.

## When names are missing

- **Read-only root file system:** Node, Python and .NET write to `/tmp`. Mount an `emptyDir` there.
- **`[name-of-the-program]`:** the binary was stripped. Keep its symbols; debug information is optional and adds lines.
