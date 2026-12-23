#!/usr/bin/env python3
"""Lists functions of a Go binary as Go's own tools see them.

usage: go-list.py UNSTRIPPED BINARY... > list
The binaries must hold the same code as the unstripped one.
"""
import subprocess
import sys


def tool(name, binary, **kw):
    run = subprocess.run(["go", "tool", name] + kw.pop("flags", []) + [binary],
                         capture_output=True, text=True, check=True, **kw)
    return run.stdout.splitlines()


full, binaries = sys.argv[1], sys.argv[2:]
functions = []
for line in tool("nm", full, flags=["-size", "-sort", "address"]):
    parts = line.split(None, 3)
    if len(parts) == 4 and parts[2] in "Tt" and int(parts[1]) > 0:
        functions.append((int(parts[0], 16), int(parts[1]), parts[3]))
wanted = [a for at, size, _ in functions for a in (at, at + size // 2)]
out = tool("addr2line", full, input="".join(f"{a:x}\n" for a in wanted))
places = dict(zip(wanted, zip(out[::2], out[1::2])))
for at, size, _ in functions:
    entry_name, entry = places[at]
    # The linker's own marks (runtime.text, runtime.etext) are not functions.
    if entry_name == "?" or entry.startswith(("?", ":")):
        continue
    for a in (at, at + size // 2):
        name, here = places[a]
        for b in binaries:
            print(b, f"{a:x}", name, here, entry, sep="\t")
