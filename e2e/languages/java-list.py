#!/usr/bin/env python3
"""Turns the output of java-list.c into "address, methods" for code still there.

usage: java-list.py AGENT_OUTPUT > list
"""
import re
import sys

blocks = {}  # start -> (end, {address: methods})
current = {}


def drop(start, end):
    for s in [s for s, (e, _) in blocks.items() if s < end and e > start]:
        del blocks[s]


def stable(methods):
    """Classes made at run time carry numbers that change with every start."""
    methods = re.sub(r"\$\$Lambda[^ @]*(?=\.[^.@ ]+( |@|$))", "$$Lambda", methods)
    return re.sub(r"[./](0x[0-9a-f]+|\d+)(?=\.)", "", methods)


for line in open(sys.argv[1], errors="replace"):
    if not line.endswith("\n"):
        break  # still being written
    if line.startswith("+ "):
        start, size = line[2:].split()
        start, end = int(start, 16), int(start, 16) + int(size)
        drop(start, end)
        current = {}
        blocks[start] = (end, current)
    elif line.startswith("- "):
        blocks.pop(int(line[2:], 16), None)
    else:
        address, methods = line.rstrip("\n").split("\t")
        if methods and "?" not in methods:
            current[address] = stable(methods)
for _, places in blocks.values():
    for address, methods in places.items():
        print(address, methods, sep="\t")
