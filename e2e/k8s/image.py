#!/usr/bin/env python3
"""Builds a minimal container image archive from binaries and the libraries they
need. Load it with `docker load -i` or `ctr -n k8s.io images import`.

image.py OUT.tar NAME:TAG ENTRYPOINT BINARY[=/path/in/image]..."""
import hashlib, io, json, os, re, subprocess, sys, tarfile

out, name, entry, items = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
files = {}
for item in items:
    src, _, dst = item.partition("=")
    files[dst or "/" + os.path.basename(src)] = src
    libs = subprocess.run(["ldd", src], capture_output=True, text=True).stdout
    for lib in re.findall(r"(/\S+)", libs):
        files[("/lib64/" if "ld-linux" in lib else "/lib/x86_64-linux-gnu/") + os.path.basename(lib)] = lib


def add(tar, path, data, mode=0o644, kind=tarfile.REGTYPE, link=""):
    info = tarfile.TarInfo(path.lstrip("/"))
    info.size, info.mode, info.type, info.linkname = len(data), mode, kind, link
    tar.addfile(info, io.BytesIO(data))


layer = io.BytesIO()
with tarfile.open(fileobj=layer, mode="w") as t:
    for d in ("tmp",):
        add(t, d, b"", 0o1777, tarfile.DIRTYPE)
    for dst, src in sorted(files.items()):
        add(t, dst, open(os.path.realpath(src), "rb").read(), 0o755)
    if "/bin/busybox" in files:
        for applet in subprocess.run([files["/bin/busybox"], "--list"], capture_output=True, text=True).stdout.split():
            if f"/bin/{applet}" not in files:
                add(t, f"/bin/{applet}", b"", kind=tarfile.SYMTYPE, link="busybox")
layer = layer.getvalue()
digest = hashlib.sha256(layer).hexdigest()
config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Entrypoint": [entry], "Env": ["PATH=/bin"]},
                     "rootfs": {"type": "layers", "diff_ids": [f"sha256:{digest}"]}}).encode()
cfg = hashlib.sha256(config).hexdigest() + ".json"
with tarfile.open(out, "w") as t:
    add(t, cfg, config)
    add(t, f"{digest}/layer.tar", layer)
    add(t, "manifest.json", json.dumps([{"Config": cfg, "RepoTags": [name], "Layers": [f"{digest}/layer.tar"]}]).encode())
print(f"{out}: {name}, {len(layer) / 1e6:.1f} MB")
