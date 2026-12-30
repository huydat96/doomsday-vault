#!/usr/bin/env python3
"""Collect notices for linked modules from locally verified Go modules."""
import os
from pathlib import Path
import subprocess
import sys

out = Path(sys.argv[1])
modules = {}
for target, package in (("linux", "./cmd/dv"), ("windows", "./cmd/DoomsdayVault"), ("windows", "./cmd/dv")):
    env = dict(os.environ, GOOS=target, GOARCH="amd64", CGO_ENABLED="0")
    spec = '{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}'
    rows = subprocess.check_output(["go","list","-mod=readonly","-deps","-f",spec,package], env=env, text=True)
    for row in rows.splitlines():
        if row.strip():
            name, ver, location = row.split("\t")
            modules[(name, ver)] = Path(location)
go_root = Path(subprocess.check_output(["go","env","GOROOT"], text=True).strip())
go_version = subprocess.check_output(["go","version"], text=True).strip()
modules[("Go standard library and runtime", go_version)] = go_root

missing = []
with out.open("w", encoding="utf-8") as f:
    f.write("Doomsday Vault third-party license notices\n")
    for (module, ver), loc in sorted(modules.items()):
        f.write(f"\n======= {module} {ver} =======\n")
        docs = sorted(p for p in loc.iterdir() if p.is_file() and
                      p.name.upper().startswith(("LICENSE","COPYING","NOTICE","PATENTS","LICENCE","UNLICENSE")))
        if not docs:
            missing.append((module, ver))
            continue
        for doc in docs:
            f.write(f"--- {doc.name} ---\n")
            f.write(doc.read_text(encoding="utf-8", errors="replace").rstrip()+"\n")
if missing:
    raise SystemExit("License/notice files need manual collection: " + ", ".join(f"{k}@{v}" for k,v in missing))
print(f"Collected local license/notice files for {len(modules)} build modules/runtime")
