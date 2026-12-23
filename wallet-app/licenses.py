#!/usr/bin/env python3
"""Print the licence texts of every library inside the wallet program."""
import json
import pathlib
import subprocess

raw = subprocess.check_output(["cargo", "metadata", "--format-version=1", "--locked"])
meta = json.loads(raw)
packages = {p["id"]: p for p in meta["packages"]}
print("The QTMC Wallet contains the following open source libraries.\n")
texts = {}
for node in sorted(meta["resolve"]["nodes"], key=lambda n: packages[n["id"]]["name"]):
    pkg = packages[node["id"]]
    if pkg["source"] is None:
        continue
    print(f'{pkg["name"]} {pkg["version"]}: {pkg["license"] or "see text below"}')
    folder = pathlib.Path(pkg["manifest_path"]).parent
    for file in sorted(folder.rglob("*")):
        name = file.name.upper()
        depth = len(file.relative_to(folder).parts)
        if file.is_file() and depth <= 2 and name.startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "OFL", "UFL")):
            text = file.read_text(errors="replace").strip()
            texts.setdefault(text, []).append(pkg["name"])
for text, names in texts.items():
    print("\n" + "=" * 78 + "\n" + ", ".join(sorted(set(names))) + "\n" + "=" * 78 + "\n")
    print(text)
