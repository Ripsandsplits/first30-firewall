#!/usr/bin/env python3
"""Check staged platform trees, regenerate the release index, or build a portable archive."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "first30.sh"
INDEX = ROOT / "SHA256SUMS"


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args]).decode().strip()


def checked_paths():
    # Files come only from the Git index. Local credentials, caches and test
    # dependencies must never be discovered by walking a maintainer's directory.
    paths = {}
    for row in git("ls-files", "--stage").splitlines():
        mode, sha, stage, path = row.split(None, 3)
        if mode not in ("100644", "100755") or stage != "0":
            raise SystemExit(f"Unsupported staged entry {path}")
        if not re.fullmatch("[A-Za-z0-9_./-]+", path) or ".." in PurePosixPath(path).parts:
            raise SystemExit(f"Unsupported package path {path!r}")
        if path == INDEX.name:
            continue
        if (ROOT / path).is_symlink() or not (ROOT / path).is_file():
            raise SystemExit(f"Expected a regular file at {path}")
        if git("hash-object", "--no-filters", "--", path) != sha:
            raise SystemExit(f"Stage your reviewed changes to {path} before building")
        paths[path] = mode
    if not {"first30.sh", "platforms.lock.json", "README.md"}.issubset(paths):
        raise SystemExit("Missing staged release inputs")
    sources = json.loads((ROOT / "platforms.lock.json").read_text())
    if sorted(s["name"] for s in sources) != ["opnsense", "pfsense", "vyos"]:
        raise SystemExit("Expected exactly three pinned source directories")
    for source in sources:
        name = source["name"]
        if not re.fullmatch("[a-f0-9]{40}", source["commit"]):
            raise SystemExit(f"Missing pinned commit for {name}")
        tree = git("write-tree", "--prefix=platforms/" + name + "/")
        if tree != source["tree"]:
            raise SystemExit(f"Staged tree for {name} differs from platforms.lock.json")
        print(f"{name:10} {source['version']:8} {tree}")
    return paths


def build_archive(outdir, paths):
    version = re.search(r"^release='([0-9.]+)'$", LAUNCHER.read_text(), re.M).group(1)
    prefix = "first30-firewall-" + version
    outdir.mkdir(exist_ok=True, parents=True)
    target = outdir / (prefix + ".tar.gz")
    with target.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for path, mode in sorted({**paths, INDEX.name: "100644"}.items()):
                data = (ROOT / path).read_bytes()
                info = tarfile.TarInfo(prefix + "/" + path)
                info.size = len(data)
                info.mode = int(mode[-3:], 8)
                archive.addfile(info, io.BytesIO(data))
    print(hashlib.sha256(target.read_bytes()).hexdigest(), target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--write", action="store_true", help="refresh the file count and SHA256SUMS")
    modes.add_argument("--archive", type=Path, metavar="DIR", help="write a new verified release tarball")
    args = parser.parse_args()
    paths = checked_paths()
    source = LAUNCHER.read_text()
    current, substitutions = re.subn(r"^release_files=[0-9]+$", f"release_files={len(paths)}", source, flags=re.M)
    if substitutions != 1:
        raise SystemExit("Expected one file count in the launcher")
    if args.write and source != current:
        LAUNCHER.write_text(current)
    elif source != current:
        raise SystemExit("Stale release file count")
    checksums = "".join(
        hashlib.sha256((ROOT / path).read_bytes()).hexdigest() + "  " + path + "\n"
        for path in sorted(paths)
    )
    if args.write:
        INDEX.write_text(checksums)
        print("Review and stage first30.sh and SHA256SUMS, then run this check again.")
    elif not INDEX.exists() or INDEX.read_bytes() != checksums.encode():
        raise SystemExit("SHA256SUMS differs from the reviewed package")
    elif git("hash-object", "--no-filters", "SHA256SUMS") != git("rev-parse", ":SHA256SUMS"):
        raise SystemExit("Stage the updated checksum index")
    print(f"Verified {len(paths)} package members")
    if args.archive:
        build_archive(args.archive, paths)


if __name__ == "__main__":
    main()
