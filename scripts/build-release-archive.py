#!/usr/bin/env python3
"""Build a native Gitveil release archive."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

from _lib.release_archive import build_archive, digest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=Path("dist"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    if not args.skip_build:
        subprocess.run(["cargo", "build", "--release", "--locked"], cwd=root, check=True)
    binary = (args.binary or root / "target" / "release" / "gitveil").resolve()
    output_dir = args.output_dir if args.output_dir.is_absolute() else root / args.output_dir
    archive = build_archive(root, output_dir, binary)
    checksum = digest(archive)
    checksum_file = archive.with_suffix(f"{archive.suffix}.sha256")
    checksum_file.write_text(f"{checksum}  {archive.name}\n", encoding="utf-8")
    print(archive)
    print(checksum_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
