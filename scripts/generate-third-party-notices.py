#!/usr/bin/env python3
"""Generate or verify THIRD-PARTY-NOTICES.txt from locked Cargo metadata.

Usage:
  scripts/generate-third-party-notices.py --write
  scripts/generate-third-party-notices.py --check

The script walks the non-dev dependency closure of the `gitveil` package using
`cargo metadata --format-version 1 --locked` (platform-independent across
`Cargo.lock`) and bundles every unique license and notice file carried by those
crates into `THIRD-PARTY-NOTICES.txt` for inclusion in release archives.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-NOTICES.txt"
NOTICE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE")


def cargo_metadata() -> dict:
    result = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(result.stdout)


def production_packages(metadata: dict) -> list[dict]:
    packages_by_id = {pkg["id"]: pkg for pkg in metadata["packages"]}
    nodes_by_id = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root_id = metadata["resolve"]["root"]
    if root_id is None:
        raise RuntimeError("Cargo metadata resolve graph has no root package")

    visited: set[str] = set()
    stack = [root_id]
    while stack:
        current = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        node = nodes_by_id[current]
        for dep in node.get("deps", []):
            dep_kinds = dep.get("dep_kinds", [])
            # Keep normal (kind is None) and build dependencies; skip dev-only.
            if not dep_kinds or any(kind.get("kind") != "dev" for kind in dep_kinds):
                stack.append(dep["pkg"])

    visited.discard(root_id)
    third_party = [packages_by_id[pkg_id] for pkg_id in visited]
    third_party.sort(key=lambda pkg: (pkg["name"], pkg["version"]))
    return third_party


def discover_notice_files(crate_dir: Path, declared_license_file: str | None) -> list[Path]:
    candidates: list[Path] = []
    if declared_license_file:
        explicit = (crate_dir / declared_license_file).resolve()
        if explicit.is_file():
            candidates.append(explicit)
    for entry in sorted(crate_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        upper = entry.name.upper()
        if any(upper.startswith(prefix) for prefix in NOTICE_PREFIXES):
            resolved = entry.resolve()
            if resolved not in candidates:
                candidates.append(resolved)
    return candidates


def normalize_text(raw: str) -> str:
    lines = [line.rstrip() for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n"


def render_notices() -> str:
    metadata = cargo_metadata()
    packages = production_packages(metadata)

    texts_by_digest: dict[str, tuple[int, str, list[str]]] = {}
    package_rows: list[tuple[str, str, str, str, list[int]]] = []

    for pkg in packages:
        name = pkg["name"]
        version = pkg["version"]
        spdx = pkg.get("license") or "SEE LICENSE FILE"
        repo = pkg.get("repository") or pkg.get("homepage") or "-"
        crate_dir = Path(pkg["manifest_path"]).parent
        files = discover_notice_files(crate_dir, pkg.get("license_file"))

        ref_ids: list[int] = []
        for path in files:
            content = normalize_text(path.read_text(encoding="utf-8", errors="replace"))
            digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if digest not in texts_by_digest:
                ref_id = len(texts_by_digest) + 1
                texts_by_digest[digest] = (ref_id, content, [])
            ref_id, _, owners = texts_by_digest[digest]
            owner_label = f"{name} {version} ({path.name})"
            if owner_label not in owners:
                owners.append(owner_label)
            if ref_id not in ref_ids:
                ref_ids.append(ref_id)

        if not ref_ids and not pkg.get("license"):
            raise RuntimeError(f"third-party crate {name} {version} has no license metadata or file")
        package_rows.append((name, version, spdx, repo, ref_ids))

    out: list[str] = [
        "Gitveil Third-Party Software Notices and Licenses",
        "=================================================",
        "",
        "This file lists the third-party Rust crates linked into or used to build",
        "Gitveil release binaries, together with their license and notice texts.",
        "Generated deterministically by `scripts/generate-third-party-notices.py`.",
        "",
        f"Total third-party crates: {len(package_rows)}",
        "",
        "Component Index",
        "---------------",
        "",
    ]

    for name, version, spdx, repo, ref_ids in package_rows:
        refs = ", ".join(f"[{ref_id}]" for ref_id in ref_ids) if ref_ids else "[SPDX]"
        out.append(f"- {name} {version} | {spdx} | {repo} | {refs}")

    out.extend(
        [
            "",
            "License and Notice Texts",
            "------------------------",
            "",
        ]
    )

    for ref_id, content, owners in sorted(texts_by_digest.values(), key=lambda item: item[0]):
        out.append("=" * 72)
        out.append(f"[{ref_id}] Applies to:")
        for owner in owners:
            out.append(f"  - {owner}")
        out.append("-" * 72)
        out.append(content.rstrip("\n"))
        out.append("")

    return "\n".join(out).rstrip("\n") + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="write THIRD-PARTY-NOTICES.txt")
    mode.add_argument(
        "--check",
        action="store_true",
        help="verify THIRD-PARTY-NOTICES.txt matches locked Cargo metadata",
    )
    args = parser.parse_args()

    rendered = render_notices()
    if args.write:
        OUTPUT.write_text(rendered, encoding="utf-8")
        print(f"Wrote {OUTPUT.relative_to(ROOT)} ({len(rendered)} bytes)")
        return 0

    if not OUTPUT.is_file():
        print(
            "error: THIRD-PARTY-NOTICES.txt is missing; run ./scripts/generate-third-party-notices.py --write",
            file=sys.stderr,
        )
        return 1

    existing = OUTPUT.read_text(encoding="utf-8")
    if existing != rendered:
        print(
            "error: THIRD-PARTY-NOTICES.txt is out of date; run ./scripts/generate-third-party-notices.py --write",
            file=sys.stderr,
        )
        return 1

    print("THIRD-PARTY-NOTICES.txt is up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
