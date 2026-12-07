"""Shared native release archive construction for Gitveil packaging and installation."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import tarfile
import tempfile

RELEASE_FILES = (
    ("share/licenses/gitveil/LICENSE", 0o644),
    ("share/licenses/gitveil/THIRD-PARTY-NOTICES.txt", 0o644),
    ("bin/gitveil", 0o755),
)


def normalize_platform(
    system: str | None = None, machine: str | None = None
) -> tuple[str, str]:
    normalized_system = (system or platform.system()).lower()
    normalized_machine = (machine or platform.machine()).lower()
    normalized_machine = {
        "amd64": "x86_64",
        "x64": "x86_64",
        "arm64": "aarch64",
    }.get(normalized_machine, normalized_machine)
    return normalized_system, normalized_machine


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def package_version(root: Path) -> str:
    manifest = (root / "Cargo.toml").resolve()
    result = subprocess.run(
        [
            "cargo",
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            str(manifest),
        ],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    metadata = json.loads(result.stdout)
    for package in metadata["packages"]:
        if Path(package["manifest_path"]).resolve() == manifest:
            return str(package["version"])
    raise RuntimeError("Cargo metadata does not contain the Gitveil package")


def archive_root_name(root: Path) -> str:
    system, machine = normalize_platform()
    return f"gitveil-v{package_version(root)}-{system}-{machine}"


def add_deterministic(tar: tarfile.TarFile, path: Path, arcname: str) -> None:
    info = tar.gettarinfo(str(path), arcname)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    if info.isfile():
        with path.open("rb") as source:
            tar.addfile(info, source)
    else:
        tar.addfile(info)


def write_archive(staging_root: Path, archive: Path) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    temporary = archive.with_name(f"{archive.name}.tmp")
    temporary.unlink(missing_ok=True)
    with temporary.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as output:
                paths = [staging_root, *sorted(staging_root.rglob("*"))]
                for path in paths:
                    add_deterministic(
                        output,
                        path,
                        str(path.relative_to(staging_root.parent)),
                    )
    temporary.replace(archive)


def expected_archive_members(archive_root: str) -> set[str]:
    root = PurePosixPath(archive_root)
    files = {root / relative for relative, _ in RELEASE_FILES}
    directories = {root}
    for file in files:
        directories.update(file.parents)
    directories.discard(PurePosixPath("."))
    return {str(path) for path in files | directories}


def validate_archive(archive: Path, archive_root: str) -> None:
    expected = expected_archive_members(archive_root)
    with tarfile.open(archive, "r:gz") as package:
        member_list = package.getmembers()
    members = {member.name: member for member in member_list}
    if len(member_list) != len(members):
        raise RuntimeError("release archive contains duplicate member names")
    if set(members) != expected:
        missing = sorted(expected - set(members))
        extra = sorted(set(members) - expected)
        raise RuntimeError(
            f"invalid release archive layout; missing={missing}, extra={extra}"
        )

    files = {f"{archive_root}/{relative}" for relative, _ in RELEASE_FILES}
    for name, member in members.items():
        if name in files and not member.isfile():
            raise RuntimeError(f"release member is not a file: {name}")
        if name not in files and not member.isdir():
            raise RuntimeError(f"release member is not a directory: {name}")
    for executable in [
        f"{archive_root}/{relative}" for relative, mode in RELEASE_FILES if mode & 0o111
    ]:
        if members[executable].mode & 0o111 == 0:
            raise RuntimeError(f"release executable is not executable: {executable}")


def build_archive(root: Path, output_dir: Path, binary: Path) -> Path:
    if not binary.is_file():
        raise RuntimeError(f"Gitveil release binary is missing: {binary}")

    archive_root = archive_root_name(root)
    with tempfile.TemporaryDirectory(prefix="gitveil-package-") as temporary:
        staging_root = Path(temporary) / archive_root
        destinations = {
            binary: staging_root / "bin" / "gitveil",
            root / "LICENSE": staging_root / "share" / "licenses" / "gitveil" / "LICENSE",
            root / "THIRD-PARTY-NOTICES.txt": (
                staging_root / "share" / "licenses" / "gitveil" / "THIRD-PARTY-NOTICES.txt"
            ),
        }
        for source, destination in destinations.items():
            if not source.is_file():
                raise RuntimeError(f"release input is missing: {source}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        os.chmod(staging_root / "bin" / "gitveil", 0o755)
        archive = output_dir / f"{archive_root}.tar.gz"
        write_archive(staging_root, archive)
    validate_archive(archive, archive_root)
    return archive
