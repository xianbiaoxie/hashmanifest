#!/usr/bin/env python3
"""hashmanifest — generate and verify SHA-256 file manifests.

Pure Python standard library. No third-party dependencies.

A manifest records, for every regular file under a directory, its
path relative to that directory (POSIX-style), its size in bytes, and
the SHA-256 digest of its contents. Later, ``verify`` re-scans the
directory and reports files that were modified, deleted, or added.

CLI
---
    python3 hashmanifest.py generate <dir> [-o manifest.json] [--json]
    python3 hashmanifest.py verify   <dir> <manifest.json> [--json]

Exit codes: 0 = success / verification passed,
            1 = verification failed (differences found),
            2 = usage or I/O error.

API
---
    from hashmanifest import generate_manifest, verify_manifest
    manifest = generate_manifest("path/to/dir")
    result = verify_manifest("path/to/dir", manifest)
    assert result.ok
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

__version__ = "1.0.0"
__all__ = [
    "MANIFEST_VERSION",
    "ALGORITHM",
    "ManifestError",
    "VerifyResult",
    "hash_file",
    "scan_directory",
    "generate_manifest",
    "verify_manifest",
    "load_manifest",
    "write_manifest",
    "main",
]

MANIFEST_VERSION = 1
ALGORITHM = "sha256"
_CHUNK_SIZE = 1024 * 1024  # 1 MiB

PathLike = Union[str, os.PathLike]


class ManifestError(ValueError):
    """Raised when a manifest is malformed or a path is unsafe."""


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of comparing a directory against a manifest."""

    modified: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    added: tuple[str, ...] = ()
    checked: int = 0

    @property
    def ok(self) -> bool:
        return not (self.modified or self.missing or self.added)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "modified": list(self.modified),
            "missing": list(self.missing),
            "added": list(self.added),
        }


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------

def hash_file(path: PathLike, chunk_size: int = _CHUNK_SIZE) -> str:
    """Return the SHA-256 hex digest of a file, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def scan_directory(
    root: PathLike,
    exclude: Iterable[PathLike] = (),
) -> list[dict[str, Any]]:
    """Scan *root* recursively and return sorted file entries.

    Each entry is ``{"path": <relative POSIX path>, "size": int,
    "sha256": <hex digest>}``. Only regular files are included;
    directory symlinks are not followed and non-regular files
    (sockets, FIFOs, devices, dangling symlinks) are skipped.
    Paths listed in *exclude* (e.g. the manifest file itself, when it
    lives inside *root*) are omitted.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise ManifestError(f"not a directory: {root_path}")

    excluded = {Path(p).resolve() for p in exclude}
    entries: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        # Deterministic traversal; never descend into symlinked dirs.
        dirnames[:] = sorted(
            d for d in dirnames if not (Path(dirpath) / d).is_symlink()
        )
        for name in sorted(filenames):
            file_path = Path(dirpath) / name
            if file_path.is_symlink() or not file_path.is_file():
                # Skip symlinks and non-regular files: hashing through a
                # link could silently pull in files outside the tree.
                continue
            if file_path.resolve() in excluded:
                continue
            rel = file_path.relative_to(root_path).as_posix()
            entries.append(
                {
                    "path": rel,
                    "size": file_path.stat().st_size,
                    "sha256": hash_file(file_path),
                }
            )

    entries.sort(key=lambda e: e["path"])
    return entries


def generate_manifest(
    root: PathLike,
    exclude: Iterable[PathLike] = (),
) -> dict[str, Any]:
    """Build a manifest dict for the directory at *root*."""
    files = scan_directory(root, exclude=exclude)
    return {
        "version": MANIFEST_VERSION,
        "algorithm": ALGORITHM,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "file_count": len(files),
        "total_size": sum(e["size"] for e in files),
        "files": files,
    }


def _validate_manifest(manifest: Any) -> dict[str, dict[str, Any]]:
    """Validate manifest structure; return {path: entry} mapping."""
    if not isinstance(manifest, Mapping):
        raise ManifestError("manifest must be a JSON object")
    if manifest.get("version") != MANIFEST_VERSION:
        raise ManifestError(
            f"unsupported manifest version: {manifest.get('version')!r}"
        )
    if manifest.get("algorithm") != ALGORITHM:
        raise ManifestError(
            f"unsupported algorithm: {manifest.get('algorithm')!r}"
        )
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ManifestError("manifest 'files' must be a list")

    expected: dict[str, dict[str, Any]] = {}
    for entry in files:
        if not isinstance(entry, Mapping):
            raise ManifestError("each file entry must be an object")
        path, size, digest = entry.get("path"), entry.get("size"), entry.get("sha256")
        if not isinstance(path, str) or not path:
            raise ManifestError(f"invalid entry path: {path!r}")
        pure = PurePosixPath(path)
        if pure.is_absolute() or ".." in pure.parts or path != pure.as_posix():
            raise ManifestError(f"unsafe entry path: {path!r}")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ManifestError(f"invalid size for {path!r}: {size!r}")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ManifestError(f"invalid sha256 for {path!r}: {digest!r}")
        if path in expected:
            raise ManifestError(f"duplicate entry path: {path!r}")
        expected[path] = {"path": path, "size": size, "sha256": digest}
    return expected


def verify_manifest(
    root: PathLike,
    manifest: Mapping[str, Any],
    exclude: Iterable[PathLike] = (),
) -> VerifyResult:
    """Compare the directory at *root* against *manifest*.

    Returns a :class:`VerifyResult` listing modified, missing, and
    added files (each sorted). ``result.ok`` is True only when the
    directory matches the manifest exactly.
    """
    expected = _validate_manifest(manifest)
    actual = {e["path"]: e for e in scan_directory(root, exclude=exclude)}

    missing = tuple(sorted(expected.keys() - actual.keys()))
    added = tuple(sorted(actual.keys() - expected.keys()))
    modified = tuple(
        sorted(
            path
            for path in expected.keys() & actual.keys()
            if expected[path]["size"] != actual[path]["size"]
            or expected[path]["sha256"] != actual[path]["sha256"]
        )
    )
    return VerifyResult(
        modified=modified,
        missing=missing,
        added=added,
        checked=len(expected),
    )


# ---------------------------------------------------------------------------
# Manifest I/O
# ---------------------------------------------------------------------------

def load_manifest(path: PathLike) -> dict[str, Any]:
    """Load and validate a manifest JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        try:
            manifest = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ManifestError(f"invalid JSON in {path}: {exc}") from exc
    _validate_manifest(manifest)
    return manifest


def write_manifest(manifest: Mapping[str, Any], path: PathLike) -> None:
    """Write *manifest* as pretty JSON, atomically where possible."""
    _validate_manifest(manifest)
    target = Path(path)
    tmp = target.with_name(target.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, target)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashmanifest",
        description="Generate and verify SHA-256 file manifests for a directory.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="create a manifest for a directory")
    gen.add_argument("directory", help="directory to scan")
    gen.add_argument(
        "-o", "--output",
        help="write the manifest to this file (default: print to stdout); "
             "if it lies inside the scanned directory it is excluded",
    )
    gen.add_argument(
        "--json", action="store_true",
        help="print machine-readable JSON to stdout",
    )

    ver = sub.add_parser("verify", help="check a directory against a manifest")
    ver.add_argument("directory", help="directory to check")
    ver.add_argument("manifest", help="manifest JSON file created by 'generate'")
    ver.add_argument(
        "--json", action="store_true",
        help="print the result as JSON instead of human-readable lines",
    )
    return parser


def _cmd_generate(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    exclude: list[Path] = []
    if args.output and _is_within(Path(args.output), root):
        exclude.append(Path(args.output))
    manifest = generate_manifest(root, exclude=exclude)

    if args.output:
        write_manifest(manifest, args.output)
        if args.json:
            print(json.dumps({
                "ok": True,
                "output": str(args.output),
                "file_count": manifest["file_count"],
                "total_size": manifest["total_size"],
            }, ensure_ascii=False))
        else:
            print(
                f"Wrote {args.output}: {manifest['file_count']} file(s), "
                f"{manifest['total_size']} byte(s)."
            )
    else:
        # No output file: the manifest itself goes to stdout (always JSON).
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    manifest_path = Path(args.manifest)
    manifest = load_manifest(manifest_path)
    exclude = [manifest_path] if _is_within(manifest_path, root) else []
    result = verify_manifest(root, manifest, exclude=exclude)

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    elif result.ok:
        print(f"OK: {result.checked} file(s) verified, no differences.")
    else:
        for label, paths in (
            ("MODIFIED", result.modified),
            ("MISSING", result.missing),
            ("ADDED", result.added),
        ):
            for path in paths:
                print(f"{label}: {path}")
        print(
            f"FAILED: {len(result.modified)} modified, "
            f"{len(result.missing)} missing, {len(result.added)} added "
            f"({result.checked} file(s) in manifest)."
        )
    return 0 if result.ok else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "generate":
            return _cmd_generate(args)
        return _cmd_verify(args)
    except (ManifestError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
