"""Hash files and compare them with a list of known-bad hashes.

Usage:
    soclab hash /srv/samples --recursive
    soclab hash suspicious.bin --known detections/wazuh/lists/soclab-bad-hashes

The known-hash file has one hash per line, optionally "hash:description" (the format of
a Wazuh CDB list). Exit code 3 means at least one file matched.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import re
from pathlib import Path
from typing import Any, Iterable, Iterator

from .common import LOG, SocLabError, input_file, read_text, to_json, write_text

ALGORITHMS = {"md5": 32, "sha1": 40, "sha256": 64}
CHUNK = 1024 * 1024
MATCH_EXIT = 3


def hash_file(path: Path, algorithms: Iterable[str] = ("sha256",)) -> dict[str, str]:
    """Hash a file once, computing every requested digest."""
    digests = {name: hashlib.new(name) for name in algorithms}
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def load_known(path: Path) -> dict[str, str]:
    known: dict[str, str] = {}
    for number, line in enumerate(read_text(path).splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value, _, description = line.partition(":")
        value = value.strip().lower()
        if not re.fullmatch(r"[0-9a-f]+", value) or len(value) not in ALGORITHMS.values():
            raise SocLabError(f"{path}:{number}: not an MD5, SHA-1 or SHA-256 value")
        known[value] = description.strip().strip('"')
    return known


def walk(paths: Iterable[Path], recursive: bool) -> Iterator[Path]:
    """Yield regular files. Symbolic links are not followed, so a link cannot lead away."""
    for path in paths:
        if path.is_symlink():
            LOG.warning("skipping symbolic link %s", path)
        elif path.is_file():
            yield path
        elif path.is_dir():
            if not recursive:
                raise SocLabError(f"{path} is a folder; use --recursive")
            yield from walk(sorted(path.iterdir()), recursive)
        else:
            raise SocLabError(f"no such file or folder: {path}")


def scan(
    paths: Iterable[Path], known: dict[str, str], algorithms: list[str], recursive: bool
) -> list[dict[str, Any]]:
    results = []
    # Compute whatever the known list needs as well as what was asked for.
    needed = set(algorithms) | {name for name, length in ALGORITHMS.items() if any(len(k) == length for k in known)}
    for path in walk(paths, recursive):
        try:
            digests = hash_file(path, needed)
            size = path.stat().st_size
        except OSError as exc:
            LOG.warning("cannot read %s: %s", path, exc)
            results.append({"path": str(path), "error": str(exc)})
            continue
        match = next((known[d] or "listed" for d in digests.values() if d in known), None)
        results.append({"path": str(path), "size": size, **{a: digests[a] for a in algorithms}, "known": match})
    return results


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="+", type=Path, help="files or folders")
    parser.add_argument("-r", "--recursive", action="store_true")
    parser.add_argument("-a", "--algorithm", action="append", choices=sorted(ALGORITHMS), help="default: sha256")
    parser.add_argument("--known", type=input_file, help="file of known-bad hashes")
    parser.add_argument("--format", choices=("text", "json", "csv"), default="text")
    parser.add_argument("-o", "--output", type=Path)


def run(args: argparse.Namespace) -> int:
    algorithms = args.algorithm or ["sha256"]
    known = load_known(args.known) if args.known else {}
    results = scan(args.paths, known, algorithms, args.recursive)
    if args.format == "json":
        write_text(to_json(results), args.output)
    elif args.format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, ["path", "size", *algorithms, "known", "error"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(results)
        write_text(buffer.getvalue(), args.output)
    else:
        lines = []
        for item in results:
            if "error" in item:
                lines.append(f"ERROR {item['path']}: {item['error']}")
                continue
            flag = f"  KNOWN-BAD ({item['known']})" if item["known"] else ""
            lines.append("  ".join(item[a] for a in algorithms) + f"  {item['path']}{flag}")
        write_text("\n".join(lines), args.output)
    return MATCH_EXIT if any(item.get("known") for item in results) else 0
