"""Shared helpers: expected errors, safe input handling and output."""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any, Iterator

LOG = logging.getLogger("soclab")

# Refuse absurdly large inputs instead of exhausting memory.
MAX_FILE_BYTES = 512 * 1024 * 1024


class SocLabError(Exception):
    """An expected failure; the message is meant for the person running the tool."""


def repo_root() -> Path:
    """Find the repository root: the folder holding both detections/ and scripts/."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "detections").is_dir() and (parent / "scripts").is_dir():
            return parent
    raise SocLabError("cannot find the repository root; pass the paths explicitly")


def input_file(value: str) -> Path:
    """argparse type: an existing file, or "-" for standard input."""
    path = Path(value)
    if value != "-" and not path.is_file():
        raise argparse.ArgumentTypeError(f"no such file: {value}")
    return path


def read_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a text file (UTF-8 or UTF-16 with BOM) with a size limit."""
    if str(path) == "-":
        return sys.stdin.read()
    try:
        if path.stat().st_size > max_bytes:
            raise SocLabError(f"{path} is larger than {max_bytes} bytes")
        raw = path.read_bytes()
    except OSError as exc:
        raise SocLabError(f"cannot read {path}: {exc}") from exc
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def iter_json_lines(path: Path) -> Iterator[dict[str, Any]]:
    """Yield one object per line; skip (and count) lines that are not JSON objects."""
    skipped = 0
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if isinstance(value, dict):
            yield value
        else:
            skipped += 1
    if skipped:
        LOG.warning("%s: skipped %d line(s) that are not JSON objects", path, skipped)


def load_json(path: Path) -> Any:
    try:
        return json.loads(read_text(path))
    except json.JSONDecodeError as exc:
        raise SocLabError(f"{path} is not valid JSON: {exc}") from exc


def load_yaml(path: Path) -> Any:
    try:
        import yaml  # imported here so tools that do not need it work without it
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise SocLabError("PyYAML is required: pip install -r requirements.txt") from exc
    try:
        return yaml.safe_load(read_text(path))
    except yaml.YAMLError as exc:
        raise SocLabError(f"{path} is not valid YAML: {exc}") from exc


def write_text(text: str, destination: Path | None) -> None:
    """Write to a file (LF line endings) or, without a destination, to stdout."""
    if not text.endswith("\n"):
        text += "\n"
    if destination is None or str(destination) == "-":
        sys.stdout.write(text)
        return
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise SocLabError(f"cannot write {destination}: {exc}") from exc
    LOG.info("wrote %s", destination)


def to_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


def md_escape(value: Any) -> str:
    """Make a value safe inside a Markdown table cell.

    Telemetry is attacker-controlled: a command line must not be able to inject table
    cells, HTML or links into a report. GitHub turns bare URLs into links, so they are
    defanged ("http[:]//", "www[.]") as analysts do in tickets.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    for char in ("\\", "`", "|", "[", "]", "<", ">", "*", "_"):
        text = text.replace(char, "\\" + char)
    text = text.replace("://", "\\[:\\]//")
    return re.sub(r"(?i)\b(www)\.", r"\1\\[.\\]", text)
