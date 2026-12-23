"""Follow log files that come and go, and append their lines to one file that stays.

Why this exists: the Wazuh manager reads a configured file from its end when the file
appears after the manager started, or reappears after being moved away. Zeek creates each
log at its first event and moves it away at every hourly rotation, so those first lines
would never reach the SIEM. This forwarder reads every log from its first line.

Usage:
    soclab forward --output /var/log/soclab/zeek.json --state /var/lib/soclab/forwarder.json \\
            /opt/zeek/logs/current/conn.log /opt/zeek/logs/current/dns.log
        run until stopped (on the sensor, a systemd service does this)
    soclab forward --once --output copy.json conn.log
        copy what is there, then exit

It reads and writes local files only. After a crash a few lines can be sent twice; they
are never skipped.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import time
from pathlib import Path
from typing import BinaryIO

from .common import SocLabError, load_json

LOG = logging.getLogger("soclab.forward")


class Follower:
    """One source file: complete new lines, across rotation, truncation and restarts."""

    def __init__(self, path: Path, position: dict[str, int] | None = None) -> None:
        self.path = path
        self.saved = dict(position or {})  # where the previous run stopped
        self.handle: BinaryIO | None = None
        self.inode = 0

    def _new_lines(self) -> bytes:
        """Everything up to the last newline; a half-written line is read next time."""
        assert self.handle is not None
        start = self.handle.tell()
        data = self.handle.read()
        end = data.rfind(b"\n") + 1
        self.handle.seek(start + end)
        return data[:end]

    def poll(self) -> bytes:
        # The open handle first: after a rotation it still holds the end of the old file.
        output = self._new_lines() if self.handle else b""
        try:
            status = os.stat(self.path)
        except FileNotFoundError:
            status = None
        if self.handle and (status is None or status.st_ino != self.inode or status.st_size < self.handle.tell()):
            self.close()  # moved away (and now read to its end) or truncated
        if self.handle is None and status is not None:
            self.handle = self.path.open("rb")
            self.inode = os.fstat(self.handle.fileno()).st_ino
            if self.saved.get("inode") == self.inode and 0 <= self.saved.get("offset", 0) <= status.st_size:
                self.handle.seek(self.saved.get("offset", 0))
            self.saved = {}  # a saved position applies once
            output += self._new_lines()
        return output

    def position(self) -> dict[str, int]:
        if self.handle is None:
            return self.saved
        return {"inode": self.inode, "offset": self.handle.tell()}

    def close(self) -> None:
        if self.handle:
            self.handle.close()
            self.handle = None


class Forwarder:
    def __init__(self, sources: list[Path], output: Path, state: Path | None = None) -> None:
        saved = load_json(state) if state and state.is_file() else {}
        self.followers = [Follower(path, saved.get(str(path))) for path in sources]
        self.output = output
        self.state = state
        self.pending = b""  # read but not yet written, kept if writing fails

    def once(self) -> int:
        """Copy what is new. Returns the number of lines written."""
        for follower in self.followers:
            try:
                self.pending += follower.poll()
            except OSError as exc:
                LOG.warning("cannot read %s: %s", follower.path, exc)
        if not self.pending:
            return 0
        self.output.parent.mkdir(parents=True, exist_ok=True)
        with self.output.open("ab") as handle:  # append: rotate this file with copytruncate
            handle.write(self.pending)
        lines = self.pending.count(b"\n")
        self.pending = b""
        self._save()  # after the write, so a failure repeats lines instead of losing them
        return lines

    def _save(self) -> None:
        if not self.state:
            return
        positions = {str(f.path): f.position() for f in self.followers if f.position()}
        self.state.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state.with_suffix(".tmp")
        temporary.write_text(json.dumps(positions), encoding="utf-8")
        os.replace(temporary, self.state)

    def close(self) -> None:
        for follower in self.followers:
            follower.close()


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("sources", nargs="+", type=Path, help="log files to follow (they need not exist yet)")
    parser.add_argument("--output", type=Path, required=True, help="append the lines here")
    parser.add_argument("--state", type=Path, help="remember positions between runs")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    parser.add_argument("--once", action="store_true", help="copy what is new, then exit")


def run(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        raise SocLabError("--interval must be a positive number of seconds")
    if args.output.resolve() in {source.resolve() for source in args.sources}:
        raise SocLabError("the output must not be one of the sources")
    forwarder = Forwarder(args.sources, args.output, args.state)
    try:
        while True:
            try:
                written = forwarder.once()
                if written:
                    LOG.info("forwarded %d line(s)", written)
            except OSError as exc:
                if args.once:
                    raise SocLabError(f"cannot write {args.output}: {exc}") from exc
                LOG.error("cannot write %s, will retry: %s", args.output, exc)
            if args.once:
                return 0
            time.sleep(args.interval)
    finally:
        forwarder.close()
