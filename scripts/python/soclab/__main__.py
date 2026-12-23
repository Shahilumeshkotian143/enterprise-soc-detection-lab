"""Command line entry point: python -m soclab <command> [options]."""
from __future__ import annotations

import argparse
import importlib
import logging
import sys

from . import __version__
from .common import SocLabError

# command -> (module, one-line help). Modules are imported only when used.
COMMANDS: dict[str, tuple[str, str]] = {
    "parse": ("logparse", "parse log files into structured records"),
    "hash": ("hashing", "hash files and compare them with a list of known hashes"),
    "iocs": ("ioc", "extract indicators (IPs, domains, URLs, hashes) from text"),
    "normalise": ("normalise", "convert alerts and logs to one common event schema"),
    "enrich": ("enrich", "add asset, ATT&CK and indicator context to alerts"),
    "attack": ("attack", "look up and check ATT&CK technique IDs"),
    "inventory": ("inventory", "build an asset inventory"),
    "coverage": ("coverage", "ATT&CK coverage matrix and Navigator layer"),
    "catalog": ("catalog", "generate the detection catalog and pages"),
    "validation": ("validation", "build per-detection validation records"),
    "report": ("report", "summarise alerts as a security report"),
    "correlate": ("correlate", "join endpoint and network alerts (DET-056)"),
    "forward": ("forward", "follow logs that come and go and append them to one file"),
    "sigma": ("sigma_backend", "convert Sigma rules to indexer queries"),
    "sysmon-validate": ("sysmon_validate", "check a Sysmon configuration file"),
    "hunts": ("hunts", "build the threat hunt reports from the hunt definitions and results"),
    "scenarios": ("scenarios", "build the attack scenario cards from the definitions and live results"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soclab", description="SOC detection lab toolkit")
    parser.add_argument("--version", action="version", version=f"soclab {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="log progress to stderr")
    subparsers = parser.add_subparsers(dest="command", metavar="command")
    for name, (_, summary) in COMMANDS.items():
        subparsers.add_parser(name, help=summary, add_help=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args, rest = parser.parse_known_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    module_name, summary = COMMANDS[args.command]
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    module = importlib.import_module(f".{module_name}", __package__)
    command_parser = argparse.ArgumentParser(prog=f"soclab {args.command}", description=summary)
    module.add_arguments(command_parser)
    command_args = command_parser.parse_args(rest)
    try:
        return module.run(command_args)
    except SocLabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
