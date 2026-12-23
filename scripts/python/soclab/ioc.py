"""Extract indicators of compromise from free text (reports, emails, logs).

Finds IPv4/IPv6 addresses, domains, URLs, e-mail addresses and MD5/SHA-1/SHA-256
hashes. Defanged input ("hxxp://evil[.]test") is understood. Extraction is not a
verdict: every indicator still needs an analyst's judgement.

Usage:
    soclab iocs incident-notes.txt
    soclab iocs mail.eml --types ip domain --public-only --defang --format csv
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import re
from pathlib import Path
from typing import Iterable

from .common import input_file, read_text, to_json, write_text

TYPES = ("ip", "domain", "url", "email", "md5", "sha1", "sha256")

IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.]*\d)")
# The last lookahead stops "::ffff:203.0.113.5" from also yielding "::ffff:203".
IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]|\.\d)")
URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]}]+", re.I)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
DOMAIN = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w.-]*\w)")
HASHES = {"md5": 32, "sha1": 40, "sha256": 64}

# "report.docx" and "cmd.exe" look like domains. These endings are treated as file names
# unless the value appears inside a URL. "md", "py", "sh", "so" and "zip" are also real
# domain endings; in security notes they are far more often files. "pl" (Poland) is not
# listed, because losing a real domain is worse than reporting a Perl script name.
FILE_EXTENSIONS = frozenset(
    "7z asp aspx bak bat bin cfg cgi cmd conf cpl csv dat db dll doc docx exe gif gz hta htm html ico img "
    "inf ini iso jar jpeg jpg js jse json jsp lnk log md msi pdf php pif png ppt pptx ps1 psm1 py rar reg "
    "rtf scr sct sh so sys tar tmp txt vbe vbs wsf xls xlsx xml yaml yml zip".split()
)


def refang(text: str) -> str:
    """Undo common defanging so that patterns match."""
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text, flags=re.I)
    text = re.sub(r"\[:\]|\[://\]", lambda m: "://" if "//" in m.group(0) else ":", text)
    text = re.sub(r"\[@\]|\[at\]", "@", text, flags=re.I)
    return re.sub(r"\bhxxp(s?)", r"http\1", text, flags=re.I)


def defang(value: str) -> str:
    """Make an indicator safe to paste into a ticket or chat."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace(".", "[.]").replace("@", "[@]")


def classify_ip(value: str) -> str:
    address = ipaddress.ip_address(value)
    documentation = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    if any(address in ipaddress.ip_network(net) for net in documentation):
        return "documentation"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_multicast:
        return "multicast"
    if address.is_private:
        return "private"
    if address.is_global:
        return "public"
    return "reserved"


def extract(text: str, types: Iterable[str] = TYPES) -> list[dict[str, str]]:
    """Return unique indicators in order of first appearance."""
    wanted = set(types)
    text = refang(text)
    found: dict[tuple[str, str], dict[str, str]] = {}

    def add(kind: str, value: str, **extra: str) -> None:
        if kind in wanted:
            found.setdefault((kind, value), {"type": kind, "value": value, **extra})

    url_hosts: set[str] = set()
    for match in URL.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        add("url", url)
        host = re.sub(r"^\w+://", "", url).split("/")[0].split("?")[0].rsplit("@", 1)[-1]
        url_hosts.add(host.split(":")[0].lower())
    for match in EMAIL.finditer(text):
        add("email", match.group(0).lower())
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(text):
            try:
                address = str(ipaddress.ip_address(match.group(0)))
            except ValueError:
                continue
            add("ip", address, scope=classify_ip(address))
    for match in DOMAIN.finditer(text):
        value = match.group(0).lower()
        if value.rsplit(".", 1)[1] in FILE_EXTENSIONS and value not in url_hosts:
            continue
        add("domain", value)
    for kind, length in HASHES.items():
        for match in re.finditer(rf"(?<![0-9A-Za-z])[0-9A-Fa-f]{{{length}}}(?![0-9A-Za-z])", text):
            add(kind, match.group(0).lower())
    return list(found.values())


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("files", nargs="+", type=input_file, help="text files ('-' for stdin)")
    parser.add_argument("--types", nargs="+", choices=TYPES, default=list(TYPES))
    parser.add_argument("--public-only", action="store_true", help="drop non-public IP addresses")
    parser.add_argument("--allow", type=input_file, help="file of values to ignore, one per line")
    parser.add_argument("--defang", action="store_true")
    parser.add_argument("--format", choices=("json", "csv", "text"), default="text")
    parser.add_argument("-o", "--output", type=Path)


def run(args: argparse.Namespace) -> int:
    text = "\n".join(read_text(path) for path in args.files)
    indicators = extract(text, args.types)
    if args.allow:
        allowed = {line.strip().lower() for line in read_text(args.allow).splitlines() if line.strip()}
        indicators = [i for i in indicators if i["value"].lower() not in allowed]
    if args.public_only:
        indicators = [i for i in indicators if i["type"] != "ip" or i["scope"] == "public"]
    if args.defang:
        for item in indicators:
            if item["type"] in ("ip", "domain", "url", "email"):
                item["value"] = defang(item["value"])
    if args.format == "json":
        write_text(to_json(indicators), args.output)
    elif args.format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, ["type", "value", "scope"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(indicators)
        write_text(buffer.getvalue(), args.output)
    else:
        write_text("\n".join(f"{i['type']:<7} {i['value']}" for i in indicators), args.output)
    return 0
