#!/usr/bin/env python3
"""labctl - build and manage the SOC lab's virtual machines in VirtualBox.

Purpose
    Create the SIEM and Linux endpoint VMs from the official Ubuntu cloud image, and the
    Windows endpoint from a Windows installation ISO that you downloaded yourself, so that
    every user starts from an identical, unattended installation.

Commands
    image     Download the Ubuntu cloud image and verify its SHA-256 checksum.
    create    Linux: import the image, size it, attach the lab networks and boot it.
              Windows: create the VM and run VirtualBox's unattended install from your ISO.
    start     Boot existing lab VMs headless.
    stop      Shut lab VMs down cleanly (ACPI), optionally forcing power-off.
    status    Show the state of every VM defined in lab-profiles.yaml.
    ssh       Run a command on a VM (or print the ssh command line).
    push      Copy files to a VM.
    destroy   Delete a lab VM and its disks (asks for confirmation).

Examples
    python labctl.py image --dest ./.labstate
    python labctl.py create soc-siem01 --image ./.labstate/noble-server-cloudimg-amd64.ova
    python labctl.py create corp-ws01 --iso "<path to the Windows 11 Enterprise Evaluation ISO>" --accept-eula --wait
    python labctl.py status
    python labctl.py ssh corp-lnx01 -- uptime
    python labctl.py destroy corp-lnx01

Windows licence
    Microsoft's evaluation ISO carries licence terms that you accept when you download it.
    The unattended install accepts them again inside the new VM, so "create" refuses to
    run without --accept-eula: passing it means you have read and accepted those terms.
    labctl never downloads Windows media and never stores it in the repository.

Requirements
    VirtualBox 7.x, an OpenSSH client, Python 3.10+, PyYAML and pycdlib
    (see requirements.txt). No administrator rights are needed on the host.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import logging
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import yaml

LOG = logging.getLogger("labctl")

HERE = Path(__file__).resolve().parent
DEFAULT_PROFILES = HERE / "lab-profiles.yaml"
DEFAULT_STATE_DIR = HERE.parents[1] / ".labstate"  # ignored by git

IMAGE_BASE_URL = "https://cloud-images.ubuntu.com/noble/current"
IMAGE_NAME = "noble-server-cloudimg-amd64.ova"

NAME_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
# Files that "VBoxManage unattended install" writes into the VM folder.
UNATTENDED_FILE = re.compile(r"^Unattended-[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}-")
MAC_PATTERN = re.compile(r"^[0-9A-Fa-f]{12}$")
SSH_KEY_PATTERN = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?$")
# The same key without its comment: the only form that is ever placed on a Windows command line.
SSH_KEY_BODY_PATTERN = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+$")

# Microsoft's published minimums for Windows 11. VirtualBox's answer file would let a smaller
# VM install, but it would run badly and the failure would look like a lab problem.
WINDOWS_MIN_MEMORY_MB = 4096
WINDOWS_MIN_DISK_GB = 64
WINDOWS_DOMAIN = "corp.soclab.internal"
WINDOWS_BOOTSTRAP_LOG = r"C:\soclab-bootstrap.log"


class LabError(RuntimeError):
    """A problem the user can act on. The message is shown without a traceback."""


@dataclass(frozen=True)
class VmSpec:
    name: str
    description: str
    role: str
    cpus: int
    memory_mb: int
    disk_gb: int
    lan_ip: str
    mac_nat: str
    mac_lan: str
    ssh_port: int
    promiscuous: bool
    cloud_init: str
    os: str = "linux"  # "linux" (cloud image) or "windows" (your own ISO)


@dataclass(frozen=True)
class Lab:
    internal_name: str
    prefix_length: int
    admin_user: str
    vms: dict[str, VmSpec]
    base_dir: Path


def load_lab(path: Path) -> Lab:
    """Read and validate lab-profiles.yaml."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabError(f"cannot read lab definition {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("vms"), dict):
        raise LabError(f"{path} must contain a 'vms' mapping")

    vms: dict[str, VmSpec] = {}
    for name, raw in data["vms"].items():
        if not NAME_PATTERN.match(str(name)):
            raise LabError(f"invalid VM name {name!r}: use lower case letters, digits and '-'")
        try:
            os_name = str(raw.get("os", "linux")).lower()
            if os_name not in ("linux", "windows"):
                raise LabError(f"VM {name}: os must be 'linux' or 'windows', not {os_name!r}")
            spec = VmSpec(
                name=name,
                description=str(raw.get("description", "")),
                role=str(raw["role"]),
                cpus=int(raw["cpus"]),
                memory_mb=int(raw["memory_mb"]),
                disk_gb=int(raw["disk_gb"]),
                lan_ip=str(raw["lan_ip"]),
                mac_nat=str(raw["mac_nat"]),
                mac_lan=str(raw["mac_lan"]),
                ssh_port=int(raw["ssh_port"]),
                promiscuous=bool(raw.get("promiscuous", False)),
                # Only Linux VMs are configured by cloud-init; a Windows VM has no template.
                cloud_init=str(raw["cloud_init"]) if os_name == "linux" else "",
                os=os_name,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise LabError(f"VM {name}: missing or invalid field: {exc}") from exc
        if spec.cpus < 1 or spec.memory_mb < 512 or spec.disk_gb < 10:
            raise LabError(f"VM {name}: needs cpus>=1, memory_mb>=512 and disk_gb>=10")
        if spec.os == "windows" and (
            spec.memory_mb < WINDOWS_MIN_MEMORY_MB or spec.disk_gb < WINDOWS_MIN_DISK_GB
        ):
            raise LabError(
                f"VM {name}: Windows 11 needs at least {WINDOWS_MIN_MEMORY_MB} MB of memory "
                f"and {WINDOWS_MIN_DISK_GB} GB of disk"
            )
        if not (MAC_PATTERN.match(spec.mac_nat) and MAC_PATTERN.match(spec.mac_lan)):
            raise LabError(f"VM {name}: MAC addresses must be 12 hexadecimal digits")
        if not 1024 <= spec.ssh_port <= 65535:
            raise LabError(f"VM {name}: ssh_port must be between 1024 and 65535")
        vms[name] = spec

    ports = [v.ssh_port for v in vms.values()]
    if len(ports) != len(set(ports)):
        raise LabError("two VMs share the same ssh_port")
    ips = [v.lan_ip for v in vms.values()]
    if len(ips) != len(set(ips)):
        raise LabError("two VMs share the same lan_ip")

    network = data.get("network") or {}
    return Lab(
        internal_name=str(network.get("internal_name", "soclab-lan")),
        prefix_length=int(network.get("prefix_length", 24)),
        admin_user=str(data.get("admin_user", "socadmin")),
        vms=vms,
        base_dir=path.resolve().parent,
    )


def get_vm(lab: Lab, name: str) -> VmSpec:
    if name not in lab.vms:
        raise LabError(f"unknown VM {name!r}; defined VMs: {', '.join(sorted(lab.vms))}")
    return lab.vms[name]


def find_vboxmanage() -> str:
    """Locate VBoxManage on PATH, via VBOX_MSI_INSTALL_PATH or in default folders."""
    found = shutil.which("VBoxManage")
    if found:
        return found
    candidates = []
    if os.environ.get("VBOX_MSI_INSTALL_PATH"):
        candidates.append(Path(os.environ["VBOX_MSI_INSTALL_PATH"]) / "VBoxManage.exe")
    candidates += [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Oracle/VirtualBox/VBoxManage.exe",
        Path("/usr/local/bin/VBoxManage"),
        Path("/Applications/VirtualBox.app/Contents/MacOS/VBoxManage"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise LabError("VBoxManage was not found. Install VirtualBox or add it to PATH.")


def run(cmd: Sequence[str], *, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    """Run a command without a shell and turn failures into LabError."""
    LOG.debug("run: %s", " ".join(cmd))
    try:
        result = subprocess.run(list(cmd), check=False, text=True, capture_output=capture)
    except FileNotFoundError as exc:
        raise LabError(f"program not found: {cmd[0]}") from exc
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise LabError(f"command failed ({result.returncode}): {' '.join(cmd)}\n{detail}")
    return result


class VirtualBox:
    """Thin wrapper around VBoxManage so it can be replaced in unit tests."""

    def __init__(self, executable: str | None = None) -> None:
        self.executable = executable or find_vboxmanage()

    def __call__(self, *args: str, check: bool = True) -> str:
        return run([self.executable, *args], check=check).stdout or ""

    def list_vms(self, running: bool = False) -> set[str]:
        out = self("list", "runningvms" if running else "vms")
        return set(re.findall(r'^"(.+?)" \{', out, flags=re.MULTILINE))

    def vm_info(self, name: str) -> dict[str, str]:
        info: dict[str, str] = {}
        for line in self("showvminfo", name, "--machinereadable").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                info[key.strip().strip('"')] = value.strip().strip('"')
        return info


# --------------------------------------------------------------------------- helpers

def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256sums(text: str, filename: str) -> str:
    """Return the checksum recorded for filename in a SHA256SUMS file."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename:
            return parts[0].lower()
    raise LabError(f"{filename} is not listed in SHA256SUMS")


def render_user_data(template: str, *, hostname: str, admin_user: str, ssh_public_key: str) -> str:
    if not SSH_KEY_PATTERN.match(ssh_public_key):
        raise LabError("the SSH public key is not a single OpenSSH public key line")
    try:
        return string.Template(template).substitute(
            hostname=hostname, admin_user=admin_user, ssh_public_key=ssh_public_key
        )
    except (KeyError, ValueError) as exc:
        raise LabError(f"invalid placeholder in cloud-init template: {exc}") from exc


def format_mac(mac: str) -> str:
    mac = mac.lower()
    return ":".join(mac[i : i + 2] for i in range(0, 12, 2))


def render_network_config(spec: VmSpec, prefix_length: int) -> str:
    """cloud-init network configuration with stable interface names.

    mgmt0 is the VirtualBox NAT adapter (internet access and SSH port forward).
    lan0 is the isolated lab network, which the sensor listens on.
    """
    config = {
        "version": 2,
        "ethernets": {
            "mgmt0": {
                "match": {"macaddress": format_mac(spec.mac_nat)},
                "set-name": "mgmt0",
                "dhcp4": True,
            },
            "lan0": {
                "match": {"macaddress": format_mac(spec.mac_lan)},
                "set-name": "lan0",
                "dhcp4": False,
                "addresses": [f"{spec.lan_ip}/{prefix_length}"],
            },
        },
    }
    return yaml.safe_dump(config, sort_keys=False)


def build_seed_iso(destination: Path, files: dict[str, str]) -> None:
    """Write a cloud-init NoCloud seed image (volume label 'cidata')."""
    try:
        import pycdlib
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise LabError("pycdlib is required: pip install -r requirements.txt") from exc

    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for index, (name, content) in enumerate(files.items()):
        data = content.encode("utf-8")
        iso.add_fp(
            io.BytesIO(data),
            len(data),
            f"/FILE{index}.;1",
            rr_name=name,
            joliet_path=f"/{name}",
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    iso.write(str(destination))
    iso.close()


def ensure_ssh_key(state_dir: Path, public_key: Path | None) -> tuple[Path | None, str]:
    """Return (private key path or None, public key text).

    A dedicated lab key pair is generated when no public key is supplied, so your
    personal SSH keys are never copied into laboratory machines.
    """
    if public_key:
        try:
            text = public_key.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise LabError(f"cannot read {public_key}: {exc}") from exc
        private = public_key.with_suffix("")
        return (private if private.is_file() else None), text

    private = state_dir / "id_ed25519"
    if not private.is_file():
        state_dir.mkdir(parents=True, exist_ok=True)
        keygen = shutil.which("ssh-keygen")
        if not keygen:
            raise LabError("ssh-keygen not found; install an OpenSSH client")
        run([keygen, "-q", "-t", "ed25519", "-N", "", "-C", "soclab", "-f", str(private)])
        LOG.info("generated lab SSH key %s", private)
    return private, private.with_suffix(".pub").read_text(encoding="utf-8").strip()


def ssh_options(state_dir: Path, key: Path | None) -> list[str]:
    """Options shared by ssh and scp. Host keys go in a lab-only known_hosts file."""
    options = [
        "-o", f"UserKnownHostsFile={(state_dir / 'known_hosts').as_posix()}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=10",
    ]
    if key:
        options += ["-i", key.as_posix(), "-o", "IdentitiesOnly=yes"]
    return options


def lab_key(state_dir: Path, explicit: Path | None) -> Path | None:
    if explicit:
        return explicit
    default = state_dir / "id_ed25519"
    return default if default.is_file() else None


# --------------------------------------------------------------------------- Windows helpers
# These functions need no VirtualBox, so the unit tests can check them directly.

def generate_password(length: int = 24) -> str:
    """A random lab password that meets Windows complexity rules and needs no quoting.

    It contains upper case, lower case, digits and "-" or "_" only, so it can sit in an XML
    answer file, a file read by VBoxManage and a shell command without being escaped.
    """
    if length < 12:
        raise LabError("a lab password needs at least 12 characters")
    groups = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "-_"]
    chars = [secrets.choice(group) for group in groups for _ in range(2)]
    alphabet = "".join(groups)
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def render_windows_bootstrap(public_key: str) -> str:
    """The single command that Windows runs at first logon so the VM can be reached over SSH.

    VirtualBox's post-install template uses this text twice: once inside an
    `echo "..."` line and once as the command itself, both in a .cmd file. Any double quote,
    pipe, redirection, "%" or "^" would be read by cmd.exe (the first version had quotes and
    pipes and never ran). So the PowerShell script travels as -EncodedCommand: base64 of
    UTF-16LE text, which contains only letters, digits, "+", "/" and "=".

    The script sets the time zone to UTC (VirtualBox's --time-zone=UTC was not applied),
    adds the OpenSSH Server feature (Windows downloads it from Windows Update, so the NAT
    adapter must reach the internet), starts sshd and authorises the lab key. Windows ignores
    ~/.ssh/authorized_keys for administrators, so the key goes in
    ProgramData\\ssh\\administrators_authorized_keys, which sshd only trusts when only SYSTEM and
    Administrators can write to it; the SIDs (S-1-5-18, S-1-5-32-544) keep this independent
    of the Windows language. The OpenSSH feature creates the firewall rule
    OpenSSH-Server-In-TCP for the Private profile only, while Windows puts both lab adapters
    in the Public profile (found on corp-ws01: sshd listened, no connection ever arrived), so
    the rule is set to every profile. Windows also set the power button to Sleep, which a VM
    without sleep states ignores, so 'labctl stop' (the ACPI power button) did nothing; the
    button is set to Shut down (power setting index 3). Everything is logged to
    C:\\soclab-bootstrap.log.
    """
    parts = public_key.split()
    key = " ".join(parts[:2])
    if not SSH_KEY_BODY_PATTERN.match(key):
        raise LabError("the SSH public key is not a single OpenSSH public key line")
    script = "\n".join([
        f"Start-Transcript -Path '{WINDOWS_BOOTSTRAP_LOG}' -Append",
        "$ErrorActionPreference = 'Stop'",
        "try {",
        "    Set-TimeZone -Id 'UTC'",
        "    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null",
        "    Set-Service -Name sshd -StartupType Automatic",
        "    Start-Service -Name sshd",
        "    $f = Join-Path $env:ProgramData 'ssh\\administrators_authorized_keys'",
        f"    Set-Content -Path $f -Value '{key} soclab-lab' -Encoding Ascii",
        "    icacls.exe $f /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null",
        "    if (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) {",
        "        Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Profile Any -Enabled True",
        "    } else {",
        "        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' "
        "-Enabled True -Profile Any -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null",
        "    }",
        "    powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 3",
        "    powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 3",
        "    powercfg.exe /setactive SCHEME_CURRENT",
        "    'bootstrap ok'",
        "} catch {",
        "    'bootstrap failed: ' + $_",
        "} finally {",
        "    Stop-Transcript",
        "}",
    ])
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    command = f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    if not re.fullmatch(r"[A-Za-z0-9 .+/=-]+", command) or len(command) > 7000:
        raise LabError("internal error: the Windows bootstrap command is not safe for cmd.exe")
    return command


def parse_unattended_detect(text: str) -> dict:
    """Read the output of `VBoxManage unattended detect --machine-readable`."""
    text = text.replace("\r", "")
    values = dict(re.findall(r'^(\w+)="(.*)"$', text, flags=re.MULTILINE))
    images = {
        int(match.group(1)): match.group(2)
        for match in re.finditer(r'^ImageIndex(\d+)="(.*)"$', text, flags=re.MULTILINE)
    }
    return {
        "os_type": values.get("OSTypeId", ""),
        "version": values.get("OSVersion", ""),
        "flavour": values.get("OSFlavor", ""),
        "supported": values.get("IsInstallSupported") == "on",
        "images": images,
    }


def unattended_args(
    spec: VmSpec, lab: Lab, *, iso: Path, password_file: Path, image_index: int, post_install: str
) -> list[str]:
    """Arguments for `VBoxManage unattended install`. The password is read from a file."""
    return [
        "unattended", "install", spec.name,
        f"--iso={iso}",
        f"--user={lab.admin_user}",
        f"--password-file={password_file}",
        "--full-user-name=SOC Lab Administrator",
        "--install-additions",
        # The same language and clock on every host, so results do not depend on who built the VM.
        "--locale=en_US", "--country=US", "--time-zone=UTC",
        f"--hostname={spec.name}.{WINDOWS_DOMAIN}",
        f"--image-index={image_index}",
        f"--post-install-command={post_install}",
    ]


# --------------------------------------------------------------------------- commands

def cmd_image(args: argparse.Namespace) -> int:
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / IMAGE_NAME
    with urllib.request.urlopen(f"{IMAGE_BASE_URL}/SHA256SUMS", timeout=60) as response:  # noqa: S310
        expected = parse_sha256sums(response.read().decode("utf-8"), IMAGE_NAME)
    if not target.is_file() or sha256_of(target) != expected:
        LOG.info("downloading %s/%s", IMAGE_BASE_URL, IMAGE_NAME)
        urllib.request.urlretrieve(f"{IMAGE_BASE_URL}/{IMAGE_NAME}", target)  # noqa: S310
    actual = sha256_of(target)
    if actual != expected:
        target.unlink(missing_ok=True)
        raise LabError(f"checksum mismatch: expected {expected}, got {actual}; file removed")
    LOG.info("image verified: %s (sha256 %s)", target, actual)
    return 0


def cmd_create(args: argparse.Namespace, lab: Lab, vbox: VirtualBox) -> int:
    spec = get_vm(lab, args.name)
    if spec.name in vbox.list_vms():
        raise LabError(f"VM {spec.name} already exists; use 'start' or 'destroy'")
    if spec.os == "windows":
        return _create_windows(args, lab, vbox, spec)
    return _create_linux(args, lab, vbox, spec)


def _create_linux(args: argparse.Namespace, lab: Lab, vbox: VirtualBox, spec: VmSpec) -> int:
    if not args.image:
        raise LabError(
            f"{spec.name} is a Linux VM: pass --image <the Ubuntu cloud image .ova> "
            "(download it with: labctl.py image --dest <folder>)"
        )
    image = Path(args.image).resolve()
    if not image.is_file():
        raise LabError(f"image not found: {image} (run: labctl.py image --dest <folder>)")

    state_dir = Path(args.state_dir).resolve()
    state_dir.mkdir(parents=True, exist_ok=True)
    private_key, public_key = ensure_ssh_key(
        state_dir, Path(args.ssh_key) if args.ssh_key else None
    )
    template = (lab.base_dir / spec.cloud_init).read_text(encoding="utf-8")
    seed = state_dir / f"{spec.name}-seed.iso"
    build_seed_iso(
        seed,
        {
            "user-data": render_user_data(
                template,
                hostname=spec.name,
                admin_user=lab.admin_user,
                ssh_public_key=public_key,
            ),
            "meta-data": f"instance-id: {spec.name}-{int(time.time())}\nlocal-hostname: {spec.name}\n",
            "network-config": render_network_config(spec, lab.prefix_length),
        },
    )

    import_args = [
        "import", str(image), "--vsys", "0", "--vmname", spec.name,
        "--cpus", str(spec.cpus), "--memory", str(spec.memory_mb),
    ]
    if args.basefolder:
        import_args += ["--basefolder", str(Path(args.basefolder).resolve())]
    LOG.info("importing %s as %s", image.name, spec.name)
    vbox(*import_args)
    _resize_disk(vbox, spec)

    info = vbox.vm_info(spec.name)
    vm_folder = Path(info["CfgFile"]).parent
    vbox(
        "modifyvm", spec.name,
        "--nic1", "nat", "--macaddress1", spec.mac_nat.upper(),
        "--natpf1", f"ssh,tcp,127.0.0.1,{spec.ssh_port},,22",
        "--nic2", "intnet", "--intnet2", lab.internal_name,
        "--macaddress2", spec.mac_lan.upper(),
        "--nicpromisc2", "allow-all" if spec.promiscuous else "deny",
        # Ubuntu cloud images write their console to a serial port and can stall without one.
        "--uart1", "0x3F8", "4", "--uartmode1", "file", str(vm_folder / "serial.log"),
        "--description", spec.description,
    )
    vbox(
        "storageattach", spec.name, "--storagectl", _ide_controller(vbox, spec.name),
        "--port", "1", "--device", "0", "--type", "dvddrive", "--medium", str(seed),
    )
    vbox("startvm", spec.name, "--type", "headless")
    LOG.info("%s started; first boot takes a few minutes", spec.name)
    if args.wait:
        wait_for_ssh(lab, spec, state_dir, private_key, timeout=args.timeout or 600)
    return 0


def _create_windows(args: argparse.Namespace, lab: Lab, vbox: VirtualBox, spec: VmSpec) -> int:
    """Build a Windows VM from the user's own ISO with VirtualBox's unattended install."""
    if not args.iso:
        raise LabError(f"{spec.name} is a Windows VM: pass --iso <the Windows 11 ISO you downloaded>")
    iso = Path(args.iso).resolve()
    if not iso.is_file():
        raise LabError(f"ISO not found: {iso}")
    if not args.accept_eula:
        raise LabError(
            "the unattended install accepts the Windows licence terms inside the new VM. "
            "Evaluation ISOs from Microsoft carry terms that you accept when you download them. "
            "Re-run with --accept-eula to confirm that you have read and accepted them."
        )
    detected = parse_unattended_detect(vbox("unattended", "detect", f"--iso={iso}", "--machine-readable"))
    if not detected["os_type"].startswith("Windows") or not detected["supported"]:
        raise LabError(
            f"VirtualBox cannot install {iso.name} unattended "
            f"(it detected: {detected['os_type'] or 'nothing it recognises'})"
        )
    images: dict[int, str] = detected["images"]
    index = args.image_index or (next(iter(images)) if len(images) == 1 else None)
    if index is None or (images and index not in images):
        editions = "; ".join(f"{number}: {title}" for number, title in sorted(images.items()))
        raise LabError(f"choose an edition with --image-index; the ISO holds: {editions or 'none listed'}")

    state_dir = Path(args.state_dir).resolve()
    state_dir.mkdir(parents=True, exist_ok=True)
    private_key, public_key = ensure_ssh_key(state_dir, Path(args.ssh_key) if args.ssh_key else None)
    post_install = render_windows_bootstrap(public_key)
    # The administrator password is generated once, kept in the lab state folder (ignored by
    # git) and handed to VBoxManage as a file, so it never appears on a command line.
    password_file = state_dir / f"{spec.name}-admin-password.txt"
    if not password_file.is_file():
        password_file.write_text(generate_password(), encoding="ascii")
        try:
            os.chmod(password_file, 0o600)
        except OSError:  # pragma: no cover - depends on the file system
            pass
    LOG.info("creating %s from %s (%s, %s)", spec.name, iso.name, detected["flavour"], detected["version"])

    create = ["createvm", "--name", spec.name, "--ostype", detected["os_type"], "--register"]
    if args.basefolder:
        create += ["--basefolder", str(Path(args.basefolder).resolve())]
    vbox(*create)
    try:
        vm_folder = Path(vbox.vm_info(spec.name)["CfgFile"]).parent
        vbox(
            "modifyvm", spec.name,
            "--cpus", str(spec.cpus), "--memory", str(spec.memory_mb),
            "--vram", "128", "--graphicscontroller", "vboxsvga",
            # Windows 11 expects UEFI and a TPM; both are virtual and need nothing on the host.
            "--firmware", "efi", "--tpm-type", "2.0",
            # The guest runs in UTC, so its clock chip must too. VirtualBox's default for
            # Windows is the host's local time: corp-ws01 booted 5.5 hours ahead until NTP
            # corrected it, and boot events would have reached the SIEM with that time.
            "--rtc-use-utc", "on",
            "--nic1", "nat", "--nic-type1", "82540EM", "--macaddress1", spec.mac_nat.upper(),
            "--natpf1", f"ssh,tcp,127.0.0.1,{spec.ssh_port},,22",
            "--nic2", "intnet", "--intnet2", lab.internal_name, "--nic-type2", "82540EM",
            "--macaddress2", spec.mac_lan.upper(),
            "--nicpromisc2", "allow-all" if spec.promiscuous else "deny",
            # An isolated lab machine: nothing is shared with the host.
            "--clipboard-mode", "disabled", "--drag-and-drop", "disabled", "--audio-enabled", "off",
            "--description", spec.description,
        )
        # Windows Time (NTP, scripts/powershell/Set-LabTime.ps1) owns the clock. VirtualBox gives
        # the Guest Additions the host time minus the VM's timer lag (up to 60 s when the host
        # is busy), and they would slew the guest back to it and undo NTP (seen on corp-ws01).
        vbox("setextradata", spec.name, "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled", "1")
        disk = vm_folder / f"{spec.name}.vdi"
        vbox("createmedium", "disk", "--filename", str(disk), "--size", str(spec.disk_gb * 1024), "--format", "VDI")
        vbox("storagectl", spec.name, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci",
             "--portcount", "3", "--bootable", "on")
        vbox("storageattach", spec.name, "--storagectl", "SATA", "--port", "0", "--device", "0",
             "--type", "hdd", "--medium", str(disk))
        vbox(*unattended_args(spec, lab, iso=iso, password_file=password_file,
                              image_index=index, post_install=post_install))
        vbox("startvm", spec.name, "--type", "headless")
    except LabError as exc:
        raise LabError(f"{exc}\n{spec.name} was left half built: remove it with 'labctl.py destroy {spec.name}'") from exc
    _start_windows_setup(vbox, spec.name)
    LOG.info(
        "%s is installing Windows; this takes 20 to 40 minutes. The administrator password is in %s",
        spec.name, password_file,
    )
    if args.wait:
        wait_for_ssh(lab, spec, state_dir, private_key, timeout=args.timeout or 4500)
    return 0


# Windows media on UEFI ask "Press any key to boot from CD or DVD" for about three seconds,
# at power-on and again after every restart. If nobody answers, the firmware falls through
# to the empty disk, prints "No bootable option or device was found" and waits for ever.
BOOT_KEY = ("0f", "8f")  # Tab, pressed and released (PC scan code set 1)
BOOT_KEY_SECONDS = 60
# Bytes the guest has written to SATA port 0, where "create" attaches the system disk.
SYSTEM_DISK_WRITES = "/Public/Storage/AHCI0/Port0/BytesWritten"
SETUP_WRITES_BYTES = 2 * 1024**3   # applying Windows writes far more; a Setup that quit early wrote about 100 MB
SETUP_STALL_SECONDS = 300          # no disk writes for this long after the key window: Setup is not running
SETUP_ATTEMPTS = 3


def _start_windows_setup(vbox: VirtualBox, name: str, attempts: int = SETUP_ATTEMPTS) -> None:
    """Boot the Windows installer, then check that Setup is really installing; reset and retry if not.

    The check watches VirtualBox's count of bytes the guest has written to the system disk.
    A reset is safe at this stage: Setup wipes the disk and starts again from the beginning.
    """
    for attempt in range(1, attempts + 1):
        before = _disk_bytes_written(vbox, name)
        _press_boot_key(vbox, name)
        if before is None:
            LOG.warning(
                "%s: VirtualBox's disk counter cannot be read, so labctl cannot check that Windows "
                "Setup started. If SSH never comes up, look at the screen: VBoxManage controlvm %s "
                "screenshotpng <file>.png", name, name,
            )
            return
        outcome = _watch_setup_writes(vbox, name, before)
        if outcome == "writing":
            LOG.info("%s: Windows Setup is writing to the system disk", name)
            return
        if outcome == "unknown":
            LOG.warning("%s: the disk counter can no longer be read; Setup is not checked further", name)
            return
        if attempt < attempts:
            LOG.warning(
                "%s: Windows Setup has not written to the system disk for %d s; resetting the VM "
                "(attempt %d of %d)", name, SETUP_STALL_SECONDS, attempt + 1, attempts,
            )
            vbox("controlvm", name, "reset")
    raise LabError(
        f"Windows Setup did not start on {name} after {attempts} attempts. Look at the screen with: "
        f"VBoxManage controlvm {name} screenshotpng <file>.png"
    )


def _press_boot_key(vbox: VirtualBox, name: str, seconds: float = BOOT_KEY_SECONDS, interval: float = 1.5) -> None:
    """Answer "Press any key to boot from CD or DVD" by pressing Tab for `seconds`.

    Tab answers the prompt like any other key, but in Windows Setup it only moves the
    keyboard focus. Enter, used before, pressed Setup's focused Cancel button in the first
    corp-ws01 build and most likely made Setup quit in the second one. The window is long
    enough to answer the prompt again if Setup restarts the VM early, and much shorter than
    Setup's own first restart (several minutes in), when a key could boot the DVD again.
    """
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        vbox("controlvm", name, "keyboardputscancode", *BOOT_KEY, check=False)
        time.sleep(interval)


def _disk_bytes_written(vbox: VirtualBox, name: str) -> int | None:
    """Bytes the guest has written to its system disk since power-on, or None if unknown.

    Read from VirtualBox's statistics. The count goes on across a VM reset (seen with
    VirtualBox 7.1.4), so compare two readings rather than reading one on its own.
    """
    out = vbox("debugvm", name, "statistics", "--pattern", SYSTEM_DISK_WRITES, check=False)
    for match in re.finditer(r"<Counter\b([^>]*?)/?>", out):
        attributes = dict(re.findall(r'(\w+)="([^"]*)"', match.group(1)))
        if attributes.get("name") == SYSTEM_DISK_WRITES and attributes.get("c", "").isdigit():
            return int(attributes["c"])
    return None


def _watch_setup_writes(vbox: VirtualBox, name: str, before: int, poll: float = 15) -> str:
    """Return "writing" once Setup has written SETUP_WRITES_BYTES since `before`, "stalled" when
    nothing is written for SETUP_STALL_SECONDS, or "unknown" if the counter cannot be read."""
    last, last_change = before, time.monotonic()
    while True:
        current = _disk_bytes_written(vbox, name)
        if current is None:
            return "unknown"
        if current - before >= SETUP_WRITES_BYTES:
            return "writing"
        if current != last:
            last, last_change = current, time.monotonic()
        elif time.monotonic() - last_change >= SETUP_STALL_SECONDS:
            return "stalled"
        time.sleep(poll)


def _resize_disk(vbox: VirtualBox, spec: VmSpec) -> None:
    """Grow the imported disk to disk_gb and move it to a SATA controller.

    The OVA ships an LsiLogic SCSI controller whose Linux driver (mptspi) can time out
    and crash during boot under VirtualBox. SATA (AHCI) avoids that, and the streaming
    VMDK must be converted to VDI anyway before it can be resized.
    """
    info = vbox.vm_info(spec.name)
    for key, value in info.items():
        match = re.match(r"^(?P<ctl>.+)-(?P<port>\d+)-(?P<device>\d+)$", key)
        if match and value.lower().endswith(".vmdk"):
            source = Path(value)
            target = source.with_name(f"{spec.name}.vdi")
            vbox("clonemedium", "disk", str(source), str(target), "--format", "VDI")
            vbox("modifymedium", "disk", str(target), "--resize", str(spec.disk_gb * 1024))
            vbox(
                "storageattach", spec.name, "--storagectl", match["ctl"],
                "--port", match["port"], "--device", match["device"], "--medium", "none",
            )
            vbox("closemedium", "disk", str(source), "--delete")
            vbox("storagectl", spec.name, "--name", match["ctl"], "--remove")
            vbox(
                "storagectl", spec.name, "--name", "SATA", "--add", "sata",
                "--controller", "IntelAhci", "--portcount", "2", "--bootable", "on",
            )
            vbox(
                "storageattach", spec.name, "--storagectl", "SATA",
                "--port", "0", "--device", "0", "--type", "hdd", "--medium", str(target),
            )
            return
    raise LabError(f"no VMDK disk found on {spec.name} after import")


def _ide_controller(vbox: VirtualBox, name: str) -> str:
    """Return the VM's IDE controller, adding one if the image did not include it."""
    info = vbox.vm_info(name)
    for index in range(8):
        controller = info.get(f"storagecontrollername{index}")
        kind = info.get(f"storagecontrollertype{index}", "")
        if controller and kind.startswith(("PIIX", "ICH6")):
            return controller
    vbox("storagectl", name, "--name", "soclab-seed", "--add", "ide")
    return "soclab-seed"


def wait_for_ssh(lab: Lab, spec: VmSpec, state_dir: Path, key: Path | None, timeout: int = 600) -> None:
    ssh = shutil.which("ssh")
    if not ssh:
        raise LabError("ssh not found; install an OpenSSH client")
    target = f"{lab.admin_user}@127.0.0.1"
    windows = spec.os == "windows"
    # Linux: cloud-init has finished its first boot. Windows: sshd only answers after setup,
    # the first logon and the bootstrap command are all done, so a plain login is the test.
    probe = "whoami" if windows else "cloud-init status --wait"
    ready_codes = (0,) if windows else (0, 2)  # cloud-init exits 2 after recoverable errors
    # BatchMode: if the key is refused, fail and try again instead of asking for a password
    # (Windows sshd allows password logins) and stopping the loop until someone types.
    command = [ssh, *ssh_options(state_dir, key), "-o", "BatchMode=yes", "-p", str(spec.ssh_port), target, probe]
    started = time.monotonic()
    deadline = started + timeout
    next_note = started + 300
    while time.monotonic() < deadline:
        result = run(command, check=False)
        if result.returncode in ready_codes:
            LOG.info("%s is ready: %s", spec.name, (result.stdout or "").strip())
            return
        if time.monotonic() >= next_note:
            LOG.info("%s: still waiting after %d minutes", spec.name, int((time.monotonic() - started) / 60))
            next_note += 300
        time.sleep(30 if windows else 10)
    hint = (
        "setup may still be running (take a screenshot with: VBoxManage controlvm "
        f"{spec.name} screenshotpng <file>), or read {WINDOWS_BOOTSTRAP_LOG} inside the VM"
        if windows else "see its serial.log"
    )
    raise LabError(f"{spec.name} did not become reachable within {timeout}s; {hint}")


def cmd_start(args: argparse.Namespace, lab: Lab, vbox: VirtualBox) -> int:
    existing, running = vbox.list_vms(), vbox.list_vms(running=True)
    for name in args.names or list(lab.vms):
        spec = get_vm(lab, name)
        if spec.name not in existing:
            LOG.warning("%s has not been created", spec.name)
        elif spec.name in running:
            LOG.info("%s is already running", spec.name)
        else:
            vbox("startvm", spec.name, "--type", "headless")
            LOG.info("%s started", spec.name)
    return 0


def cmd_stop(args: argparse.Namespace, lab: Lab, vbox: VirtualBox) -> int:
    # Endpoints stop before the SIEM so their last events are still received.
    names = args.names or sorted(lab.vms, key=lambda n: lab.vms[n].role == "siem")
    exit_code = 0
    for name in names:
        spec = get_vm(lab, name)
        if spec.name not in vbox.list_vms(running=True):
            LOG.info("%s is not running", spec.name)
            continue
        vbox("controlvm", spec.name, "acpipowerbutton")
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline and spec.name in vbox.list_vms(running=True):
            time.sleep(3)
        if spec.name in vbox.list_vms(running=True):
            if args.force:
                LOG.warning("%s did not shut down; powering off", spec.name)
                vbox("controlvm", spec.name, "poweroff")
            else:
                LOG.error("%s is still running after %ss (use --force)", spec.name, args.timeout)
                exit_code = 1
                continue
        LOG.info("%s stopped", spec.name)
    return exit_code


def cmd_status(_: argparse.Namespace, lab: Lab, vbox: VirtualBox) -> int:
    existing, running = vbox.list_vms(), vbox.list_vms(running=True)
    print(f"{'VM':<14}{'STATE':<14}{'ROLE':<18}{'LAN IP':<15}SSH")
    for spec in lab.vms.values():
        state = "running" if spec.name in running else "stopped" if spec.name in existing else "not created"
        print(f"{spec.name:<14}{state:<14}{spec.role:<18}{spec.lan_ip:<15}127.0.0.1:{spec.ssh_port}")
    return 0


def cmd_ssh(args: argparse.Namespace, lab: Lab) -> int:
    spec = get_vm(lab, args.name)
    state_dir = Path(args.state_dir).resolve()
    key = lab_key(state_dir, Path(args.identity) if args.identity else None)
    command = ["ssh", *ssh_options(state_dir, key), "-p", str(spec.ssh_port),
               f"{lab.admin_user}@127.0.0.1"]
    remote = [part for part in args.remote if part != "--"]
    if not remote:
        print(" ".join(command))
        return 0
    return run([*command, *remote], check=False, capture=False).returncode


def cmd_push(args: argparse.Namespace, lab: Lab) -> int:
    spec = get_vm(lab, args.name)
    state_dir = Path(args.state_dir).resolve()
    key = lab_key(state_dir, Path(args.identity) if args.identity else None)
    for source in args.sources:
        if not Path(source).exists():
            raise LabError(f"no such file or folder: {source}")
    if spec.os == "linux" and re.match(r"^[A-Za-z]:[\\/]", args.destination):
        # Git Bash on Windows silently rewrites "/tmp/" into a local Windows path.
        raise LabError(
            f"destination {args.destination!r} is a Windows path, not a path on the VM. "
            "In Git Bash run 'export MSYS_NO_PATHCONV=1' and try again."
        )
    command = ["scp", "-r", *ssh_options(state_dir, key), "-P", str(spec.ssh_port),
               *[Path(s).as_posix() for s in args.sources],
               f"{lab.admin_user}@127.0.0.1:{args.destination}"]
    run(command, capture=False)
    return 0


def cmd_destroy(args: argparse.Namespace, lab: Lab, vbox: VirtualBox) -> int:
    spec = get_vm(lab, args.name)
    if spec.name not in vbox.list_vms():
        LOG.info("%s does not exist", spec.name)
        return 0
    if not args.yes:
        answer = input(f"Delete VM '{spec.name}' and all of its disks? Type the VM name to confirm: ")
        if answer.strip() != spec.name:
            LOG.info("not confirmed; nothing deleted")
            return 1
    if spec.name in vbox.list_vms(running=True):
        vbox("controlvm", spec.name, "poweroff")
        time.sleep(3)
    vm_folder = Path(vbox.vm_info(spec.name)["CfgFile"]).parent
    vbox("unregistervm", spec.name, "--delete")
    # "unregistervm --delete" keeps the files of an unattended install (answer file with the
    # password in plain text, post-install script, auxiliary image): remove them as well.
    for leftover in vm_folder.glob("Unattended-*"):
        if UNATTENDED_FILE.match(leftover.name) and leftover.is_file():
            leftover.unlink()
    try:
        vm_folder.rmdir()  # only succeeds if nothing else is left in it
    except OSError:
        pass
    state_dir = Path(args.state_dir).resolve()
    (state_dir / f"{spec.name}-seed.iso").unlink(missing_ok=True)
    (state_dir / f"{spec.name}-admin-password.txt").unlink(missing_ok=True)
    LOG.info("%s deleted", spec.name)
    return 0


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="labctl", description=__doc__.splitlines()[0])
    parser.add_argument("--profiles", default=str(DEFAULT_PROFILES), help="VM definition file")
    parser.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="keys, seeds, known_hosts")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    image = sub.add_parser("image", help="download and verify the Ubuntu cloud image")
    image.add_argument("--dest", default=str(DEFAULT_STATE_DIR))

    create = sub.add_parser("create", help="create and boot a VM")
    create.add_argument("name")
    create.add_argument("--image", help="Linux VMs: path to the downloaded Ubuntu .ova")
    create.add_argument("--iso", help="Windows VMs: path to the Windows installation ISO you downloaded")
    create.add_argument("--accept-eula", action="store_true",
                        help="Windows VMs: confirm that you accept the licence terms of the ISO")
    create.add_argument("--image-index", type=int, help="Windows VMs: edition number if the ISO holds several")
    create.add_argument("--ssh-key", help="public key to authorise (default: generate a lab key)")
    create.add_argument("--basefolder", help="where VirtualBox stores the VM")
    create.add_argument("--wait", action="store_true", help="wait until first boot has finished")
    create.add_argument("--timeout", type=int, help="seconds to wait with --wait (default 600; Windows 4500)")

    start = sub.add_parser("start", help="start VMs")
    start.add_argument("names", nargs="*")
    stop = sub.add_parser("stop", help="shut VMs down")
    stop.add_argument("names", nargs="*")
    stop.add_argument("--timeout", type=int, default=120)
    stop.add_argument("--force", action="store_true", help="power off if ACPI shutdown fails")
    sub.add_parser("status", help="show VM states")

    ssh = sub.add_parser("ssh", help="run a command on a VM")
    ssh.add_argument("name")
    ssh.add_argument("--identity", help="private key")
    ssh.add_argument("remote", nargs=argparse.REMAINDER)
    push = sub.add_parser("push", help="copy files to a VM")
    push.add_argument("name")
    push.add_argument("sources", nargs="+")
    push.add_argument("destination")
    push.add_argument("--identity", help="private key")

    destroy = sub.add_parser("destroy", help="delete a VM and its disks")
    destroy.add_argument("name")
    destroy.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
    )
    try:
        if args.command == "image":
            return cmd_image(args)
        lab = load_lab(Path(args.profiles))
        if args.command == "ssh":
            return cmd_ssh(args, lab)
        if args.command == "push":
            return cmd_push(args, lab)
        handler = {
            "create": cmd_create, "start": cmd_start, "stop": cmd_stop,
            "status": cmd_status, "destroy": cmd_destroy,
        }[args.command]
        return handler(args, lab, VirtualBox())
    except LabError as exc:
        LOG.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        LOG.error("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
