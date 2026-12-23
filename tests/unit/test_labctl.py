"""The parts of the VirtualBox helper that need no VirtualBox."""
import argparse
import base64
import re
import subprocess

import pytest
import yaml

import labctl

PROFILE = {"vms": {"vm-a": {"role": "siem", "cpus": 2, "memory_mb": 1024, "disk_gb": 20,
                         "lan_ip": "10.10.20.5", "mac_nat": "080027AA0001", "mac_lan": "080027AA0002",
                         "ssh_port": 2205, "cloud_init": "x.yaml"}}}


def write(tmp_path, profile):
    path = tmp_path / "lab.yaml"
    path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    return path


def test_the_repository_lab_definition_loads(root):
    lab = labctl.load_lab(root / "infrastructure" / "virtualbox" / "lab-profiles.yaml")
    assert {"soc-siem01", "corp-lnx01", "corp-ws01"} <= set(lab.vms)
    assert lab.vms["corp-ws01"].os == "windows" and lab.vms["corp-lnx01"].os == "linux"


@pytest.mark.parametrize("change, message", [
    ({"memory_mb": 64}, "needs cpus"),
    ({"mac_lan": "zz"}, "MAC addresses"),
    ({"ssh_port": 22}, "ssh_port"),
    ({"cpus": "many"}, "invalid field"),
])
def test_bad_vm_definitions_are_rejected(tmp_path, change, message):
    profile = {"vms": {"vm-a": {**PROFILE["vms"]["vm-a"], **change}}}
    with pytest.raises(labctl.LabError, match=message):
        labctl.load_lab(write(tmp_path, profile))


def test_two_machines_cannot_share_a_port(tmp_path):
    second = {**PROFILE["vms"]["vm-a"], "lan_ip": "10.10.20.6"}
    with pytest.raises(labctl.LabError, match="ssh_port"):
        labctl.load_lab(write(tmp_path, {"vms": {"vm-a": PROFILE["vms"]["vm-a"], "vm-b": second}}))


def test_network_configuration_names_interfaces_by_mac(tmp_path):
    lab = labctl.load_lab(write(tmp_path, PROFILE))
    config = yaml.safe_load(labctl.render_network_config(lab.vms["vm-a"], lab.prefix_length))
    assert config["ethernets"]["lan0"]["match"]["macaddress"] == "08:00:27:aa:00:02"
    assert config["ethernets"]["lan0"]["addresses"] == ["10.10.20.5/24"]


def test_only_a_single_public_key_is_accepted_into_cloud_init():
    text = labctl.render_user_data("$hostname $admin_user $ssh_public_key", hostname="h",
                                   admin_user="u", ssh_public_key="ssh-ed25519 AAAA soclab")
    assert text == "h u ssh-ed25519 AAAA soclab"
    with pytest.raises(labctl.LabError):
        labctl.render_user_data("x", hostname="h", admin_user="u",
                                ssh_public_key="ssh-ed25519 AAAA\nruncmd: [evil]")


def test_checksum_file_parsing():
    text = "abc123 *noble.ova\nfff000 *other.img\n"
    assert labctl.parse_sha256sums(text, "noble.ova") == "abc123"
    with pytest.raises(labctl.LabError):
        labctl.parse_sha256sums(text, "missing.ova")


# --------------------------------------------------------------------------- Windows

WINDOWS_VM = {"role": "windows-endpoint", "os": "windows", "cpus": 2, "memory_mb": 4096, "disk_gb": 64,
              "lan_ip": "10.10.20.101", "mac_nat": "080027000101", "mac_lan": "080027100101",
              "ssh_port": 22101}
DETECT_OUTPUT = (
    'OSTypeId="Windows11_64"\r\nOSVersion="10.0.26300.9457"\r\nOSFlavor="EnterpriseEval"\r\n'
    'OSLanguages="en-US"\r\nOSHints=""\r\n'
    'ImageIndex1="Windows 11 Enterprise Evaluation (10.0.26300.9457 / x64 / en-US)"\r\n'
    'IsInstallSupported="on"\r\n'
)
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample+/= soclab"


def windows_lab(tmp_path, **change):
    return labctl.load_lab(write(tmp_path, {"vms": {"win-a": {**WINDOWS_VM, **change}}}))


def test_a_windows_vm_needs_no_cloud_init_template(tmp_path):
    spec = windows_lab(tmp_path).vms["win-a"]
    assert spec.os == "windows" and spec.cloud_init == ""


@pytest.mark.parametrize("change, message", [
    ({"memory_mb": 2048}, "Windows 11 needs"),
    ({"disk_gb": 40}, "Windows 11 needs"),
    ({"os": "plan9"}, "os must be"),
])
def test_windows_vm_definitions_are_checked(tmp_path, change, message):
    with pytest.raises(labctl.LabError, match=message):
        windows_lab(tmp_path, **change)


def test_a_linux_vm_still_needs_its_cloud_init_template(tmp_path):
    entry = {k: v for k, v in PROFILE["vms"]["vm-a"].items() if k != "cloud_init"}
    with pytest.raises(labctl.LabError, match="invalid field"):
        labctl.load_lab(write(tmp_path, {"vms": {"vm-a": entry}}))


def test_generated_passwords_are_complex_and_need_no_quoting():
    passwords = {labctl.generate_password() for _ in range(20)}
    assert len(passwords) == 20
    for password in passwords:
        assert len(password) == 24 and re.fullmatch(r"[A-Za-z0-9_-]+", password)
        assert re.search(r"[A-Z]", password) and re.search(r"[a-z]", password)
        assert re.search(r"\d", password) and re.search(r"[-_]", password)
    with pytest.raises(labctl.LabError):
        labctl.generate_password(8)


def decoded(command):
    return base64.b64decode(command.split()[-1]).decode("utf-16-le")


def test_the_bootstrap_command_is_safe_for_a_batch_file():
    # VirtualBox puts the command inside echo "..." and on a line of its own in a .cmd file,
    # so only characters that cmd.exe never treats specially are allowed.
    command = labctl.render_windows_bootstrap(KEY)
    assert re.fullmatch(r"[A-Za-z0-9 .+/=-]+", command)
    assert "-EncodedCommand" in command
    script = decoded(command)
    assert "administrators_authorized_keys" in script and "OpenSSH.Server" in script
    assert "*S-1-5-32-544:F" in script  # the Administrators group by SID, not by name
    assert "Set-TimeZone -Id 'UTC'" in script and "soclab-bootstrap.log" in script
    # cmd.exe reads at most 8191 characters per line, and the encoded script grows with it.
    assert len(command) < 8000


def test_the_bootstrap_opens_ssh_on_every_firewall_profile():
    # The OpenSSH feature's own rule covers only the Private profile; the lab adapters are
    # Public, so an untouched rule silently drops every SSH connection.
    script = decoded(labctl.render_windows_bootstrap(KEY))
    assert "Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Profile Any -Enabled True" in script
    new_rule = next(line for line in script.splitlines() if "New-NetFirewallRule" in line)
    assert "-Profile Any" in new_rule and "-LocalPort 22" in new_rule and "-Direction Inbound" in new_rule


def test_the_bootstrap_makes_the_power_button_shut_windows_down():
    # Windows set the button to Sleep, which a VM without sleep states ignores, so the ACPI
    # power button that 'labctl stop' presses did nothing.
    script = decoded(labctl.render_windows_bootstrap(KEY))
    for kind in ("ac", "dc"):
        assert f"powercfg.exe /set{kind}valueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 3" in script
    assert "powercfg.exe /setactive SCHEME_CURRENT" in script


def test_only_the_key_itself_reaches_the_windows_command_line():
    hostile = "ssh-ed25519 AAAAC3Nza\" & calc.exe & \"x"
    with pytest.raises(labctl.LabError):
        labctl.render_windows_bootstrap(hostile)
    # The comment is dropped and replaced, so it cannot carry anything into the script.
    script = decoded(labctl.render_windows_bootstrap("ssh-ed25519 AAAAC3Nza one two & calc"))
    assert "calc" not in script and "AAAAC3Nza soclab-lab" in script


def test_the_iso_detection_output_is_read():
    detected = labctl.parse_unattended_detect(DETECT_OUTPUT)
    assert detected["os_type"] == "Windows11_64" and detected["supported"] is True
    assert detected["flavour"] == "EnterpriseEval" and detected["version"] == "10.0.26300.9457"
    assert list(detected["images"]) == [1] and "Enterprise Evaluation" in detected["images"][1]
    unsupported = labctl.parse_unattended_detect('OSTypeId="Other"\nIsInstallSupported="off"\n')
    assert unsupported["supported"] is False and unsupported["images"] == {}


def test_the_unattended_install_reads_the_password_from_a_file(tmp_path):
    lab = windows_lab(tmp_path)
    args = labctl.unattended_args(lab.vms["win-a"], lab, iso=tmp_path / "w.iso",
                                  password_file=tmp_path / "pw.txt", image_index=1, post_install="cmd /c x")
    assert f"--password-file={tmp_path / 'pw.txt'}" in args
    assert not [a for a in args if re.match(r"--(user-|admin-)?password=", a)]
    assert "--hostname=win-a.corp.soclab.internal" in args and "--time-zone=UTC" in args
    assert "--install-additions" in args and "--post-install-command=cmd /c x" in args


class FakeVirtualBox:
    """Records VBoxManage calls instead of running them."""

    def __init__(self, folder):
        self.calls, self.folder = [], folder

    def list_vms(self, running=False):
        return set()

    def vm_info(self, name):
        return {"CfgFile": str(self.folder / name / f"{name}.vbox")}

    def __call__(self, *args, check=True):
        self.calls.append(args)
        return DETECT_OUTPUT if args[:2] == ("unattended", "detect") else ""


def create_args(tmp_path, **change):
    values = dict(name="corp-ws01", iso=str(tmp_path / "windows.iso"), accept_eula=True, image=None,
                  image_index=None, ssh_key=None, basefolder=None, wait=False, timeout=None,
                  state_dir=str(tmp_path / "state"))
    values.update(change)
    return argparse.Namespace(**values)


@pytest.fixture
def windows_setup(tmp_path, root, monkeypatch):
    (tmp_path / "windows.iso").write_bytes(b"not a real iso")
    monkeypatch.setattr(labctl, "ensure_ssh_key", lambda state_dir, key: (None, KEY))
    monkeypatch.setattr(labctl, "_start_windows_setup", lambda vbox, name: None)
    lab = labctl.load_lab(root / "infrastructure" / "virtualbox" / "lab-profiles.yaml")
    return lab, FakeVirtualBox(tmp_path / "vms")


def test_windows_creation_needs_the_licence_to_be_accepted(tmp_path, windows_setup):
    lab, vbox = windows_setup
    with pytest.raises(labctl.LabError, match="--accept-eula"):
        labctl.cmd_create(create_args(tmp_path, accept_eula=False), lab, vbox)
    assert not any(call[0] == "createvm" for call in vbox.calls)


def test_windows_creation_needs_an_iso_that_exists(tmp_path, windows_setup):
    lab, vbox = windows_setup
    with pytest.raises(labctl.LabError, match="--iso"):
        labctl.cmd_create(create_args(tmp_path, iso=None), lab, vbox)
    with pytest.raises(labctl.LabError, match="not found"):
        labctl.cmd_create(create_args(tmp_path, iso=str(tmp_path / "missing.iso")), lab, vbox)


def test_a_linux_vm_is_not_built_from_an_iso(tmp_path, windows_setup):
    lab, vbox = windows_setup
    with pytest.raises(labctl.LabError, match="--image"):
        labctl.cmd_create(create_args(tmp_path, name="corp-lnx01"), lab, vbox)


def test_windows_creation_builds_the_vm_in_the_right_order(tmp_path, windows_setup):
    lab, vbox = windows_setup
    assert labctl.cmd_create(create_args(tmp_path), lab, vbox) == 0
    steps = [call[0] for call in vbox.calls]
    assert steps == ["unattended", "createvm", "modifyvm", "setextradata", "createmedium", "storagectl",
                     "storageattach", "unattended", "startvm"]
    modify = dict(zip(vbox.calls[2][2::2], vbox.calls[2][3::2]))
    assert modify["--firmware"] == "efi" and modify["--tpm-type"] == "2.0"
    assert modify["--rtc-use-utc"] == "on"  # the guest is in UTC, so is its clock chip
    assert modify["--natpf1"] == "ssh,tcp,127.0.0.1,22101,,22"
    assert modify["--intnet2"] == "soclab-lan" and modify["--clipboard-mode"] == "disabled"
    assert modify["--memory"] == "4096" and modify["--macaddress2"] == "080027100101"
    # NTP inside Windows owns the clock, so the Guest Additions must not read the host's.
    assert vbox.calls[3] == ("setextradata", "corp-ws01",
                             "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled", "1")
    assert vbox.calls[4][-2:] == ("--format", "VDI") and "65536" in vbox.calls[4]  # 64 GB disk


def test_the_windows_password_is_stored_in_a_file_and_never_in_a_command(tmp_path, windows_setup):
    lab, vbox = windows_setup
    labctl.cmd_create(create_args(tmp_path), lab, vbox)
    password = (tmp_path / "state" / "corp-ws01-admin-password.txt").read_text(encoding="ascii")
    assert len(password) == 24
    assert all(password not in part for call in vbox.calls for part in call)
    # A second run reuses the same password rather than silently changing it.
    labctl.cmd_create(create_args(tmp_path), lab, vbox)
    assert (tmp_path / "state" / "corp-ws01-admin-password.txt").read_text(encoding="ascii") == password


def test_waiting_for_a_windows_vm_only_needs_a_login(monkeypatch, tmp_path):
    lab = windows_lab(tmp_path)
    seen = []

    def fake_run(command, check=True, capture=True):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="win-a\\socadmin\n", stderr="")

    monkeypatch.setattr(labctl, "run", fake_run)
    monkeypatch.setattr(labctl.shutil, "which", lambda name: name)
    labctl.wait_for_ssh(lab, lab.vms["win-a"], tmp_path, None, timeout=5)
    assert seen[0][-1] == "whoami" and "22101" in seen[0]
    assert "BatchMode=yes" in seen[0]  # never stops at a password prompt


# --- getting Windows Setup going on a UEFI VM -------------------------------------------

# Trimmed from the real output of "VBoxManage debugvm corp-ws01 statistics" (VirtualBox
# 7.1.4) after the second build's Setup quit early: port 0 is the system disk.
STATISTICS_OUTPUT = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<Statistics>
<Counter c="10246656" unit="bytes" vis="used" name="/Public/Storage/AHCI0/Port0/BytesRead"/>
<Counter c="108039168" unit="bytes" vis="used" name="/Public/Storage/AHCI0/Port0/BytesWritten"/>
<Counter c="642828288" unit="bytes" vis="used" name="/Public/Storage/AHCI0/Port1/BytesRead"/>
</Statistics>
"""
MIB = 1024**2


class FakeClock:
    """Stands in for the time module inside labctl: sleeping only moves the clock on."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    fake = FakeClock()
    monkeypatch.setattr(labctl, "time", fake)
    return fake


class SetupVirtualBox:
    """Plays a VM whose Setup, attempt by attempt, writes to the disk, stalls, or cannot be read."""

    def __init__(self, clock, attempts):
        self.clock, self.attempts = clock, attempts
        self.calls, self.reset_times, self.written = [], [], 100 * MIB

    def __call__(self, *args, check=True):
        self.calls.append(args)
        if args[2:3] == ("reset",):
            self.reset_times.append(self.clock.now)
        if args[0] == "debugvm":
            behaviour = self.attempts[len(self.reset_times)]
            if behaviour == "unreadable":
                return ""
            if behaviour == "writes":
                self.written += 512 * MIB
            return STATISTICS_OUTPUT.replace("108039168", str(self.written))
        return ""


def key_presses(vbox):
    return [call[3:] for call in vbox.calls if call[2:3] == ("keyboardputscancode",)]


def test_the_boot_key_is_tab_and_never_enter(clock):
    vbox = SetupVirtualBox(clock, ["writes"])
    labctl._press_boot_key(vbox, "corp-ws01", seconds=10, interval=1.5)
    assert key_presses(vbox) == [("0f", "8f")] * 7  # at 0, 1.5, ... 9 s
    # Enter (1c) pressed Windows Setup's focused Cancel button in a real build.
    assert all("1c" not in call for call in vbox.calls)


def test_the_disk_counter_is_read_from_the_virtualbox_statistics():
    assert labctl._disk_bytes_written(lambda *args, check=True: STATISTICS_OUTPUT, "corp-ws01") == 108039168
    other_counter = STATISTICS_OUTPUT.replace("Port0/BytesWritten", "Port1/BytesWritten")
    assert labctl._disk_bytes_written(lambda *args, check=True: other_counter, "corp-ws01") is None
    error = "VBoxManage: error: Machine 'corp-ws01' is not currently running"
    assert labctl._disk_bytes_written(lambda *args, check=True: error, "corp-ws01") is None


def test_setup_that_writes_the_disk_is_left_alone(clock):
    vbox = SetupVirtualBox(clock, ["writes"])
    labctl._start_windows_setup(vbox, "corp-ws01")
    assert vbox.reset_times == []
    assert key_presses(vbox)


def test_setup_that_stops_writing_is_reset_and_tried_again(clock):
    vbox = SetupVirtualBox(clock, ["stalls", "writes"])
    labctl._start_windows_setup(vbox, "corp-ws01")
    # Not before the key window and the stall time have both passed.
    assert len(vbox.reset_times) == 1
    assert vbox.reset_times[0] >= labctl.BOOT_KEY_SECONDS + labctl.SETUP_STALL_SECONDS
    # The key is pressed again after the reset, to answer the DVD's prompt once more.
    presses_after_reset = vbox.calls[vbox.calls.index(("controlvm", "corp-ws01", "reset")):]
    assert ("controlvm", "corp-ws01", "keyboardputscancode", "0f", "8f") in presses_after_reset


def test_setup_that_never_starts_ends_in_an_error_after_three_attempts(clock):
    vbox = SetupVirtualBox(clock, ["stalls"] * 3)
    with pytest.raises(labctl.LabError, match="screenshotpng"):
        labctl._start_windows_setup(vbox, "corp-ws01")
    assert len(vbox.reset_times) == 2


def test_nothing_is_reset_when_the_disk_counter_cannot_be_read(clock):
    vbox = SetupVirtualBox(clock, ["unreadable"])
    labctl._start_windows_setup(vbox, "corp-ws01")
    assert vbox.reset_times == [] and key_presses(vbox)


# --- destroy ----------------------------------------------------------------------------

class DestroyVirtualBox(FakeVirtualBox):
    def list_vms(self, running=False):
        return set() if running else {"corp-ws01"}


def test_destroy_removes_the_unattended_files_virtualbox_leaves_behind(tmp_path, root):
    lab = labctl.load_lab(root / "infrastructure" / "virtualbox" / "lab-profiles.yaml")
    folder = tmp_path / "vms" / "corp-ws01"
    folder.mkdir(parents=True)
    uuid = "2998cbb5-3aec-47ff-93de-d57e02d7540a"
    leftovers = [folder / f"Unattended-{uuid}-{suffix}" for suffix in ("autounattend.xml", "VBOXPOST.CMD", "aux-iso.viso")]
    for path in leftovers:
        path.write_text("lab file", encoding="ascii")
    unrelated = folder / "Unattended-notes.txt"  # not VirtualBox's naming: left alone
    unrelated.write_text("mine", encoding="ascii")
    vbox = DestroyVirtualBox(tmp_path / "vms")
    args = argparse.Namespace(name="corp-ws01", yes=True, state_dir=str(tmp_path / "state"))
    assert labctl.cmd_destroy(args, lab, vbox) == 0
    assert ("unregistervm", "corp-ws01", "--delete") in vbox.calls
    assert not any(path.exists() for path in leftovers)
    assert unrelated.exists()
