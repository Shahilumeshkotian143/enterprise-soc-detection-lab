import json

from soclab import ioc
from soclab.__main__ import main


def values(text, kind):
    return [item["value"] for item in ioc.extract(text, [kind])]


def test_defanged_indicators_are_found(fixtures):
    found = {}
    for item in ioc.extract((fixtures / "iocs.txt").read_text(encoding="utf-8")):
        found.setdefault(item["type"], set()).add(item["value"])
    assert found["url"] == {"http://update.soclab-c2.test/gate.php"}
    assert found["email"] == {"billing@soclab-c2.test"}
    assert found["sha256"] == {"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
    assert found["ip"] == {"203.0.113.50", "10.10.20.20", "203.0.113.77", "2001:db8::5"}
    assert found["domain"] == {"update.soclab-c2.test"}


def test_file_names_are_not_domains():
    text = "see invoice.docx, gate.php, shell.aspx and http://x.soclab.test/a/index.php"
    assert values(text, "domain") == ["x.soclab.test"]


def test_country_domains_that_look_like_script_names_are_kept():
    assert values("beacon to evil-domain.pl", "domain") == ["evil-domain.pl"]


def test_ipv4_mapped_address_gives_no_partial_ipv6():
    assert values("peer ::ffff:203.0.113.77 connected", "ip") == ["203.0.113.77"]


def test_times_mac_addresses_and_versions_are_not_addresses():
    assert values("10:00:00 08:00:27:12:34:56 version 1.2.3.4.5 and 300.1.1.1", "ip") == []


def test_scope_and_defanging():
    assert ioc.classify_ip("10.10.20.5") == "private"
    assert ioc.classify_ip("203.0.113.1") == "documentation"
    assert ioc.classify_ip("127.0.0.1") == "loopback"
    assert ioc.classify_ip("8.8.8.8") == "public"
    assert ioc.defang("https://a.test/x") == "hxxps://a[.]test/x"


def test_command_line_allow_list_and_public_only(tmp_path):
    notes = tmp_path / "notes.txt"
    notes.write_text("8.8.8.8 10.0.0.1 9.9.9.9 good.example", encoding="utf-8")
    allow = tmp_path / "allow.txt"
    allow.write_text("9.9.9.9\n", encoding="utf-8")
    output = tmp_path / "out.json"
    assert main(["iocs", str(notes), "--allow", str(allow), "--public-only", "--defang",
                 "--format", "json", "-o", str(output)]) == 0
    result = {item["value"] for item in json.loads(output.read_text(encoding="utf-8"))}
    assert result == {"8[.]8[.]8[.]8", "good[.]example"}
