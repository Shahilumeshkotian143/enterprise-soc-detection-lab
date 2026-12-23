import pytest

from soclab import hashing
from soclab.__main__ import main
from soclab.common import SocLabError

# Published test values for the three bytes "abc".
MD5 = "900150983cd24fb0d6963f7d28e17f72"
SHA1 = "a9993e364706816aba3e25717850c26c9cd0d89d"
SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.fixture
def sample(tmp_path):
    folder = tmp_path / "samples"
    (folder / "inner").mkdir(parents=True)
    (folder / "inner" / "abc.bin").write_bytes(b"abc")
    (folder / "empty.bin").write_bytes(b"")
    return folder


def test_hash_file_matches_published_values(sample):
    digests = hashing.hash_file(sample / "inner" / "abc.bin", ("md5", "sha1", "sha256"))
    assert digests == {"md5": MD5, "sha1": SHA1, "sha256": SHA256}


def test_known_list_accepts_the_wazuh_cdb_format(tmp_path):
    known = tmp_path / "known"
    known.write_text(f'# comment\n{SHA256.upper()}:"test marker"\n{MD5}\n', encoding="utf-8")
    assert hashing.load_known(known) == {SHA256: "test marker", MD5: ""}
    known.write_text("not-a-hash\n", encoding="utf-8")
    with pytest.raises(SocLabError, match="not an MD5"):
        hashing.load_known(known)


def test_scan_finds_a_known_file_even_when_another_algorithm_was_asked_for(sample):
    results = hashing.scan([sample], {MD5: "marker"}, ["sha256"], recursive=True)
    by_name = {r["path"].replace("\\", "/").rsplit("/", 1)[-1]: r for r in results}
    assert by_name["abc.bin"]["known"] == "marker"
    assert by_name["empty.bin"]["known"] is None
    assert "md5" not in by_name["abc.bin"]


def test_a_folder_needs_recursive(sample):
    with pytest.raises(SocLabError, match="--recursive"):
        list(hashing.walk([sample], recursive=False))


def test_exit_code_reports_a_match(sample, tmp_path):
    known = tmp_path / "known"
    known.write_text(SHA256 + "\n", encoding="utf-8")
    output = tmp_path / "out.csv"
    code = main(["hash", str(sample), "-r", "--known", str(known), "--format", "csv", "-o", str(output)])
    assert code == hashing.MATCH_EXIT
    assert "listed" in output.read_text(encoding="utf-8")


def test_symbolic_links_are_not_followed(sample, tmp_path):
    link = tmp_path / "link"
    try:
        link.symlink_to(sample, target_is_directory=True)
    except OSError:
        pytest.skip("creating symbolic links needs extra rights on this system")
    assert list(hashing.walk([link], recursive=True)) == []
