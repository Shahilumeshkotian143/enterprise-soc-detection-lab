import pytest

from soclab import common


def test_md_escape_keeps_hostile_values_inside_their_table_cell():
    escaped = common.md_escape("a|b\nsecond line <img src=x> [label](target) `code`")
    assert "\n" not in escaped
    assert "a\\|b" in escaped
    assert "\\<img src=x\\>" in escaped
    assert "\\[label\\](target)" in escaped


def test_md_escape_leaves_no_clickable_link():
    """GitHub turns bare URLs into links; a report must not make an attacker URL clickable."""
    escaped = common.md_escape("curl http://evil.test/x and https://a.test and www.evil.test")
    assert "://" not in escaped
    assert "www." not in escaped


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_read_text_handles_windows_encodings(tmp_path, encoding):
    path = tmp_path / "log.txt"
    path.write_bytes("héllo".encode(encoding))
    assert common.read_text(path) == "héllo"


def test_read_text_refuses_oversized_and_missing_files(tmp_path):
    path = tmp_path / "big.txt"
    path.write_text("x" * 100, encoding="utf-8")
    with pytest.raises(common.SocLabError, match="larger than"):
        common.read_text(path, max_bytes=10)
    with pytest.raises(common.SocLabError, match="cannot read"):
        common.read_text(tmp_path / "missing.txt")


def test_iter_json_lines_skips_lines_that_are_not_objects(fixtures, caplog):
    rows = list(common.iter_json_lines(fixtures / "alerts.jsonl"))
    assert [row["id"] for row in rows] == ["1.1", "1.2", "1.3", "1.4"]
    assert "skipped 1 line" in caplog.text


def test_load_yaml_and_json_report_bad_files(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("a: [1,", encoding="utf-8")
    with pytest.raises(common.SocLabError, match="not valid YAML"):
        common.load_yaml(bad)
    with pytest.raises(common.SocLabError, match="not valid JSON"):
        common.load_json(bad)


def test_write_text_uses_unix_line_endings(tmp_path):
    target = tmp_path / "out" / "file.txt"
    common.write_text("a\nb", target)
    assert target.read_bytes() == b"a\nb\n"
