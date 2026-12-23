"""The sensor log forwarder: nothing lost when a log appears, rotates or is truncated."""
import os

import pytest

from soclab.__main__ import main
from soclab.forward import Forwarder

# Windows does not let a test rename a file that is open. The forwarder runs on Linux.
needs_posix_rename = pytest.mark.skipif(os.name == "nt", reason="renaming an open file needs Linux")


def append(path, data):
    with path.open("ab") as handle:
        handle.write(data)


@pytest.fixture
def paths(tmp_path):
    return tmp_path / "dns.log", tmp_path / "out.json", tmp_path / "state.json"


def test_a_log_that_appears_later_is_read_from_its_first_line(paths):
    source, output, _ = paths
    forwarder = Forwarder([source], output)
    assert forwarder.once() == 0
    append(source, b"first\nsecond\n")
    assert forwarder.once() == 2
    assert output.read_bytes() == b"first\nsecond\n"


def test_a_half_written_line_waits_for_the_rest(paths):
    source, output, _ = paths
    forwarder = Forwarder([source], output)
    append(source, b'{"a": 1}\n{"b"')
    forwarder.once()
    append(source, b': 2}\n')
    forwarder.once()
    assert output.read_bytes() == b'{"a": 1}\n{"b": 2}\n'


@needs_posix_rename
def test_rotation_keeps_the_end_of_the_old_file_and_the_start_of_the_new(paths, tmp_path):
    source, output, _ = paths
    forwarder = Forwarder([source], output)
    append(source, b"1\n")
    forwarder.once()
    append(source, b"2\n")  # written after the last check, then rotated away
    source.rename(tmp_path / "dns.12.log")
    append(source, b"3\n")
    forwarder.once()
    assert output.read_bytes() == b"1\n2\n3\n"


def test_a_truncated_file_is_read_again_from_the_start(paths):
    source, output, _ = paths
    forwarder = Forwarder([source], output)
    append(source, b"a long first line\n")
    forwarder.once()
    source.write_bytes(b"short\n")
    forwarder.once()
    assert output.read_bytes() == b"a long first line\nshort\n"


def test_a_restart_neither_repeats_nor_loses_lines(paths):
    source, output, state = paths
    first = Forwarder([source], output, state)
    append(source, b"1\n")
    first.once()
    first.close()
    append(source, b"2\n")  # written while the forwarder was stopped
    second = Forwarder([source], output, state)
    second.once()
    second.close()
    assert output.read_bytes() == b"1\n2\n"


def test_a_file_replaced_while_stopped_is_read_from_the_start(paths, tmp_path):
    source, output, state = paths
    first = Forwarder([source], output, state)
    append(source, b"old\n")
    first.once()
    first.close()
    replacement = tmp_path / "new.log"
    replacement.write_bytes(b"new one\nnew two\n")
    os.replace(replacement, source)
    second = Forwarder([source], output, state)
    second.once()
    second.close()
    assert output.read_bytes() == b"old\nnew one\nnew two\n"


def test_command_line_once(paths):
    source, output, _ = paths
    append(source, b"x\n")
    assert main(["forward", "--once", "--output", str(output), str(source)]) == 0
    assert output.read_bytes() == b"x\n"
    assert main(["forward", "--once", "--output", str(source), str(source)]) == 1
