import argparse
import importlib

import pytest

from soclab.__main__ import COMMANDS, main


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_every_command_can_be_loaded(command):
    module = importlib.import_module(f"soclab.{COMMANDS[command][0]}")
    module.add_arguments(argparse.ArgumentParser())
    assert callable(module.run)


def test_no_command_prints_help(capsys):
    assert main([]) == 2
    assert "soclab" in capsys.readouterr().out


def test_expected_errors_are_messages_not_tracebacks(tmp_path, capsys):
    bad = tmp_path / "assets.yml"
    bad.write_text("nope: 1", encoding="utf-8")
    assert main(["inventory", "--assets", str(bad)]) == 1
    assert "error:" in capsys.readouterr().err


def test_missing_input_file_is_a_usage_error(tmp_path):
    with pytest.raises(SystemExit) as exit_info:
        main(["parse", str(tmp_path / "nothing.log")])
    assert exit_info.value.code == 2
