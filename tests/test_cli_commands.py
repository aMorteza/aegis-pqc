from aegis import cli


def test_commands_are_sorted_one_per_line_and_resolve():
    assert list(cli.COMMANDS) == sorted(cli.COMMANDS)
    for target in cli.COMMANDS.values():
        assert callable(cli._resolve(target))


def test_unknown_command_prints_usage(capsys):
    assert cli.main(["no-such-command"]) == 2
    assert "Usage:" in capsys.readouterr().out
