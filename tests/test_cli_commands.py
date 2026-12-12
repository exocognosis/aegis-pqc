from aegis import cli


def test_commands_are_sorted_one_per_line_and_resolve():
    assert list(cli.COMMANDS) == sorted(cli.COMMANDS)
    for target in cli.COMMANDS.values():
        assert callable(cli._resolve(target))


def test_unknown_command_prints_usage(capsys):
    assert cli.main(["no-such-command"]) == 2
    assert "Usage:" in capsys.readouterr().out


def test_remediate_rollout_help_names_the_current_scope(capsys):
    """--rollout help says the scope decides, staged for Python signature policies in pilot-v6 (review M3)."""
    import pytest
    from aegis.cli import remediate_cmd
    with pytest.raises(SystemExit):
        remediate_cmd(["--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "pilot-v3" not in out
    assert "staged for Python signature policies in pilot-v6" in out
