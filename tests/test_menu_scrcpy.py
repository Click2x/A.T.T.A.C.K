from typer.testing import CliRunner

from attack.cli import app
from attack.plugins import menu, scrcpy


def test_menu_dispatches_and_quits():
    calls, answers = [], iter(["1", "x", "c", "hunt list", "q"])
    menu.run_menu(calls.append, ask=lambda _: next(answers))
    assert calls == [["doctor"], ["hunt", "list"]]


def test_menu_ends_on_eof():
    def boom(_):
        raise EOFError
    menu.run_menu(lambda a: None, ask=boom)


def test_no_args_non_tty_shows_help():
    r = CliRunner().invoke(app, [])
    assert "Usage" in r.output and "menu" in r.output


def test_scrcpy_argv_and_hint():
    assert scrcpy.build_argv("scrcpy", "S1", ["--no-control"]) == ["scrcpy", "-s", "S1", "--no-control"]
    assert "winget" in scrcpy.install_hint("win32") and "brew" in scrcpy.install_hint("darwin")


def test_scrcpy_missing_exits_2(monkeypatch):
    monkeypatch.setattr(scrcpy, "find_scrcpy", lambda: None)
    r = CliRunner().invoke(app, ["scrcpy"])
    assert r.exit_code == 2 and "not found" in r.output
