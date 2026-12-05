import pytest

from attack.adb.client import AdbClient, Result


class FakeRunner:
    """Maps a substring of the joined argv to a canned Result. First registered match wins."""

    def __init__(self):
        self.rules: list[tuple[str, Result]] = []
        self.calls: list[list[str]] = []

    def on(self, needle: str, out: str = "", code: int = 0, err: str = ""):
        self.rules.append((needle, Result(code, out, err)))
        return self

    def run(self, argv, timeout=None):
        self.calls.append(argv)
        line = " ".join(argv)
        for needle, res in self.rules:
            if needle in line:
                return res
        return Result(0, "", "")

    def called(self, needle: str) -> bool:
        return any(needle in " ".join(c) for c in self.calls)


@pytest.fixture
def fake():
    return FakeRunner()


@pytest.fixture
def adb(fake):
    return AdbClient(fake, "adb", "SER1")


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("ATTACK_DATA", str(tmp_path / "data"))
