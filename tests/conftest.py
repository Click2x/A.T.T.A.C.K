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

    def on_file(self, needle: str, data: bytes, code: int = 0, err: str = ""):
        self.file_rules = getattr(self, "file_rules", [])
        self.file_rules.append((needle, data, Result(code, "", err)))
        return self

    def run_to_file(self, argv, path, timeout=None):
        self.calls.append(argv)
        line = " ".join(argv)
        for needle, data, res in getattr(self, "file_rules", []):
            if needle in line:
                open(path, "wb").write(data)
                return res
        open(path, "wb").write(b"")
        return Result(0, "", "")

    def run_with_stdin_file(self, argv, path, timeout=None):
        self.calls.append(argv)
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
