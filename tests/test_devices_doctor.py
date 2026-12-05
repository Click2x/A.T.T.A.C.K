from attack.adb.client import AdbClient
from attack.adb.devices import parse_devices, pick_device
from attack.plugins.doctor import diagnose

OUT = """List of devices attached
R58M123ABC             device usb:1-1 product:x model:Tab_C30 device:c30 transport_id:1
192.168.1.20:5555      offline transport_id:2
0123456789             unauthorized usb:1-2 transport_id:3
HT1             no permissions (user in plugdev group; are your udev rules wrong?); see [http://developer.android.com/tools/device.html]
"""


def test_parse():
    d = parse_devices(OUT)
    assert [x.state for x in d] == ["device", "offline", "unauthorized", "no permissions"]
    assert d[0].info["model"] == "Tab_C30" and d[0].usable
    assert d[1].wireless and not d[0].wireless


def test_diagnose_no_adb(fake):
    fake.on("version", "", code=127, err="not found")
    f = diagnose(AdbClient(fake))
    assert f[0].level == "fail" and "--install" in f[0].fix


def test_diagnose_no_devices_mentions_cable(fake):
    fake.on("version", "Android Debug Bridge version 1.0.41\n")
    fake.on("devices", "List of devices attached\n")
    f = diagnose(AdbClient(fake))
    assert any("cable" in x.fix.lower() for x in f)


def test_diagnose_unauthorized_and_multi(fake):
    fake.on("version", "Android Debug Bridge version 1.0.41\n")
    fake.on("devices", OUT)
    f = diagnose(AdbClient(fake))
    assert any("unauthorized" in x.title and "Allow" in x.fix for x in f)


def test_pick_device_multi_refuses(fake):
    fake.on("devices", "List of devices attached\nA\tdevice\nB\tdevice\n")
    try:
        pick_device(AdbClient(fake), None)
        raise AssertionError
    except ValueError as e:
        assert "--serial" in str(e)
    assert pick_device(AdbClient(fake), "B").serial == "B"


def test_connect_normalise_and_failure(fake):
    from typer.testing import CliRunner

    from attack.cli import app
    from attack.plugins.connect import normalise
    assert normalise("10.0.0.5") == "10.0.0.5:5555" and normalise("10.0.0.5:37000") == "10.0.0.5:37000"
    r = CliRunner().invoke(app, ["wifi", "connect", "203.0.113.9"])  # no adb on CI -> fails cleanly
    assert r.exit_code == 1


def test_adb_passthrough_without_adb(monkeypatch):
    from typer.testing import CliRunner

    from attack.cli import app
    from attack.plugins import adbpass
    monkeypatch.setattr(adbpass.pt, "find_adb", lambda: None)
    r = CliRunner().invoke(app, ["adb", "shell", "ls"])
    assert r.exit_code == 1 and "not installed" in r.output


def test_adb_passthrough_forwards_args(monkeypatch):
    from typer.testing import CliRunner

    from attack.cli import app
    from attack.plugins import adbpass
    seen = []
    monkeypatch.setattr(adbpass.pt, "find_adb", lambda: "/x/adb")
    monkeypatch.setattr(adbpass.subprocess, "call", lambda a: seen.append(a) or 0)
    r = CliRunner().invoke(app, ["adb", "shell", "pm", "list", "packages", "-d"])
    assert r.exit_code == 0 and seen == [["/x/adb", "shell", "pm", "list", "packages", "-d"]]


def test_version_flag_prints_only_version():
    from typer.testing import CliRunner

    from attack import __version__
    from attack.cli import app
    r = CliRunner().invoke(app, ["--version"])
    assert r.exit_code == 0 and r.output.strip() == __version__
