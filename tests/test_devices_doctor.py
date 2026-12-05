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
