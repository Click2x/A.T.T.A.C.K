import json

from attack.adb.client import AdbClient
from attack.bootstrap import usbscan as u
from attack.plugins.doctor import diagnose

WIN_OK = json.dumps([
    {"FriendlyName": "Intel(R) USB 3.0 eXtensible Host Controller", "Class": "USB", "Status": "OK",
     "InstanceId": "USB\\ROOT_HUB30\\4&1", "Problem": "CM_PROB_NONE"},
    {"FriendlyName": "C30", "Class": "WPD", "Status": "OK",
     "InstanceId": "USB\\VID_1782&PID_4D00\\0123", "Problem": "CM_PROB_NONE"}])
WIN_NODRV = json.dumps({"FriendlyName": "Unknown USB Device", "Class": "", "Status": "Error",
                        "InstanceId": "USB\\VID_1782&PID_4D00\\0123", "Problem": "CM_PROB_FAILED_INSTALL"})
WIN_ADB = json.dumps([{"FriendlyName": "Android ADB Interface", "Class": "AndroidUsbDeviceClass",
                       "Status": "OK", "InstanceId": "USB\\VID_1782&PID_4D00&MI_01\\1",
                       "Problem": "CM_PROB_NONE"}])
LSUSB = ("Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n"
         "Bus 001 Device 004: ID 1782:4d00 Spreadtrum Communications Inc.\n")


def test_parse_windows_single_object_and_list():
    assert len(u.parse_windows(WIN_OK)) == 2
    d = u.parse_windows(WIN_NODRV)[0]
    assert d.vid == "1782" and d.pid == "4d00" and d.has_problem and d.android_like
    assert u.parse_windows("") == []


def test_parse_lsusb_skips_root_hub():
    d = u.parse_lsusb(LSUSB)
    assert len(d) == 1 and d[0].vid == "1782" and d[0].android_like


def test_analyze_no_android_device_means_cable():
    res = u.analyze(u.parse_windows(json.dumps([{"FriendlyName": "Hub", "Class": "USB",
                                                 "Status": "OK", "InstanceId": "USB\\ROOT_HUB30\\1"}])))
    assert res[0][0] == "fail" and "charge-only" in res[0][2]


def test_analyze_driver_problem_mentions_unisoc():
    res = u.analyze(u.parse_windows(WIN_NODRV))
    assert res[0][0] == "fail" and "Unisoc" in res[0][2] and "VID_1782" in res[0][1]


def test_analyze_mtp_only_means_debugging_off():
    res = u.analyze(u.parse_windows(WIN_OK))
    assert res[0][0] == "warn" and "USB debugging" in res[0][2]


def test_analyze_adb_interface_but_no_device():
    res = u.analyze(u.parse_windows(WIN_ADB))
    assert "kill-server" in res[0][2]


def test_scan_uses_powershell_on_windows(fake):
    fake.on("powershell", WIN_OK)
    assert len(u.scan(fake, "win32")) == 2
    fake2 = type(fake)()
    fake2.on("lsusb", LSUSB)
    assert len(u.scan(fake2, "linux")) == 1
    assert u.scan(fake, "darwin") is None


def test_doctor_uses_usb_analysis_when_no_devices(fake):
    fake.on("version", "Android Debug Bridge version 1.0.41\n")
    fake.on("devices", "List of devices attached\n")
    f = diagnose(AdbClient(fake), usb=u.parse_windows(WIN_NODRV))
    assert any("Driver problem" in x.title for x in f)
    f2 = diagnose(AdbClient(fake), usb=[])
    assert any("charge-only" in x.fix for x in f2)
