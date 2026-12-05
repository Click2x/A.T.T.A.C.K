import hashlib
import zipfile

import pytest
import yaml

from attack.adb.client import AdbClient
from attack.plugins import deploy as d


def sha(b): return hashlib.sha256(b).hexdigest()


def write_manifest(tmp_path, apk_bytes=b"APK", **extra):
    (tmp_path / "a.apk").write_bytes(apk_bytes)
    doc = {"name": "t", "apps": [{"file": "a.apk", "sha256": sha(b"APK"), "package": "com.x.app",
                                  "version": "1.0", "grant": ["android.permission.CAMERA"]}], **extra}
    p = tmp_path / "m.yaml"
    p.write_text(yaml.safe_dump(doc))
    return p


def test_load_and_validate(tmp_path):
    m = d.load_manifest(write_manifest(tmp_path, launcher="com.x.app/.Main",
                                       settings={"global": {"stay_on_while_plugged_in": 3}}))
    assert m.apps[0].package == "com.x.app" and m.settings["global"]["stay_on_while_plugged_in"] == "3"
    assert d.verify_files(m) == []


@pytest.mark.parametrize("bad", [
    {"shell": "rm -rf /"},
    {"apps": [{"file": "a.apk", "sha256": "xyz"}]},
    {"apps": [{"file": "a.apk", "sha256": "0" * 64, "package": "x; reboot"}]},
    {"launcher": "a b"},
    {"settings": {"bogus": {"k": "v"}}},
    {"settings": {"global": {"k;reboot": "v"}}},
    {"wifi": {"ssid": "x", "password": "plain"}},
    {"disable": ["bad name"]},
])
def test_rejects_bad_manifests(tmp_path, bad):
    p = tmp_path / "m.yaml"
    p.write_text(yaml.safe_dump(bad))
    with pytest.raises(d.ManifestError):
        d.load_manifest(p)


def test_checksum_mismatch_detected(tmp_path):
    m = d.load_manifest(write_manifest(tmp_path, apk_bytes=b"TAMPERED"))
    assert "mismatch" in d.verify_files(m)[0]


def test_expand_apks_filters_other_abis(tmp_path):
    z = tmp_path / "x.apks"
    with zipfile.ZipFile(z, "w") as zf:
        for n in ("base.apk", "split_config.arm64_v8a.apk", "split_config.x86_64.apk",
                  "split_config.en.apk", "readme.txt"):
            zf.writestr(n, "x")
    out = d.expand_apks(z, "arm64-v8a", tmp_path / "o") if (tmp_path / "o").mkdir() is None else None
    names = [p.name for p in out]
    assert names[0] == "base.apk" and "split_config.x86_64.apk" not in names
    assert "split_config.arm64_v8a.apk" in names and "split_config.en.apk" in names


def make_fake(fake, ok_install=True):
    fake.on("getprop ro.product.cpu.abi", "arm64-v8a\n")
    fake.on("install -r", "Success\n" if ok_install else "Failure [INSTALL_FAILED]\n", code=0 if ok_install else 1)
    fake.on("pm path com.x.app", "package:/data/app/x/base.apk\n")
    fake.on("dumpsys package com.x.app", "versionName=1.0\nflags=[ HAS_CODE ]\n    runtime permissions:\n      android.permission.CAMERA: granted=true\n")
    fake.on("settings get global stay_on_while_plugged_in", "3\n")
    fake.on("resolve-activity", "priority=0\ncom.x.app/.Main\n")


def test_deploy_full_flow_and_verify(tmp_path, fake):
    m = d.load_manifest(write_manifest(tmp_path, launcher="com.x.app/.Main",
                                       settings={"global": {"stay_on_while_plugged_in": "3"}}))
    make_fake(fake)
    rep = d.deploy_device(AdbClient(fake, "adb", "S1"), m)
    assert rep.ok, rep.steps
    assert fake.called("pm grant com.x.app android.permission.CAMERA")
    assert fake.called("settings put global stay_on_while_plugged_in 3")
    assert fake.called("set-home-activity com.x.app/.Main")


def test_failed_install_reported(tmp_path, fake):
    m = d.load_manifest(write_manifest(tmp_path))
    make_fake(fake, ok_install=False)
    rep = d.deploy_device(AdbClient(fake, "adb", "S1"), m)
    assert not rep.ok and any(n.startswith("install") and not ok for n, ok, _ in rep.steps)


def test_dry_run_changes_nothing(tmp_path, fake):
    m = d.load_manifest(write_manifest(tmp_path, disable=["com.bad.pkg"]))
    rep = d.deploy_device(AdbClient(fake, "adb", "S1"), m, dry_run=True)
    assert rep.ok and not fake.calls


def test_wifi_password_from_env_never_from_file(tmp_path, fake):
    m = d.load_manifest(write_manifest(tmp_path, wifi={"ssid": "Clinic WiFi", "security": "wpa2",
                                                       "password_env": "WP"}))
    make_fake(fake)
    rep = d.deploy_device(AdbClient(fake, "adb", "S1"), m, env={})
    assert any("wifi" in n and not ok for n, ok, _ in rep.steps)  # missing env var -> fail, not silent
    fake.calls.clear()
    d.deploy_device(AdbClient(fake, "adb", "S1"), m, env={"WP": "p@ss word"})
    assert fake.called("connect-network 'Clinic WiFi' wpa2 'p@ss word'")


def test_disable_is_journaled(tmp_path, fake):
    from attack.core import journal
    m = d.load_manifest(write_manifest(tmp_path, disable=["com.bad.pkg"]))
    make_fake(fake)
    fake.on("pm disable-user --user 0 com.bad.pkg", "Package com.bad.pkg new state: disabled-user\n")
    fake.on("pm list packages -d", "package:com.bad.pkg\n")
    d.deploy_device(AdbClient(fake, "adb", "S9"), m)
    assert [e["package"] for e in journal.active("S9")] == ["com.bad.pkg"]


def test_fleet_runs_each_serial(tmp_path, fake):
    m = d.load_manifest(write_manifest(tmp_path))
    make_fake(fake)
    reps = d.run_fleet(AdbClient(fake), ["A", "B", "C"], m, dry_run=False, workers=3)
    assert [r.serial for r in reps] == ["A", "B", "C"] and all(r.ok for r in reps)
