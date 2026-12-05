import json

from attack.plugins import backup as b

DUMP_OK = """    versionCode=12 minSdk=21 targetSdk=29
    versionName=1.2
    flags=[ HAS_CODE ALLOW_BACKUP ]
    requested permissions:
      android.permission.INTERNET
    install permissions:
      android.permission.INTERNET: granted=true
    runtime permissions:
      android.permission.CAMERA: granted=true
      android.permission.READ_CONTACTS: granted=false
"""
DUMP_NEW = DUMP_OK.replace("targetSdk=29", "targetSdk=34")
DUMP_OPT = DUMP_OK.replace(" ALLOW_BACKUP", "")


def test_parse_info_and_eligibility():
    i = b.parse_package_info(DUMP_OK)
    assert i["target_sdk"] == 29 and i["allow_backup"] and not i["debuggable"]
    assert "android.permission.CAMERA" in i["granted_permissions"]
    assert "READ_CONTACTS" not in " ".join(i["granted_permissions"])
    assert b.app_data_eligible(i)[0]
    assert "targetSdk" in b.app_data_eligible(b.parse_package_info(DUMP_NEW))[1]
    assert "opts out" in b.app_data_eligible(b.parse_package_info(DUMP_OPT))[1]
    dbg = b.parse_package_info(DUMP_NEW.replace("HAS_CODE", "DEBUGGABLE HAS_CODE"))
    assert b.app_data_eligible(dbg)[0]


def test_parse_pm_path():
    out = "package:/data/app/x/base.apk\npackage:/data/app/x/split_config.en.apk\n"
    assert len(b.parse_pm_path(out)) == 2


def test_create_backup_manifest_honest(adb, fake, tmp_path):
    fake.on("pm list packages -3", "package:com.a\npackage:com.b\n")
    fake.on("dumpsys package com.a", DUMP_OK)
    fake.on("dumpsys package com.b", DUMP_NEW)
    fake.on("pm path com.a", "package:/data/app/a/base.apk\npackage:/data/app/a/split_x.apk\n")
    fake.on("pm path com.b", "package:/data/app/b/base.apk\n")
    fake.on("settings list", "k=v\n")
    root = b.create_backup(adb, tmp_path, app_data=False)
    m = json.loads((root / "manifest.json").read_text())
    names = {x["item"] for x in m["skipped"]}
    assert {"wifi", "media", "contacts/sms/call_log", "app_data"} <= names
    pk = json.loads((root / "packages.json").read_text())
    assert pk["com.a"]["apk_paths"][1].endswith("split_x.apk")
    assert fake.called("pull /data/app/a/split_x.apk")


def test_personal_provider_denied_is_reported(adb, fake, tmp_path):
    fake.on("pm list packages", "")
    fake.on("content query --uri content://sms", "Error while accessing provider:sms\n", code=1)
    fake.on("content query", "Row: 0 _id=1\nRow: 1 _id=2\n")
    root = b.create_backup(adb, tmp_path, personal=True)
    m = json.loads((root / "manifest.json").read_text())
    assert any(s["item"] == "sms" for s in m["skipped"])
    assert any(s["item"] == "contacts" and s["rows"] == 2 for s in m["done"])
