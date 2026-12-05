import json

from attack.core import journal
from attack.plugins import debloat as d

LISTS = {
    "com.safe.app": {"tier": "safe", "description": ""},
    "com.adv.app": {"tier": "caution", "description": ""},
    "com.bad.app": {"tier": "unsafe", "description": ""},
}
INST = {"com.safe.app", "com.adv.app", "com.bad.app", "com.fb.a", "com.fb.b", "android",
        "com.android.systemui", "com.other"}


def test_select_tiers_and_patterns():
    assert d.select_packages(INST, tier="safe", lists=LISTS) == ["com.safe.app"]
    assert d.select_packages(INST, tier="caution", lists=LISTS) == ["com.adv.app", "com.safe.app"]
    assert d.select_packages(INST, patterns=["com.fb.*"]) == ["com.fb.a", "com.fb.b"]
    assert d.select_packages(INST, packages=["nope", "com.other"]) == ["com.other"]
    prof = {"packages": ["com.other"], "patterns": ["com.fb.*"]}
    assert len(d.select_packages(INST, profile=prof)) == 3


def test_never_touch():
    assert d.never_touch("android") and d.never_touch("com.android.providers.contacts")
    assert not d.never_touch("com.other")


def test_normalise_uad():
    n = d.normalise_uad({"a": {"removal": "Recommended", "description": "x"},
                         "b": {"removal": "Expert"}, "c": {"removal": "Unsafe"}, "d": {}})
    assert [n[k]["tier"] for k in "abcd"] == ["safe", "caution", "unsafe", "unlisted"]


def test_remove_and_restore(adb, fake):
    fake.on("pm uninstall -k --user 0 com.x", "Success\n")
    ok, _ = d.remove(adb, "com.x", "uninstall")
    assert ok and fake.called("pm uninstall -k --user 0 com.x")
    fake.on("cmd package install-existing --user 0 com.x", "Package com.x installed for user: 0\n")
    assert d.restore_pkg(adb, "com.x", "uninstall_user0")[0]


def test_restore_fallback_when_cmd_unknown(adb, fake):
    fake.on("cmd package install-existing", "Unknown command: install-existing\n")
    fake.on("pm install-existing --user 0 com.x", "Package com.x installed for user: 0\n")
    assert d.restore_pkg(adb, "com.x", "uninstall_user0")[0]
    assert fake.called("pm install-existing")


def test_disable_enable(adb, fake):
    fake.on("pm disable-user", "Package com.x new state: disabled-user\n")
    assert d.remove(adb, "com.x", "disable")[0]
    fake.on("pm enable", "Package com.x new state: enabled\n")
    assert d.restore_pkg(adb, "com.x", "disable_user")[0]


def test_journal_roundtrip():
    journal.record("S", "uninstall_user0", "com.x")
    assert journal.active("S") == []  # pending only
    journal.mark("S", "com.x", "uninstall_user0", "applied")
    assert [e["package"] for e in journal.active("S")] == ["com.x"]
    journal.mark("S", "com.x", "uninstall_user0", "undone")
    assert journal.active("S") == []


def test_import_cli(tmp_path):
    from typer.testing import CliRunner

    from attack.cli import app
    f = tmp_path / "l.json"
    f.write_text(json.dumps({"a.b": {"removal": "Recommended", "description": "d"}}))
    r = CliRunner().invoke(app, ["debloat", "import", str(f)])
    assert r.exit_code == 0 and "Imported 1" in r.output
    assert d.load_lists()["a.b"]["tier"] == "safe"
