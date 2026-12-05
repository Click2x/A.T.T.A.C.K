from datetime import datetime

from attack.plugins import hunt as h

FOCUS = "  mCurrentFocus=Window{4a2b1c u0 com.evil.ads/com.evil.ads.PopupActivity}\n"
PKGDUMP = """Packages:
  Package [com.evil.ads] (abc):
    codePath=/system/priv-app/EvilAds
    flags=[ SYSTEM HAS_CODE ]
    firstInstallTime=2026-09-04 10:00:00
    lastUpdateTime=2026-12-01 10:00:00
    installerPackageName=null
    requested permissions:
      android.permission.REQUEST_INSTALL_PACKAGES
      android.permission.RECEIVE_BOOT_COMPLETED
  Package [com.side.app] (def):
    codePath=/data/app/side
    flags=[ HAS_CODE ]
    firstInstallTime=2026-12-03 10:00:00
    lastUpdateTime=2026-12-03 10:00:00
    installerPackageName=null
  Package [com.android.settings] (ghi):
    codePath=/system/priv-app/Settings
    flags=[ SYSTEM ]
    firstInstallTime=2026-09-04 10:00:00
    lastUpdateTime=2026-09-04 10:00:00
"""


def test_parse_focus():
    assert h.parse_focus(FOCUS) == ("com.evil.ads", "com.evil.ads.PopupActivity")
    assert h.parse_focus("mFocusedApp=ActivityRecord{1 u0 com.x/.Main t5}") == ("com.x", ".Main")
    assert h.parse_focus("nothing") is None


def test_parsers():
    assert h.parse_components("com.a/com.a.S:com.b/.T") == {"com.a", "com.b"}
    assert h.parse_components("null") == set()
    assert h.parse_appops("No operations.") == set()
    assert h.parse_appops("com.a\ncom.b\n") == {"com.a", "com.b"}
    dump = ("Enabled Device Admins (userId=0):\n  Admin ComponentInfo{com.mdm/com.mdm.Rcv}:\n"
            "    uid=1\nSomething else\n")
    assert h.parse_device_admins(dump) == {"com.mdm"}
    m = h.parse_package_dump(PKGDUMP)
    assert m["com.evil.ads"].system and m["com.evil.ads"].installer is None
    assert "android.permission.REQUEST_INSTALL_PACKAGES" in m["com.evil.ads"].perms
    assert not m["com.side.app"].system


def test_audit_ranks_system_dropper_first(adb, fake):
    fake.on("pm list packages -s", "package:com.evil.ads\npackage:com.android.settings\n")
    fake.on("pm list packages", "package:com.evil.ads\npackage:com.android.settings\npackage:com.side.app\n")
    fake.on("SYSTEM_ALERT_WINDOW allow", "com.evil.ads\n")
    fake.on("REQUEST_INSTALL_PACKAGES allow", "No operations.\n")
    fake.on("enabled_accessibility_services", "com.side.app/com.side.Acc\n")
    fake.on("enabled_notification_listeners", "null\n")
    fake.on("query-activities", "  com.android.settings/.Settings\n")
    fake.on("dumpsys package packages", PKGDUMP)
    res = h.audit(adb, days=14, sightings={"com.evil.ads"}, now=datetime(2026, 12, 5))
    top = res[0]
    assert top.package == "com.evil.ads"
    assert {"overlay", "foreground_sighting"} <= set(top.signals)
    assert any(s.startswith("perm:REQUEST_INSTALL") for s in top.signals)
    side = next(x for x in res if x.package == "com.side.app")
    assert "accessibility" in side.signals and "no_launcher" in side.signals
    assert not any(x.package == "com.android.settings" for x in res)


RECV = """Receiver Resolver Table:
  Non-Data Actions:
      android.intent.action.BOOT_COMPLETED:
        1a2b3c com.evil.ads/.BootReceiver filter 4d5e6f
          Action: "android.intent.action.BOOT_COMPLETED"
          Action: "android.intent.action.USER_PRESENT"
        7a8b9c com.evil.ads/.InstallWatcher filter 0a1b2c
          Action: "android.intent.action.PACKAGE_ADDED"
          Action: "com.vendor.custom.ACTION"
      android.intent.action.SCREEN_ON:
        aaaaaa com.other.app/.Boring filter bbbbbb
          Action: "com.other.app.PING"
Service Resolver Table:
  Non-Data Actions:
      x:
        1a2b3c com.evil.ads/.Svc filter 4d5e6f
          Action: "android.intent.action.SCREEN_ON"
"""


def test_parse_receiver_actions_only_reads_receiver_table():
    comps = h.parse_receiver_actions(RECV)
    assert comps["com.evil.ads/.BootReceiver"] == {"android.intent.action.BOOT_COMPLETED",
                                                   "android.intent.action.USER_PRESENT"}
    assert "com.evil.ads/.Svc" not in comps  # service table ignored
    assert comps["com.other.app/.Boring"] == {"com.other.app.PING"}
    labels = dict(h.receiver_signals(RECV))
    assert labels["receiver:watches_installs"] == 2.0 and labels["receiver:fires_on_unlock"] == 1.5
    assert h.receiver_signals("") == []


def test_audit_deep_adds_receiver_signals_and_combo(adb, fake):
    fake.on("pm list packages -s", "package:com.evil.ads\n")
    fake.on("pm list packages", "package:com.evil.ads\npackage:com.side.app\n")
    fake.on("SYSTEM_ALERT_WINDOW allow", "com.evil.ads\n")
    fake.on("dumpsys package packages", PKGDUMP)
    fake.on("dumpsys package com.evil.ads", RECV)
    res = h.audit(adb, now=datetime(2026, 12, 5), deep=True)
    top = next(r for r in res if r.package == "com.evil.ads")
    assert "receiver:watches_installs" in top.signals and "overlay_plus_wake_trigger" in top.signals
    off = h.audit(adb, now=datetime(2026, 12, 5), deep=False)
    assert not any("receiver:" in s for r in off for s in r.signals)


def test_query_receivers_second_source(adb, fake):
    fake.on("query-receivers --brief -a android.intent.action.USER_PRESENT",
            "2 receivers found:\n  com.evil.ads/.Unlock\n  com.other.app/.X\n")
    fake.on("query-receivers --brief -a android.intent.action.PACKAGE_ADDED",
            "  com.evil.ads/.InstallWatcher\n")
    m = h.query_receivers(adb)
    assert m["com.evil.ads"] == {"android.intent.action.USER_PRESENT",
                                 "android.intent.action.PACKAGE_ADDED"}
    assert "com.other.app" in m


def test_audit_deep_uses_query_receivers_when_dumpsys_has_no_table(adb, fake):
    fake.on("pm list packages -s", "package:com.evil.ads\n")
    fake.on("pm list packages", "package:com.evil.ads\npackage:com.side.app\n")
    fake.on("SYSTEM_ALERT_WINDOW allow", "com.evil.ads\n")
    fake.on("dumpsys package packages", PKGDUMP)
    fake.on("query-receivers --brief -a android.intent.action.USER_PRESENT", "  com.evil.ads/.Unlock\n")
    res = h.audit(adb, now=datetime(2026, 12, 5))
    top = next(r for r in res if r.package == "com.evil.ads")
    assert "receiver:fires_on_unlock" in top.signals and "overlay_plus_wake_trigger" in top.signals
