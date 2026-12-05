from datetime import datetime

import pytest

from attack.plugins import hunt as h
from attack.plugins import huntlist as hl


def test_bundled_list_valid_and_has_c30_findings():
    e = hl.load(include_local=False)
    names = {x.package: x for x in e}
    assert names["com.incar.update"].verdict == "suspect"
    assert names["com.google.android.gms.supervision"].verdict == "benign"
    assert all(x.verdict in hl.VERDICTS for x in e)
    # honesty rule: anything not sourced must not claim high confidence unless it is well known
    assert all(x.confidence in hl.CONFIDENCE for x in e)


def test_validation_rejects_bad_entries():
    with pytest.raises(ValueError):
        hl.parse("entries:\n  - package: a.b\n    verdict: evil\n", "t")
    with pytest.raises(ValueError):
        hl.parse("entries:\n  - verdict: watch\n", "t")


def test_glob_and_local_overrides_bundled(tmp_path):
    hl.add_local("com.incar.*", "suspect", "medium", "mine")
    entries = hl.load()
    hits = dict((p, e) for p, e in hl.match({"com.incar.update", "x.y"}, entries))
    assert hits["com.incar.update"].verdict == "suspect" and hits["com.incar.update"].origin == "local"
    assert "x.y" not in hits


def test_import_names():
    n = hl.import_names("# report\ncom.bad.one,family\ncom.bad.two # note\nnot a package\n", "zscaler")
    assert n == 2
    assert {e.package for e in hl.load() if e.origin == "local"} == {"com.bad.one", "com.bad.two"}


def test_notify_exit_code(capsys):
    sus = [("com.bad", hl.Entry("com.bad", "suspect", "low", "bad"))]
    assert h.notify(sus) == 2
    assert h.notify([("a.b", hl.Entry("a.b", "watch"))]) == 0


def test_audit_applies_huntlist(adb, fake):
    fake.on("pm list packages -s", "package:com.incar.update\npackage:com.google.android.gms.supervision\n")
    fake.on("pm list packages", "package:com.incar.update\npackage:com.google.android.gms.supervision\npackage:com.bad.sdk\n")
    fake.on("enabled_accessibility_services", "null\n")
    fake.on("enabled_notification_listeners", "null\n")
    fake.on("device_policy", "Enabled Device Admins (userId=0):\n  Admin ComponentInfo{com.google.android.gms.supervision/x.Y}:\n    uid=1\n")
    entries = hl.parse("entries:\n  - {package: com.bad.sdk, verdict: suspect}\n", "t") + hl.load(False)
    res = h.audit(adb, now=datetime(2026, 12, 5), huntlist=entries)
    pk = [r.package for r in res]
    assert "com.google.android.gms.supervision" not in pk          # benign suppressed
    bad = next(r for r in res if r.package == "com.bad.sdk")
    assert bad.level == "HIGH"
    inc = next(r for r in res if r.package == "com.incar.update")
    assert any(s.startswith("huntlist:suspect") for s in inc.signals)
