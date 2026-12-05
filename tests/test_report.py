import csv
import io
import json

from typer.testing import CliRunner

from attack.cli import app
from attack.plugins import huntlist as hl
from attack.plugins import report as r


def profile(serial="S1", model="Tab", user=("com.a",), system=("android",), disabled=(), patch="2026-09-01",
            build="B1", su=False):
    return {"serial": serial, "scanned_at": "2026-12-05T10:00:00", "bootloader": "locked",
            "root": {"adb_root": False, "su_binary": su},
            "props": {"manufacturer": "ACME", "model": model, "android_version": "15", "sdk": "35",
                      "security_patch": patch, "build_id": build, "verified_boot": "green",
                      "flash_locked": "1"},
            "packages": {"system": list(system), "user": list(user), "disabled": list(disabled)}}


def test_row_counts_and_huntlist_alerts():
    ents = hl.parse("entries:\n  - {package: com.bad, verdict: suspect}\n"
                    "  - {package: com.maybe, verdict: watch}\n", "t")
    row = r.row_from_profile(profile(user=("com.bad", "com.maybe", "com.ok")), ents)
    assert row["user_pkgs"] == 3 and row["huntlist_suspect"] == 1 and row["huntlist_watch"] == 1


def test_csv_neutralises_formulas_and_roundtrips():
    row = r.row_from_profile(profile(model='=HYPERLINK("http://evil","x")'), [])
    text = r.to_csv([row])
    parsed = list(csv.DictReader(io.StringIO(text)))[0]
    assert parsed["model"].startswith("'=") and parsed["serial"] == "S1"


def test_html_escapes_device_strings():
    row = r.row_from_profile(profile(model="<script>alert(1)</script>"), [])
    out = r.to_html([row])
    assert "<script>alert(1)</script>" not in out and "&lt;script&gt;" in out


def test_json_shape():
    d = json.loads(r.to_json([r.row_from_profile(profile(), [])]))
    assert d["devices"][0]["model"] == "Tab"


def test_diff_identical_and_changes():
    g = profile()
    assert r.diff_profiles(g, profile(serial="OTHER")).empty  # serial/scanned_at ignored
    cur = profile(user=("com.a", "com.adware"), system=(), patch="2025-01-01", disabled=("com.a",), su=True)
    d = r.diff_profiles(g, cur)
    assert d.extra_pkgs == ["com.adware"] and d.missing_pkgs == ["android"]
    assert ("security_patch", "2026-09-01", "2025-01-01") in d.prop_changes
    assert ("su_binary", "False", "True") in d.prop_changes and d.newly_disabled == ["com.a"]
    assert r.diff_profiles(g, cur, user_only=True).missing_pkgs == []


def test_cli_inventory_and_diff_from_profiles(tmp_path):
    from attack.plugins.scan import save_profile
    save_profile(profile("A"))
    save_profile(profile("B", user=("com.a", "com.adware")))
    out = tmp_path / "rep"
    res = CliRunner().invoke(app, ["report", "inventory", "--from-profiles", "--out", str(out),
                                   "--format", "csv", "--format", "html"])
    assert res.exit_code == 0, res.output
    assert len(list(out.glob("*.csv"))) == 1 and len(list(out.glob("*.html"))) == 1
    g = tmp_path / "g.json"
    g.write_text(json.dumps(profile("GOLD")))
    res = CliRunner().invoke(app, ["report", "golden", "ward", "--from-profile", str(g)])
    assert res.exit_code == 0
    res = CliRunner().invoke(app, ["report", "diff", "ward", "--from-profiles", "--serial", "A"])
    assert res.exit_code == 0 and "identical" in res.output
    res = CliRunner().invoke(app, ["report", "diff", "ward", "--from-profiles", "--serial", "B"])
    assert res.exit_code == 1 and "com.adware" in res.output


def test_missing_golden_is_clean_error():
    res = CliRunner().invoke(app, ["report", "diff", "nope", "--from-profiles"])
    assert res.exit_code != 0
