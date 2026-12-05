import hashlib

import pytest

from attack.bootstrap import platform_tools as pt

XML = """<sdk:sdk-repository xmlns:sdk="http://schemas.android.com/sdk/android/repo/repository2/03">
<remotePackage path="platform-tools"><revision><major>35</major><minor>0</minor><micro>2</micro></revision>
<archives>
<archive><complete><size>1</size><checksum type="sha1">AAA</checksum><url>platform-tools_r35.0.2-linux.zip</url></complete><host-os>linux</host-os></archive>
<archive><complete><size>1</size><checksum type="sha1">BBB</checksum><url>platform-tools_r35.0.2-win.zip</url></complete><host-os>windows</host-os></archive>
</archives></remotePackage></sdk:sdk-repository>"""


def test_manifest_picks_os():
    a = pt.parse_manifest(XML, "windows")
    assert a.url.endswith("-win.zip") and a.checksum == "bbb" and a.algo == "sha1"
    assert a.revision == "35.0.2"
    with pytest.raises(RuntimeError):
        pt.parse_manifest(XML, "macosx")


def test_verify(tmp_path):
    f = tmp_path / "x.zip"
    f.write_bytes(b"hello")
    pt.verify(f, hashlib.sha1(b"hello").hexdigest(), "sha1")
    with pytest.raises(pt.ChecksumError):
        pt.verify(f, "0" * 40, "sha1")
