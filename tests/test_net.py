import ssl
import urllib.error

import pytest

from attack.core import net


class _Resp:
    def __init__(self, b): self.b = b
    def read(self): return self.b
    def __enter__(self): return self
    def __exit__(self, *a): return False


def _cert_err():
    return urllib.error.URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))


def test_falls_back_to_next_trust_source(monkeypatch):
    calls = []

    def fake(req, timeout, context):
        calls.append(context)
        if len(calls) == 1:
            raise _cert_err()
        return _Resp(b"ok")
    monkeypatch.setattr(net.urllib.request, "urlopen", fake)
    assert net.https_get("https://dl.google.com/x") == b"ok" and len(calls) >= 2


def test_all_fail_gives_plain_message_and_never_disables_verify(monkeypatch):
    seen = []

    def fake(req, timeout, context):
        seen.append(context.verify_mode)
        raise _cert_err()
    monkeypatch.setattr(net.urllib.request, "urlopen", fake)
    with pytest.raises(net.NetError) as e:
        net.https_get("https://dl.google.com/x")
    assert "antivirus" in str(e.value) and "--install-from" in str(e.value)
    assert all(m == ssl.CERT_REQUIRED for m in seen)


def test_refuses_http():
    with pytest.raises(net.NetError):
        net.https_get("http://example.com")
