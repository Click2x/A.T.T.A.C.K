"""HTTPS download helper that survives machines with an incomplete/odd certificate store.

Verification is NEVER disabled. We try, in order: Python default, the OS trust store (truststore),
then the certifi bundle. If all fail we raise NetError with plain-language causes.
"""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from attack.core.log import log


class NetError(RuntimeError):
    pass


def _contexts():
    yield "default", ssl.create_default_context()
    try:
        import truststore
        yield "os-trust-store", truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # noqa: BLE001
        pass
    try:
        import certifi
        yield "certifi", ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001
        pass


def _is_cert_error(e: Exception) -> bool:
    reason = getattr(e, "reason", e)
    return isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(e)


def https_get(url: str, timeout: int = 120, headers: dict | None = None) -> bytes:
    if not url.startswith("https://"):
        raise NetError(f"refusing non-https url: {url}")
    last: Exception | None = None
    for name, ctx in _contexts():
        try:
            req = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.read()
        except (urllib.error.URLError, ssl.SSLError, OSError) as e:
            last = e
            if not _is_cert_error(e):
                break
            log.warning("TLS verify failed using %s: %s", name, e)
    if last is not None and _is_cert_error(last):
        raise NetError(
            "Your computer does not trust the certificate presented by the download server "
            f"({url.split('/')[2]}). Common causes: antivirus/firewall 'HTTPS scanning' or a "
            "work/school proxy (turn that feature off for this download, or use another network); "
            "wrong date/time on the PC; or a very old Windows needing updates. ATTACK will not "
            "bypass certificate checks. Workaround: download platform-tools in your browser from "
            "https://developer.android.com/tools/releases/platform-tools and run "
            "`attack doctor --install-from <path-to-zip>`.") from last
    raise NetError(f"Download failed: {last}") from last
