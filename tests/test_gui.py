import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from attack.gui import server as g


def test_mutating_actions_need_confirmation():
    with pytest.raises(g.BadRequest):
        g.build_argv("debloat_apply", {"packages": "com.x"})
    assert g.build_argv("debloat_apply", {"packages": "com.x"}, True)[:3] == ["debloat", "apply", "--yes"]


def test_preview_is_always_dry_run():
    assert "--dry-run" in g.build_argv("debloat_preview", {"packages": ["com.a.b"]})
    assert "--dry-run" in g.build_argv("backup_preview", {})
    assert "--dry-run" in g.build_argv("undo_preview", {})


@pytest.mark.parametrize("bad", ["a; rm -rf /", "$(id)", "a b|c", "", "x" * 300, "../x"])
def test_package_names_are_validated(bad):
    with pytest.raises(g.BadRequest):
        g.build_argv("debloat_preview", {"packages": [bad]})


def test_unknown_action_and_bad_serial_and_mode():
    for action, params in (("rm", {}), ("scan", {"serial": "x; y"}),
                           ("debloat_preview", {"packages": "com.a", "mode": "wipe"})):
        with pytest.raises(g.BadRequest):
            g.build_argv(action, params)


@pytest.fixture
def live():
    token = "tok"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), g.make_handler(token, 0))
    port = srv.server_address[1]
    g.make_handler  # noqa: B018
    # handler checks Host against the port it was built with, so rebuild with the real one
    srv.RequestHandlerClass = g.make_handler(token, port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield port, token
    srv.shutdown()


def _req(port, path, token=None, body=None, host=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(body).encode() if body else None)
    if token:
        r.add_header("X-Token", token)
    if host:
        r.add_header("Host", host)
    return urllib.request.urlopen(r)


def test_api_needs_token_and_good_host(live):
    port, tok = live
    with pytest.raises(urllib.error.HTTPError) as e:
        _req(port, "/api/state")
    assert e.value.code == 401
    with pytest.raises(urllib.error.HTTPError) as e:
        _req(port, "/api/state", tok, host="evil.example")
    assert e.value.code == 403
    assert b"tok" in _req(port, "/").read()  # token only embedded in the page


def test_run_job_end_to_end(live):
    port, tok = live
    r = json.load(_req(port, "/api/run", tok, {"action": "hunt_list", "params": {}}))
    for _ in range(100):
        j = json.load(_req(port, f"/api/job/{r['job']}", tok))
        if j["done"]:
            break
        time.sleep(0.1)
    assert j["done"] and j["code"] == 0 and j["out"].strip()
    with pytest.raises(urllib.error.HTTPError) as e:
        _req(port, "/api/run", tok, {"action": "debloat_apply", "params": {"packages": "com.a"}})
    assert e.value.code == 400


def test_lookup_returns_huntlist_verdict():
    out = g.lookup(["com.incar.update", "com.not.listed"])
    assert out["com.incar.update"]["verdict"] in ("suspect", "watch")
    assert "com.not.listed" not in out
