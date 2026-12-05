"""Local web GUI. Binds 127.0.0.1 only, per-run token, fixed action whitelist.

Every action is the same CLI command you could type yourself; the GUI never builds raw shell.
Mutating actions are two-step: preview (--dry-run) first, apply only after an explicit click.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from attack import __version__

PKG = re.compile(r"^[A-Za-z0-9_.*]{1,200}$")
SERIAL = re.compile(r"^[A-Za-z0-9_.:\-]{1,100}$")
MODES = {"uninstall", "disable"}

JOBS: dict[str, dict] = {}
LOCK = threading.Lock()


class BadRequest(ValueError):
    pass


def _serial(p: dict) -> list[str]:
    s = p.get("serial")
    if not s:
        return []
    if not SERIAL.match(str(s)):
        raise BadRequest("bad serial")
    return ["-s", str(s)]


def _pkgs(p: dict) -> list[str]:
    pk = p.get("packages") or []
    if isinstance(pk, str):
        pk = pk.replace(",", " ").split()
    if not pk or not all(isinstance(x, str) and PKG.match(x) for x in pk):
        raise BadRequest("enter one or more package names")
    return [a for x in pk for a in ("-p", x)]


def _mode(p: dict) -> list[str]:
    m = p.get("mode", "disable")
    if m not in MODES:
        raise BadRequest("bad mode")
    return ["--mode", m]


def _backup_flags(p: dict) -> list[str]:
    f = []
    for key, flag in (("media", "--media"), ("personal", "--personal"),
                      ("app_data", "--app-data"), ("system", "--system")):
        if p.get(key):
            f.append(flag)
    return f


# action -> (builder, mutating?, long-running?)
ACTIONS = {
    "doctor": (lambda p: ["doctor"], False),
    "scan": (lambda p: ["scan", *_serial(p)], False),
    "hunt_audit": (lambda p: ["hunt", "audit", *_serial(p)], False),
    "hunt_check": (lambda p: ["hunt", "check", *_serial(p)], False),
    "hunt_watch": (lambda p: ["hunt", "watch", *_serial(p)], False),
    "hunt_list": (lambda p: ["hunt", "list"], False),
    "debloat_list": (lambda p: ["debloat", "list", *_serial(p)], False),
    "debloat_preview": (lambda p: ["debloat", "apply", "--dry-run", *_serial(p), *_pkgs(p), *_mode(p)], False),
    "debloat_apply": (lambda p: ["debloat", "apply", "--yes", *_serial(p), *_pkgs(p), *_mode(p)], True),
    "undo_preview": (lambda p: ["debloat", "undo", "--dry-run", *_serial(p), "--all"], False),
    "undo_apply": (lambda p: ["debloat", "undo", "--yes", *_serial(p), "--all"], True),
    "backup_preview": (lambda p: ["backup", "--dry-run", *_serial(p), *_backup_flags(p)], False),
    "backup_run": (lambda p: ["backup", "--yes", *_serial(p), *_backup_flags(p)], True),
    "report": (lambda p: ["report", "inventory", *_serial(p)], False),
}


def build_argv(action: str, params: dict, confirmed: bool = False) -> list[str]:
    if action not in ACTIONS:
        raise BadRequest("unknown action")
    builder, mutating = ACTIONS[action]
    if mutating and not confirmed:
        raise BadRequest("this action changes the device and needs confirmation")
    return builder(params or {})


def start_job(argv: list[str]) -> str:
    jid = secrets.token_hex(6)
    env = dict(os.environ, NO_COLOR="1", TERM="dumb", COLUMNS="110", PYTHONIOENCODING="utf-8",
               PYTHONUTF8="1")
    proc = subprocess.Popen([sys.executable, "-m", "attack", *argv], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
    job = {"id": jid, "out": "", "done": False, "code": None, "proc": proc, "argv": argv}
    with LOCK:
        JOBS[jid] = job

    def pump():
        for chunk in iter(lambda: proc.stdout.read1(4096), b""):
            with LOCK:
                job["out"] += chunk.decode("utf-8", "replace")
        code = proc.wait()
        with LOCK:
            job["code"], job["done"] = code, True

    threading.Thread(target=pump, daemon=True).start()
    return jid


def lookup(packages: list[str]) -> dict:
    """Huntlist verdict/summary for each package (for the live watch view)."""
    from attack.plugins import huntlist as hl
    entries = hl.load()
    out = {}
    for pkg, e in hl.match(set(packages), entries):
        out[pkg] = {"verdict": e.verdict, "confidence": e.confidence, "summary": e.summary}
    return out


def devices() -> list[dict]:
    from attack.adb.client import AdbClient
    from attack.adb.devices import EXPLAIN, list_devices
    from attack.bootstrap import platform_tools as pt
    exe = pt.find_adb()
    if not exe:
        return []
    out = []
    for d in list_devices(AdbClient(adb_path=exe)):
        out.append({"serial": d.serial, "state": d.state, "usable": d.usable,
                    "model": d.info.get("model", ""), "wireless": d.wireless,
                    "hint": "" if d.usable else EXPLAIN.get(d.state, "")})
    return out


def make_handler(token: str, port: int):
    html = resources.files("attack.gui").joinpath("index.html").read_text(encoding="utf-8")
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        server_version = "attack-gui"

        def log_message(self, *a):  # quiet
            pass

        def _send(self, code, body, ctype="application/json"):
            b = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b)

        def _ok(self) -> bool:
            if self.headers.get("Host") not in allowed_hosts:  # DNS-rebinding guard
                self._send(403, '{"error":"bad host"}')
                return False
            return True

        def _authed(self) -> bool:
            if not secrets.compare_digest(self.headers.get("X-Token", ""), token):
                self._send(401, '{"error":"bad token"}')
                return False
            return True

        def do_GET(self):
            if not self._ok():
                return
            path = self.path.split("?")[0]
            if path == "/":
                return self._send(200, html.replace("__TOKEN__", token).replace("__VERSION__", __version__),
                                  "text/html")
            if not self._authed():
                return
            if path == "/api/state":
                return self._send(200, json.dumps({"version": __version__, "devices": devices()}))
            if path.startswith("/api/job/"):
                with LOCK:
                    j = JOBS.get(path.rsplit("/", 1)[1])
                    if not j:
                        return self._send(404, '{"error":"no such job"}')
                    since = int(self.path.split("since=")[1]) if "since=" in self.path else 0
                    return self._send(200, json.dumps({"out": j["out"][since:], "len": len(j["out"]),
                                                       "done": j["done"], "code": j["code"]}))
            self._send(404, '{"error":"not found"}')

        def do_POST(self):
            if not self._ok() or not self._authed():
                return
            n = min(int(self.headers.get("Content-Length") or 0), 65536)
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, '{"error":"bad json"}')
            if self.path == "/api/run":
                try:
                    argv = build_argv(data.get("action", ""), data.get("params") or {},
                                      bool(data.get("confirmed")))
                except BadRequest as e:
                    return self._send(400, json.dumps({"error": str(e)}))
                return self._send(200, json.dumps({"job": start_job(argv), "cmd": "attack " + " ".join(argv)}))
            if self.path == "/api/lookup":
                pk = [x for x in (data.get("packages") or []) if isinstance(x, str) and PKG.match(x)][:50]
                return self._send(200, json.dumps(lookup(pk)))
            if self.path == "/api/cancel":
                with LOCK:
                    j = JOBS.get(data.get("job", ""))
                if j and not j["done"]:
                    j["proc"].terminate()
                return self._send(200, "{}")
            self._send(404, '{"error":"not found"}')

    return H


def serve(port: int = 8765, open_browser: bool = True) -> None:
    token = secrets.token_urlsafe(24)
    srv = None
    for p in range(port, port + 20):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", p), make_handler(token, p))
            port = p
            break
        except OSError:
            continue
    if srv is None:
        raise SystemExit("no free port")
    url = f"http://127.0.0.1:{port}/"
    print(f"A.T.T.A.C.K. GUI on {url}  (Ctrl+C to stop; local only)")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
