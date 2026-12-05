<p align="center"><img src="docs/assets/banner.png" alt="A.T.T.A.C.K." width="100%"></p>

> **ALPHA (0.1.0a1).** Built and unit-tested against a fake adb; not yet validated on real hardware. Back up before changing anything. Read-only commands first.

**Android Total Toolkit: Audit, Clean, Kill/Keep.** Safe, reversible Android device management over adb, for devices you own or administer.

No lock-screen/FRP bypass, no exploits. Read [DISCLAIMER.md](DISCLAIMER.md) and [SECURITY.md](SECURITY.md).

## Quickstart
**Windows, easiest:** download [`attack.bat`](attack.bat) and double-click it. It installs Python (via winget) if missing, fetches the code, downloads and checksum-verifies Google platform-tools, then opens a menu (doctor, scan, backup, hunt, disable/undo, Wi-Fi connect, update). Or one line in `cmd`:
```bat
curl -L -o attack.bat https://raw.githubusercontent.com/Click2x/a.t.t.a.c.k/main/attack.bat && attack.bat
```
(The .bat is alpha and untested on real Windows machines so far; tell me what breaks.)

Windows (PowerShell):
```powershell
irm https://raw.githubusercontent.com/Click2x/a.t.t.a.c.k/main/scripts/install.ps1 | iex
```
Linux/macOS:
```bash
curl -fsSL https://raw.githubusercontent.com/Click2x/a.t.t.a.c.k/main/scripts/install.sh | bash
```
No install:
```bash
uvx --from git+https://github.com/Click2x/a.t.t.a.c.k attack doctor
pipx install git+https://github.com/Click2x/a.t.t.a.c.k
```
The installers clone to `~/.attack`, make a venv, and self-update with `git pull` on each run.

## Commands (v0.1 MVP)
| Command | What it does |
|---|---|
| `attack doctor [--install]` | Finds adb, inspects the USB bus (Windows/Linux) to tell charge-only cable from missing driver from USB-debugging-off, and explains unauthorized / offline / multi-device ([details](docs/TROUBLESHOOTING.md)). `--install` downloads Google platform-tools with checksum verification |
| `attack scan` | Fingerprints device (model, SoC, Android, build, patch, bootloader, root, storage, packages) into a JSON profile |
| `attack gui` | Browser front end on your own PC (preview, then confirm). See [docs/GUIDE.html](docs/GUIDE.html) |
| `attack menu` / `attack scrcpy` | Interactive menu (also opens on bare `attack` in a terminal); scrcpy launcher |
| `attack backup [--media] [--personal] [--app-data] [--system]` | Versioned backup; manifest lists everything skipped and why |
| `attack restore [PATH]` | Reinstalls missing apps (incl. split APKs) |
| `attack debloat import / list / apply / undo` | Reversible `pm uninstall -k --user 0` or `pm disable-user`, undo journal, tiers, dry-run |
| `attack wifi connect IP[:PORT]` / `wifi pair IP:PORT CODE` | Wireless adb for devices on your network |
| `attack deploy init/run/verify` | Install APK/XAPK/APKS + permissions, settings, Wi-Fi, launcher to one or many devices from a YAML manifest, with verification ([docs](docs/DEPLOY.md)) |
| `attack report inventory/golden/diff` | Fleet inventory as HTML/CSV/JSON and diff against a golden profile ([docs](docs/REPORTS.md)) |
| `attack hunt check` / `hunt list` / `hunt add` / `hunt import` | Match installed packages against the [huntlist](docs/HUNTLIST.md); red alert + exit code 2 on suspects |
| `attack hunt watch` / `hunt audit` | Live foreground-app watcher; overlay/admin/accessibility/listener/unknown-sources/no-icon/unlisted/recent-install audit with scoring |

Every mutating command supports `--dry-run`, asks for confirmation (`--yes` to skip), and logs to `~/.attack-data/logs/`. Use `--serial` when more than one device is connected.

Typical adware session: `doctor` -> `scan` -> `backup` -> `hunt watch` (trigger an ad) -> `hunt audit` -> `debloat apply -p <pkg> --mode disable --dry-run` -> apply -> `debloat undo` if anything breaks.

## Honest limits
- Android 12+ blocks most app-data backup without root; the manifest says what was skipped.
- Disabling/removing for user 0 does not delete the system APK; a factory reset brings it back.
- The `hunt` parsers are tested against fixtures, not yet validated on real hardware. See [docs/DEVICE_NOTES](docs/DEVICE_NOTES).
- Not yet built: TUI (see [docs/ROADMAP.md](docs/ROADMAP.md)).

Research and competitor survey: [docs/COMPETITIVE_ANALYSIS.md](docs/COMPETITIVE_ANALYSIS.md).

## Development
```bash
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pytest -q && ruff check .
```
Tests use a fake adb runner; none touch a real device.
