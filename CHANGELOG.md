# Changelog

## [0.1.0a9] (alpha)
### Added
- `attack gui`: local browser front end (127.0.0.1 only, per-run token, fixed action whitelist). Changes are always previewed (dry run) and confirmed first.
- GUI Hunt: live watch view (foreground app timeline with system/user tag and huntlist verdict).
- Illustrated user guide: `docs/GUIDE.html` (and a single-file `docs/ATTACK-Guide-standalone.html`). Screenshots use a simulated device.

## [0.1.0a8] (alpha)
### Added
- `backup --app-data`: app data via `run-as` (debuggable apps) and root (adbd uid 0 or `su`); every skip is recorded in the manifest. `restore` re-applies run-as tars; root-method tars are kept but not auto-restored.
- `attack menu` (also opens when `attack` runs with no args in a terminal).
- `attack scrcpy`: launches scrcpy for the selected device; prints the install command instead of downloading binaries.

## [0.1.0a1] - 2026-12-05 (alpha)
### Added (hunt --deep)
- Receiver-based signals (watches installs, fires on unlock/screen-on/network change, starts at boot) via `cmd package query-receivers` and the dumpsys receiver table; `overlay_plus_wake_trigger` combo. `--no-deep` to skip.
### Added (doctor)
- USB bus analysis: charge-only cable, missing driver (with VID/PID), debugging-off detection. docs/TROUBLESHOOTING.md.
### Added (reports)
- `attack report inventory/golden/diff`, launcher menu item R, docs/REPORTS.md.
### Added (deploy)
- `attack deploy init/run/verify`, launcher menu item D, docs/DEPLOY.md.
### Added (huntlist)
- Bundled `huntlist.yaml` with verdicts (suspect/watch/junk/benign), `hunt check/list/add/import`, loud alerts in `hunt audit`, benign suppression, local override list. See docs/HUNTLIST.md.
### Fixed
- SSL `CERTIFICATE_VERIFY_FAILED` on some Windows PCs: downloads now fall back to the OS trust store and certifi (verification is never disabled), failures print plain-language causes, and `doctor --install-from <zip>` installs a browser-downloaded platform-tools.
### Added
- `attack.bat`: double-click Windows launcher that bootstraps Python, code and adb, with a menu (untested on real Windows).
- Logo and banner (docs/assets), `wifi connect/pair`, alpha banner, ecobee test notes.
- Project scaffold, competitive analysis, milestone roadmap.
- adb layer with injectable runner (mockable), device-state diagnosis.
- `doctor`, `scan`, `backup`, `restore`, `debloat`, `hunt` (MVP).
