# Changelog

## [0.1.0a1] - 2026-12-05 (alpha)
### Fixed
- SSL `CERTIFICATE_VERIFY_FAILED` on some Windows PCs: downloads now fall back to the OS trust store and certifi (verification is never disabled), failures print plain-language causes, and `doctor --install-from <zip>` installs a browser-downloaded platform-tools.
### Added
- `attack.bat`: double-click Windows launcher that bootstraps Python, code and adb, with a menu (untested on real Windows).
- Logo and banner (docs/assets), `wifi connect/pair`, alpha banner, ecobee test notes.
- Project scaffold, competitive analysis, milestone roadmap.
- adb layer with injectable runner (mockable), device-state diagnosis.
- `doctor`, `scan`, `backup`, `restore`, `debloat`, `hunt` (MVP).
