# Reports and golden profiles

```
attack report inventory --all                 # scan every connected device, write HTML+CSV+JSON
attack report inventory --from-profiles       # no devices needed: use saved profiles
attack report golden ward-tablet -s SERIAL    # save a known-good device as a golden profile
attack report diff ward-tablet --all          # compare devices; exit code 1 if any differ
attack report diff ward-tablet --all --user-only
```
- Output goes to `~/.attack-data/reports/` (`--out` to change). Rows turn red when a device has a `suspect` huntlist match, amber for `watch`.
- The diff compares Android version, SDK, build, patch level, boot state, root (su), installed system/user packages and the disabled set. Serial and scan time are ignored.
- Device-supplied text is escaped in HTML, and CSV cells that look like spreadsheet formulas are prefixed with `'`.
- Reports contain serial numbers and package lists. Treat them as sensitive and keep them out of git (`.gitignore` already skips profiles/backups/logs).
