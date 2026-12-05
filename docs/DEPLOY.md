# Deploy

```
attack deploy init deploy.yaml          # example manifest
attack deploy run deploy.yaml --dry-run # show what would happen
attack deploy run deploy.yaml --all     # every connected device (or -s SERIAL, repeatable)
attack deploy verify deploy.yaml --all  # check only, change nothing
```

Safety rules:
- Every app needs a **sha256**; a mismatch or missing file stops the whole deploy before any device is touched.
- Manifests cannot contain raw shell. Only typed fields; names are validated and values are quoted.
- Wi-Fi passwords never go in the file (`password_env: NAME` reads an environment variable).
- No device-owner / lock-task kiosk (hard to reverse). Kiosk-style = default launcher + settings + disabling packages (undo with `attack debloat undo`).
- `.xapk/.apks`: split APKs for other CPU ABIs are skipped. OBB data in XAPK is not installed.
- Verification checks install, version, granted permissions, settings, default launcher, disabled packages. Exit code 2 if anything fails.

Windows hash: `certutil -hashfile app.apk SHA256`
