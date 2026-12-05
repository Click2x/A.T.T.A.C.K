# ecobee device (alpha test)

Status: **untested.** Reported symptom: some kind of adware.

## Read this first
Most ecobee thermostats run a vendor firmware that does **not** expose Android's adb, and I could not confirm from public sources which models (if any) do. `attack doctor` will tell you plainly. If nothing shows up, that is an expected outcome, not a tool bug. Do not try to force it open: no root/bootloader tricks, and ecobee support/firmware reset are the proper routes for a thermostat.

If the "ecobee" device is actually an **Android phone or tablet** running the ecobee app, test that device (it behaves like any Android device) and see the adware procedure in `T606-C30-PD.md`. Adware on a phone running the ecobee app is far more likely than on the thermostat itself.

## Steps (all read-only until step 6)
1. Install: see README quickstart. Then `attack doctor --install`.
2. USB: enable Developer options + USB debugging on the Android device, plug in with a data cable, `attack doctor`.
3. Network device: only if it has adb-over-network enabled (you will know): `attack wifi connect <ip>`.
4. `attack scan` and attach `profiles/<serial>.json` (remove serial/identifiers first) to an issue.
5. Open the ad, then `attack hunt watch`; afterwards `attack hunt audit`.
6. Only then, with a backup: `attack debloat apply -p <pkg> --mode disable --dry-run`, review, apply. Undo: `attack debloat undo -p <pkg>`.

## Findings
| Date | Device/model | Package | Evidence | Action | Result |
|---|---|---|---|---|---|
