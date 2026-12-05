# Troubleshooting "my device isn't detected"

`attack doctor` now looks at the computer's USB bus (Windows: `Get-PnpDevice`; Linux: `lsusb`) and tells you which of these you have:

| What doctor says | What it means | Fix |
|---|---|---|
| "The computer sees no Android device on USB at all" | Charge-only cable, dead port, or non-data hub | Different cable (data), direct port, no hub |
| "Driver problem: ... VID_xxxx PID_xxxx" | Windows sees the device but has no working driver | Device Manager > Update driver; Google USB Driver (Pixel) or the maker's driver. Unisoc/Spreadtrum tablets are VID 1782 |
| "connected for file transfer/charging only ... no adb interface" | Cable is fine; USB debugging off or wrong USB mode | Developer options > USB debugging; USB mode File transfer; unlock screen |
| "adb interface is present but adb lists no device" | Stale adb server or unaccepted prompt | `adb kill-server`, replug, tap Allow on the device |
| device listed as `unauthorized` / `offline` | adb sees it but it isn't trusted/responding | See the on-screen fix; revoke USB debugging authorisations and replug |

macOS has no USB analysis yet; doctor gives the generic advice.
These checks are unit-tested against sample output but not yet validated on real machines: if doctor misdiagnoses yours, send the output.
