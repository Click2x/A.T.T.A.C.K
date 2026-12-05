# Competitive analysis

_Compiled 2026-12-05 from web search results. **Method limits:** the search tool did not return Reddit or XDA threads, so complaints below come from GitHub issues, official docs, vendor/review sites and security write-ups. Reddit (r/Android, r/androidapps, r/AndroidQuestions, r/sysadmin, r/degoogle, r/GrapheneOS, r/AndroidTablets) and XDA mining is **still to do** and should be done in a real browser; add findings to the "Unmet requests" section. Claims from aggregator sites are marked weak. Nothing here was verified on hardware._

## Landscape

| Project | Strengths | Gaps | Our opportunity | Sources |
|---|---|---|---|---|
| UAD-ng | Tiered lists (Recommended/Advanced/Expert/Unsafe/Unlisted), no root, backup/restore snapshots, `uad_lists.json` fetched from GitHub | Device-not-detected threads on Windows even when adb works elsewhere (issues #444, #394); needs adb on PATH; GUI only; no adware detection, no fleet, no hunting of "unlisted" | Auto-install adb, import its list, add hunter + CLI + multi-device | [wiki](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation/wiki/Getting-started), [FAQ](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation/wiki/FAQ), [#444](https://www.github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation/issues/444), [#394](https://www.github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation/issues/394) |
| ADB AppControl | Polished Windows GUI, batch app mgmt, debloat wizard (paid "Extended") | Windows-only, closed/unclear licence, AV false positives, driver pain on old Windows, paid features | Free, scriptable, cross-platform, auditable | [site](https://adbappcontrol.com/en/pc), [docs](https://www.adbappcontrol.com/en/docs), [MajorGeeks](https://www.majorgeeks.com/files/details/adb_appcontrol.html) |
| scrcpy | Mirror/control, `--tcpip`, wireless | Not a manager; no audit/backup | Optional install, launch helper only | [connection.md](https://fr.github.com/Genymobile/scrcpy/blob/master/doc/connection.md) |
| Shizuku | On-device ADB-level privilege, Android 11+ wireless pairing | Must be restarted after every reboot (wireless mode); no PC workflow | Out of scope; document as alternative for no-PC use | [manual](https://shizuku.rikka.app/guide/setup/) |
| Termux + android-tools | On-device adb self-connect, no PC | Manual pairing, Android 11+, fiddly | Later: Termux bootstrap | [ivonblog](https://ivonblog.com/en-us/posts/termux-wireless-adb/), [f-droid forum](https://forum.f-droid.org/t/how-to-use-adb-in-termux-without-root/33885) |
| Swift Backup | Rootless: APKs, SMS, call log, folders; Shizuku adds permissions | App data needs root | Same rootless ceiling; we add CLI + versioned, restorable archives | [Product Hunt](https://www.producthunt.com/products/swift-backup) |
| Seedvault | Integrated encrypted backup | Needs ROM integration; apps can opt out; relies on adb-backup-style APIs | Not competing; ROM-level | [repo](https://github.com/seedvault-app/seedvault), [GrapheneOS forum](https://discuss.grapheneos.org/d/12475-backups/16) |
| `adb backup` / LAB / open-android-backup | Built in; LAB avoids deprecated cmd | Deprecated; Android 12+ excludes app data for targetSdk ≥31 unless debuggable; empty backups on 13+ | Honest backup tiers: APK+metadata+shared storage always; app data only where possible, and report what was skipped | [Android 12 changes](https://developer.android.com/about/versions/12/backup-restore), [securitycafe](https://securitycafe.ro/2026/02/02/mobile-pentesting-101-the-death-of-adb-backup-modern-data-extraction-in-2026/), [LAB article](https://www.linux-magazine.com/Online/Features/Linux-Android-Backup) |
| Headwind MDM | Open-source, self-hosted, air-gap capable | Kiosk is paid tier; server infra to run; Android-only | Lightweight serverless fleet via adb + YAML manifests; interop later | [AirDroid comparison](https://www.airdroid.com/mdm/open-source-mdm/), [GetApp](https://www.getapp.com/security-software/a/headwind-mdm/) |
| Android Management API | Official, QR/zero-touch/NFC enrollment, dedicated (kiosk) devices | Needs Google Cloud + enterprise binding + factory-reset enrollment; unsuitable for ad-hoc audit | Stay adb-based; document when to graduate to AMAPI | [provisioning](https://developers.google.com/android/management/provision-device), [dedicated devices](https://developers.google.com/android/work/requirements/dedicated-device) |
| Manual guides (adb + `mCurrentFocus`) | Works | Per-device, manual, no persistence or system-app awareness | Automate as the hunter | [DEV post](https://dev.to/mustafaelhelbawy/how-i-removed-persistent-adware-pop-ups-from-my-samsung-phone-without-a-factory-reset-1g5p), [SonicWall](https://www.sonicwall.com/blog/analyzing-gretel-a7-android-device-for-pre-installed-malware-part-2) |

Not yet researched (no useful results): adb-sync, Tasker/MacroDroid ADB workflows, Minimal ADB & Fastboot, Dhizuku/Shizuku internals. Add when revisited.

## Facts that shape the design

- Reversible removal: `pm uninstall -k --user 0` is restored with `cmd package install-existing --user 0`; fall back to `pm install-existing` on devices where `cmd` form fails; `pm disable-user` is undone with `pm enable`. Only works if APK still in system image ([guide](https://www.positioniseverything.net/how-to-uninstall-android-system-apps-without-root/), [bmaupin](https://bmaupin.github.io/wiki/operating-systems/android/android-disable-apps.html)).
- Pre-installed adware is common on cheap devices and can be a dropper that reinstalls payloads, so disabling is mitigation, not cure ([arXiv study](https://ar5iv.labs.arxiv.org/html/1905.02713), [Kaspersky/DarkReading](https://www.darkreading.com/attacks-breaches/android-adware-tied-to-undeletable-malware/d/d-id/1338278)).
- Overlay + accessibility is the dangerous combo ([Cloak and Dagger, IEEE S&P 2017](https://www.ieee-security.org/TC/SP2017/papers/117.pdf)). Overlay is an appop, not a runtime permission: audit with `appops`/`dumpsys package`, not `pm revoke`. I flagged this as unverified; the hunter will be validated on a real device.
- VirusTotal public API: 4 req/min, 500/day, **not for commercial use** ([docs](https://docs.virustotal.com/docs/public-vs-premium-api)). Healthcare-site use may count as commercial; make lookup opt-in, hash-only, with MalwareBazaar as an alternative, and warn.
- Your named list "universal-android-preinstalled-lists" did not resolve; UAD-ng's list is `uad_lists.json` in its repo. I'll verify the real URL/schema/licence (likely GPL-3.0) before importing. Never upload APKs, only hashes.
- Platform-tools checksum: I could not confirm Google's published hash source. Plan: pin the SHA-256 per release in-repo (`data/platform_tools.json`), verified from Google's download over TLS at pin time, and also verify the zip on each install. Flag trust-on-first-use honestly.

## Unmet requests (evidence so far)
| Need | Evidence | Strength |
|---|---|---|
| Detection when adb works in terminal but the tool sees no device | UAD-ng #444, #394 | Medium (2 issues) |
| Honest backup on Android 12+ | Android 12 behavior change doc; 2026 pentest write-up shows empty `adb backup` on 13 | Strong |
| Find *which* app is showing ads | Only manual `mCurrentFocus` how-tos found; no tool | Medium (absence of evidence) |
| Pre-installed adware on cheap devices | arXiv study, SonicWall, DarkReading | Strong |
| Fleet / headless admin without an MDM server | Headwind needs server + paid kiosk; AMAPI needs cloud + reset | Medium |
| Windows driver guidance | Google OEM driver docs; UAD-ng wiki defers to user | Medium |
| **TODO** Reddit/XDA complaints | not retrieved | - |

## Prioritised roadmap (driven by the above)
1. **doctor** (driver/cable/unauthorized/multi-device explanations): most-reported pain, cheapest to win.
2. **hunt**: no competitor; matches the T606 test case.
3. **backup** with truthful skip reporting: competitors overpromise.
4. **debloat** with undo journal + list import: table stakes, differentiate on reversibility and CLI.
5. deploy, fleet/report, TUI: after MVP.
