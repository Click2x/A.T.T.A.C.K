# Disclaimer

A.T.T.A.C.K. is for devices **you own or are authorised to administer**.

- It contains **no** lock-screen, FRP, or account-bypass features and no exploits. That is a design rule, not a gap.
- Removing or disabling system packages can break a device. Everything mutating is dry-run capable, confirmed, logged, and (where Android allows) reversible. Reversible does not mean risk-free: a bad removal can still cause a boot loop requiring recovery or a factory reset.
- Backups are best-effort. Android 12+ blocks most app-data backup without root. Every backup manifest lists what was skipped; read it.
- Contacts/SMS/call-log backups contain sensitive personal (and, at healthcare sites, potentially regulated) data. Do not run them on devices holding patient data unless your policy allows it. Backups are stored unencrypted locally in v0.1.
- Threat-intel lookups send only file hashes, never APKs, and only when you opt in.
- Provided as-is, no warranty. You are responsible for compliance with your organisation's policies.
