# Security

## Reporting
Open a private security advisory on the repository, or contact the maintainer directly. Please do not file public issues for vulnerabilities.

## Design rules
- No exploit, bypass, or credential-harvesting code.
- Downloads (platform-tools) are verified against checksums published by Google over TLS; failure aborts.
- Every mutating command: `--dry-run`, confirmation, undo journal, log file.
- Device data never leaves your machine. Threat-intel lookup is opt-in and hash-only.
- Local profiles/backups are git-ignored; never commit them.
