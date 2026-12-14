# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security issue in ArchGate—including but not limited to:

- Canonical Path Jail bypasses (escaping `--root` via symlinks, NTFS junctions, or relative path normalization)
- Shell command firewall (`pre-cmd`) bypasses allowing protected config mutation or linter flag injection
- `scope_contract.json` `head_oid` or file-limit circumvention
- `ARCHGATE_AGENT=1` privilege escalation (`--unlock-config`, `--snapshot-update`, `--write-baseline`, `init --force`)
- Supply-chain or dependency vulnerabilities

**Please do not open a public GitHub issue.**

Instead, report the vulnerability privately using GitHub Security Advisories:
- Open a private report at: `https://github.com/codenameis/ArchGate/security/advisories/new`

Please include:
1. ArchGate version (`archgate --version`), OS, and `rustc --version`
2. Minimal reproduction payload, command string, or fixture repository
3. Expected fail-closed behavior vs. observed behavior

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
