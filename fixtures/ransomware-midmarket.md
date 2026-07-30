# Incident Report: SALT MERIDIAN — Ransomware Deployment at a Regional Logistics Firm

*Fictional incident. All organizations, actors, indicators, and timestamps in this
document are invented for testing purposes.*

## Summary

Between 3 and 9 February, an intrusion set we track internally as SALT MERIDIAN
encrypted approximately 140 servers at a regional logistics company. Initial
access was through a spearphishing email carrying a macro-enabled document sent
to four accounts in the accounts-payable group. One recipient enabled the macro.

## Technical Details

The document launched an encoded PowerShell command, which retrieved additional
binaries from the C2 over HTTPS. The loader was UPX-packed and decrypted its
payload in memory before execution.

The implant established persistence by creating a scheduled task named
`EdgeUpdateCheck` that ran every 30 minutes. Roughly two hours later the operator
dumped LSASS memory using a minidump of lsass and recovered credentials for a
domain service account.

Using those credentials the operator enumerated domain accounts and queried
Active Directory for users, then enumerated domain admin group membership. They
moved laterally over RDP to two file servers and copied the tooling to the remote
host via the C$ share.

Before deployment the operator compressed the collected files into a RAR archive
and uploaded the archive to MEGA. They then disabled Windows Defender on the
hypervisor hosts, cleared the Windows event logs, and deleted volume shadow
copies with `vssadmin delete shadows`.

Encryption began at 02:14 on 9 February. The ransomware appended the extension
`.mrdn` and dropped a ransom note in every directory it touched. Backup services
were terminated immediately before encryption.

## Attribution

We assess with moderate confidence that SALT MERIDIAN is a financially motivated
criminal group rather than a state-directed actor, based on victim selection and
the ransom negotiation pattern. This assessment would change if tooling overlap
with a known state program were established.
