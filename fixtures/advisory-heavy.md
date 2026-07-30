# Security Posture Review — Manufacturing Client

*Fictional posture review used as a control for advisory-context handling. This
document describes no intrusion. Nearly every technique named appears inside
recommendations or risk statements.*

## Scope

This review assessed the client's Windows domain, remote access architecture, and
endpoint controls. No incident prompted the review and no compromise was
identified during it.

## Findings

The domain contains 27 service accounts with non-expiring passwords and service
principal names registered. This configuration is susceptible to kerberoasting,
which would allow an attacker to request service tickets for offline cracking.

Remote Desktop is reachable from the internet on four hosts. Exposed RDP of this
kind is routinely targeted and could allow an attacker to obtain interactive access
using credentials obtained elsewhere.

Local administrator passwords are shared across the workstation fleet, creating the
potential for lateral movement over SMB administrative shares once any single host
is compromised.

Endpoint protection is deployed but not in tamper-protection mode, which means an
attacker with local administrator rights could disable the antivirus without
generating an alert.

Volume shadow copies are enabled but unmonitored. An adversary could delete volume
shadow copies as a precursor to encryption, and the current backup schedule would
not detect this before the next nightly job.

## Recommendations

Rotate all service account passwords and set long random values on accounts with
registered service principal names. Remove direct RDP exposure and require the VPN.
Deploy a local administrator password solution to eliminate shared credentials.
Enable tamper protection so an attacker cannot disable Windows Defender. Monitor
for commands that delete volume shadow copies and alert on them immediately.
Consider blocking PowerShell for standard users where business need does not exist.
