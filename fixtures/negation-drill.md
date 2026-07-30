# Incident Note: Scoping Result for Ticket INC-4417

*Fictional scoping note, written to exercise negation and hypothetical handling.
Roughly half the techniques named here are explicitly ruled out.*

## Confirmed Activity

The operator authenticated to the Citrix gateway using compromised credentials
belonging to a contractor account. Following authentication they enumerated
running processes and collected hostname and OS details on the jump host.

A single archive was created and staged in `C:\Windows\Temp\dz`. We confirmed the
archive was created using a renamed copy of WinRAR.

## Ruled Out

We found no evidence of lateral movement over RDP. Exfiltration to cloud storage
was not observed, and outbound traffic to file-sharing providers during the window
was consistent with normal business use.

There was no indication of credential dumping on any host in scope; we
specifically checked for a minidump of lsass and found none. The event logs were
intact on all in-scope systems, so we assess that the operator did not clear the
Windows event logs.

Ransomware was not deployed. No ransom note was recovered, and no encrypted files
were identified.

## Risk Observations

The gateway remains on a build that could allow an attacker to achieve remote code
execution without authentication. Separately, the absence of MFA on the contractor
population leaves the organization open to further credential stuffing.

## Recommendations

Disable RDP at the network boundary for all contractor accounts. Rotate all
service account passwords. Consider blocking PowerShell for standard users and
enforcing MFA before the next audit cycle.
