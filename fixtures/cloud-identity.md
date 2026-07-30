# Incident Report: Identity Compromise in a Hosted Tenant

*Fictional incident. All organizations, accounts, and indicators are invented.*

## Summary

An attacker obtained access to a cloud tenant belonging to a mid-sized nonprofit
after a successful password spraying campaign against accounts without multifactor
authentication. Access persisted for eleven days before detection.

## Sequence of Events

The attacker conducted password spraying against 1,900 known account names over
six days, using a low request rate per account to avoid lockout thresholds. Two
accounts were compromised, neither of which had MFA enrolled.

After authenticating with those valid accounts, the attacker registered a new
authenticator device on one of them and added the account to the administrators
group in the tenant directory. They also created a mail forwarding rule on the
second mailbox that copied all inbound messages to an external address.

The attacker enumerated the tenant's user list and reviewed group membership,
apparently to identify finance staff. They then harvested browser-stored
credentials from a managed workstation belonging to one compromised user by
retrieving the login data database.

Data was collected from the mailbox and the tenant's document store and uploaded to
a Google Drive account not associated with the organization. The volume was
approximately 3 GB.

## Detection

Detection came from an impossible-travel alert on the second account, eleven days
after initial compromise. The tenant's audit log retention was 30 days, which was
sufficient to reconstruct the timeline in this case but would not have been had
detection been delayed further.

## Recommendations

Enforce MFA for all accounts. Disable legacy authentication protocols. Review and
alert on mail forwarding rule creation.
