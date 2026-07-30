# Joint Advisory (Fictional): Activity Targeting Water Utility Control Networks

*Fictional advisory written in government-advisory register as a held-out
evaluation sample. All actors, utilities, and indicators are invented. Authored
after the matcher was frozen and not used to tune it.*

## Overview

Authoring agencies are releasing this advisory to share observed activity
associated with an actor tracked as CHALK HERON, which has targeted small water
utilities since late 2025.

## Observed Tradecraft

CHALK HERON has obtained initial access primarily by exploiting an internet-facing
remote management appliance for which a patch has been available since March. In a
smaller number of cases the actor logged in over the VPN using valid accounts
obtained from an unrelated criminal marketplace.

Following access the actor has consistently deployed a web shell to the appliance's
administrative interface, providing access that survives reboot. The actor has been
observed using WMI to execute commands on adjacent hosts, and has created a
scheduled task named for a legitimate update service to maintain access.

For credential access the actor has dumped LSASS memory on engineering
workstations and has separately requested service tickets for offline cracking
against accounts with registered service principal names.

Collection has focused on engineering documentation. The actor archived the data
with a renamed RAR utility and exfiltrated over the C2 channel rather than
establishing a separate exfiltration path.

Authoring agencies have not observed manipulation of process control logic, and
assess that the activity to date is consistent with pre-positioning rather than
intent to disrupt.

## Mitigations

Apply the vendor patch for the affected appliance immediately. Require MFA for all
remote access. Restrict WMI to administrative subnets. Monitor for creation of
scheduled tasks named after update services, and alert on LSASS handle access from
unexpected processes.
