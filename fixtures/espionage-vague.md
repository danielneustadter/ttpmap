# Assessment: PALE LANTERN Collection Activity Against Maritime Research Institutes

*Fictional assessment. All organizations, actors, and indicators are invented for
testing purposes.*

## Key Judgment

We assess with moderate confidence that the actor we track as PALE LANTERN has
maintained persistent access to at least three maritime research institutes since
mid-2025, and that its collection priority is propulsion research rather than
personnel data.

## Observed Activity

Initial access in each case appears to have been achieved by exploiting an
internet-facing document management appliance. The actor then deployed a web shell
written in ASPX to the web root, which provided a durable foothold that survived
appliance patching.

Tradecraft is notably restrained. Rather than deploying a full implant, the actor
relied on legitimate administrative utilities already present on the host. Process
enumeration and network configuration discovery were performed early in each
intrusion, apparently to establish whether the host was a virtual analysis
environment before proceeding.

Command and control was conducted over DNS, with instructions encoded in TXT
records for command and control. Beacon intervals were long — in one case a single
check-in per 24 hours — which we assess is a deliberate tradeoff of responsiveness
for stealth.

Collection was narrow. The actor searched the file system for documents matching
a small set of technical keywords, staged the collected files in a temporary
staging folder, and exfiltrated over the C2 channel in small increments.

## Confidence and Gaps

Our confidence is limited by the absence of host-based telemetry at two of the
three institutes. We have no visibility into how the actor selected its targets,
and we do not assess the possibility of an insider having facilitated access, as
we have no evidence bearing on that question either way.
