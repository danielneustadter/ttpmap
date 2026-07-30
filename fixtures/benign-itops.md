# Quarterly Infrastructure Maintenance Summary — Q1

*Fictional operations document, used as a negative control. It describes routine
sanctioned IT work and should produce no adversary technique mappings.*

## Overview

This quarter the platform team completed the scheduled migration of the reporting
warehouse, retired two legacy application servers, and finished the annual access
review. No security incidents were opened during the period.

## Completed Work

The reporting warehouse was migrated to the new cluster over three maintenance
windows. Data was copied in batches, validated against row counts from the source
system, and the legacy instance was left online in read-only mode for two weeks
before decommissioning.

The access review covered 412 accounts. Fourteen accounts belonging to departed
staff were closed, and role assignments for the finance group were corrected to
match the current approval matrix. Two service accounts with unnecessarily broad
database roles were narrowed to read-only on the tables they actually query.

Backup verification ran monthly as scheduled. Restore tests succeeded on the first
attempt in January and March; the February test failed because of an expired
storage credential, which was reissued and the test repeated successfully.

Patching remained on schedule for all tiers except the imaging appliances, which
are on a vendor-controlled release cycle. The vendor has committed to a release in
April.

## Metrics

Mean time to patch for critical findings was 6.2 days, down from 9.4 in the prior
quarter. Change failure rate was 3.1 percent across 289 changes. On-call pages
dropped 22 percent following the alerting cleanup completed in January.

## Next Quarter

The team will complete the warehouse decommissioning, begin the identity provider
upgrade, and run a tabletop exercise with the incident response retainer.
