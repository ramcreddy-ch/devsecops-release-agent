# Org security policy: business-criticality tiers

Every service is assigned a business-criticality tier (`low`, `standard`,
`high`, `critical`) which multiplies the composite risk score computed
from its findings. `payments-api` and other services that touch card data
or move money are `critical` (2.0x multiplier, and a lower
require-approval threshold, so even a single medium finding routes to
human approval rather than auto-passing). Internal tooling with no
customer-data exposure is typically `low` (0.75x multiplier).

The multiplier changes which findings require human waiver approval versus
auto-passing; it never changes whether a critical-severity finding blocks
-- that rule has no multiplier or threshold input at all. A `critical`
business-criticality service and a `low` business-criticality service are
blocked identically by a critical-severity finding.

Tier changes require `admin` role and are recorded in the audit log,
since raising a tier's multiplier changes downstream approval-routing
behavior for every future release of that service.
