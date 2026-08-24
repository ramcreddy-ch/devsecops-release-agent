# Org security policy: waiver lifecycle and expiry

A waiver is a time-bounded acceptance of residual risk for a single
medium or high severity finding (or, for container base-image CVEs
sharing one remediation event, a batch of findings -- see the
base-image-CVE precedent doc). It is never permanent.

Default expiry is 30 days from approval. Approvers may set a shorter
expiry when a specific remediation date is already known (see the
HTTP/2 Rapid Reset and base-image precedents). Expiry is enforced by an
automated sweep that runs at least hourly; a waiver that reaches its
`expires_at` timestamp transitions to `expired` and the covered finding
reverts to blocking the gate on the next evaluation for that commit/
service, exactly as if no waiver had ever existed.

Waivers require a non-empty justification string at both request time and
decision time. Approval requires the `security-lead` role specifically --
not any authenticated engineer -- because approval accepts live,
unremediated vulnerability risk into a production release path.

Waivers cannot be requested for critical-severity findings under any
circumstance (see policy-severity-classification.md).
