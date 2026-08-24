# Org security policy: fail-closed scan requirements

Every release gate evaluation requires a `completed` report, no more than
`SCANNER_MAX_STALENESS_SECONDS` old, from all four required scanner
categories: SAST, SCA, secret-scan, container-scan.

If any required scanner's report is missing, failed, timed out, or stale,
the gate evaluation result is `block` with reason `fail_closed_missing_scanner`
-- regardless of what the other three scanners reported, and even if the
scanners that did report found zero issues. "No findings" from an
incomplete scan set is never treated as "safe"; it is treated as "unknown,"
and unknown blocks.

This differs deliberately from guardrail systems that fail open for
low-risk categories under sustained outage (see the sibling
ai-security-evals-guardrails platform's guardrail hot path). A release
pipeline has no equivalent "safe default" -- an unscanned release could
contain anything -- so every required-scanner gap fails closed without
exception. See docs/adr/0002-fail-closed-on-missing-scanner-data.md.
