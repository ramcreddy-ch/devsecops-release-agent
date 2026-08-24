# Waiver precedent: CI retry storm and duplicate-waiver near-miss

A flaky network link caused a CI job for `checkout-web` to retry the
release-gate webhook call 4 times for the same commit within 90 seconds.
Before the idempotency-key fix (see docs/adr/0004), this created 3
duplicate `pending_approval` waiver requests for the same finding, each
notifying the security-lead Slack channel separately and confusing the
approval workflow -- an approver approved the first request while a
second, functionally identical request remained pending and looked like a
distinct unresolved issue.

Fix: gate evaluations are now keyed by `(repo, commit_sha)` in the gate
evaluation store, and a repeated webhook call for a commit_sha with an
existing evaluation returns the cached result rather than re-running the
pipeline or re-requesting a waiver. The Idempotency-Key header on
mutating endpoints provides a second layer of protection for genuinely
concurrent (not merely retried) requests.

Outcome: remediated via the idempotency-key + commit_sha-store design, not
a waiver on the process itself. Referenced whenever evaluating whether a
new mutating endpoint needs idempotency protection.
