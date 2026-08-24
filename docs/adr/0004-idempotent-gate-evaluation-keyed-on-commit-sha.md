# ADR-0004: Gate evaluation is idempotent, keyed on (repo, commit_sha)

## Status
Accepted

## Context

`POST /v1/gate/evaluate` is called by a consuming repo's CI pipeline, and CI
webhook delivery is not exactly-once — a network blip, a CI runner retry, or
a webhook provider's own at-least-once delivery guarantee can all cause the
same logical event (this commit needs a gate decision) to arrive at this
endpoint more than once. Without an idempotency design, a retried call would
re-run the full four-scanner pipeline, potentially post a second, possibly
different VCS status check for the same commit, and — for a
`pending_approval` outcome — open a second waiver request for the same
finding, forcing a security-lead to review and act on duplicates.

## Decision

`(repo, commit_sha)` is the primary idempotency key, not the caller-supplied
`Idempotency-Key` header. `api/routes/gate.py::evaluate` checks
`gate_evaluation_store.get_by_commit(repo, commit_sha)` before invoking the
graph at all; if an evaluation already exists for that commit, it is
returned directly with no new scanner calls, no new VCS post, and no new
waiver request. The `Idempotency-Key` header is still accepted and threaded
through to `GateEvaluation.idempotency_key` as an additional signal (useful
for correlating a specific CI run with a specific evaluation in logs), but
two different header values for the literal same commit must still collapse
to one evaluation — the header is not itself the source of truth for
"has this already run."

The LangGraph checkpointer reinforces this at a different layer: both the
gate-evaluation and waiver-expiry-sweep workflows are checkpointed under
`thread_id = f"{repo}:{commit_sha}"` / `thread_id = f"waiver-sweep:{sweep_id}"`
respectively (`persistence/checkpointer.py`), so a workflow interrupted
mid-run by a pod restart resumes from its last completed node rather than
restarting from scratch and re-doing (and re-posting) work it already did.

## Rationale

`commit_sha` is the one identifier a CI system cannot get wrong or omit —
it's the actual thing being evaluated, immutable once created, and already
the natural key the VCS status-check API itself uses. A header-based
idempotency key is a common pattern for POST endpoints in general, but it
puts correctness in the caller's hands (a caller that forgets to set it, or
generates a new one per retry by mistake, gets no protection); keying on the
domain object itself removes that dependency entirely.

## Consequences

- A legitimate *re-evaluation* request (say, after a manual re-scan) needs
  an explicit mechanism distinct from "POST the same commit again" — the
  waiver-expiry sweep's re-evaluation path
  (`agents/waiver_compliance_agent.py::sweep_and_reevaluate`) is the one
  sanctioned way an evaluation for an already-evaluated commit gets
  replaced, and it does so by construction (a new `evaluation_id`, same
  `commit_sha`), not by re-running the original webhook path.
- `tests/test_idempotency.py` asserts both the no-duplicate-VCS-post and
  no-duplicate-waiver-request properties directly against a simulated
  retried call.
- This ties gate evaluations conceptually to commits, not to CI runs or PR
  numbers — a commit force-pushed to a different SHA is, correctly, a new
  evaluation; the same SHA reopened on a different PR reuses the existing
  evaluation.
