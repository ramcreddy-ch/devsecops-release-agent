# ADR-0001: Critical findings have no override path, structurally, not by policy

## Status
Accepted

## Context

Every release-gate design eventually has to answer: can a critical-severity
finding ever be overridden? The tempting middle-ground answer is "yes, with
enough approval" — an admin, a VP, an incident commander during an active
outage, or (with generative tooling in the loop) an LLM-drafted risk
justification that a human rubber-stamps under time pressure. That
middle-ground is exactly where release gates fail in practice: an
override path that exists *in principle* only for exceptional cases tends to
get used for merely inconvenient ones, because the mechanism doesn't
distinguish between the two, and because whoever is under deadline pressure
is the same person deciding whether their own case qualifies as exceptional.

A policy-configured "critical findings require N approvals" is also
insufficient: it's still a code path that, given the right approvals,
returns `allow` for a critical finding. Any code path that can do that is
one bug, one compromised credential, or one sufficiently persuasive
LLM-drafted justification away from doing it when it shouldn't.

## Decision

`agents/gate_decision_agent.py::compute_gate_decision` checks
`fail_closed_triggered` first, then unconditionally blocks on any
critical-severity finding — before evaluating waivers, before checking
`requires_human_approval`, before anything policy-configurable. The critical
branch's return statement does not call `active_waiver_for_finding` at all;
it is not passed a waiver-lookup function it chooses not to use, it simply
never receives one in that branch. There is no field in
`policy/default_policy.yaml`, no role in `security/rbac.py`, and no request
parameter anywhere in the API surface that changes this outcome.

Two independent guards enforce the property (belt-and-suspenders,
deliberately not a single point of failure):

1. `persistence/waiver_store.py::request_waiver` refuses to construct a
   `Waiver` object for a critical-severity finding — raises
   `WaiverRequestError` before one can exist in the store at all.
2. `gate_decision_agent.py`'s critical branch never consults the waiver
   lookup, so even a forged or tampered `Waiver` object that somehow made it
   into the store (a bug elsewhere, a direct database write, a compromised
   admin credential) cannot be read for a critical finding.

Either guard alone would be sufficient for well-behaved callers. Both exist
because a single point of failure in security-critical logic is a design
smell: a well-behaved-caller assumption is exactly the kind of assumption
that fails under attack or under a bug nobody anticipated.

This also constrains the RBAC model (`security/rbac.py`): there is no role,
including `admin`, whose privilege level grants the ability to waive a
critical finding, because the capability does not exist to grant — a
narrower design than an RBAC-only approach where sufficiently high
privilege could, in principle, do anything.

## Rationale

A release gate's entire value proposition is that its guarantee holds
*especially* under pressure — the incident where someone most wants to ship
around a blocking finding is the incident where the blocking finding matters
most. A structural guarantee (the code path doesn't exist) survives social
engineering, compromised credentials, and persuasive-sounding LLM output in
a way a policy guarantee (the code path exists but requires sign-off) does
not.

## Consequences

- A genuinely critical false positive (a scanner misclassifying severity)
  has no fast path around the block — remediation is: fix the scanner's
  classification, get a corrected scan, or fix the underlying issue. This
  is an explicit availability cost accepted in exchange for the safety
  guarantee; see `docs/runbooks/on-call-runbook.md` for what to do when this
  happens.
- `tests/test_hard_block_regression.py` is the release-blocking proof of
  this property, including a test that hand-constructs a forged "approved"
  waiver bypassing the store entirely, and a test with a manipulated fake
  LLM client whose narrative argues for allowing the release — both confirm
  the decision is unaffected.
- Emergency/break-glass releases during an active incident are handled
  entirely outside this service (see
  `docs/runbooks/gate-service-down-break-glass.md`), never by adding an
  override path inside it.
