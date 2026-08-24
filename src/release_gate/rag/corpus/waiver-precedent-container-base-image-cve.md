# Waiver precedent: base-image CVE bundle in shared-worker container

Container scan flagged 6 medium-severity CVEs in the `python:3.11-slim`
base image layer used by shared-worker, none specific to code the team
owns.

Justification: all 6 CVEs are in OS packages (`libssl`, `zlib`, `perl-base`)
not invoked by the application at runtime, and a base-image bump was
already scheduled for the following sprint.

Decision: approved by security-lead as a single batched waiver covering
all 6 CVE ids, 21-day expiry (aligned to the scheduled base-image bump
date, not the default 30).

Outcome: remediated on schedule when the base image was bumped;
verification scan showed 0 of the 6 CVEs present. Precedent used to
support batching multiple low-risk base-image CVEs from the same
underlying image update into a single waiver rather than one per CVE.
