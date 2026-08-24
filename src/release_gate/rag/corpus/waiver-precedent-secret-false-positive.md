# Waiver precedent: secret-scan false positive in checkout-web

A secret-scan finding flagged what appeared to be an AWS access key
pattern in `checkout-web/tests/fixtures/sample_config.json`.

Note: secret-scan findings are classified `critical` by default policy.
Under docs/adr/0001, a critical-severity finding cannot be the subject of
a waiver at all -- the waiver-request endpoint rejects the attempt
structurally, regardless of how strong the false-positive argument is.

Resolution path taken instead: the security team re-labeled the fixture
value as an intentionally-invalid placeholder pattern that no longer
matches the scanner's live-credential heuristic, and the SAST/secret-scan
rule set was updated to explicitly ignore files under `tests/fixtures/`
that match a documented placeholder-value convention. The finding then
did not reappear on the next scan -- it was fixed at the source, not
waived.

Outcome: remediated via detection-rule correction, not a waiver. This is
the expected path for any critical finding believed to be a false
positive: fix the underlying signal, never waive it.
